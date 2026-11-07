"""Bounded IP observations; these records never grant or reduce authority.

The host supplies a resolved client address and registered route, then reports
its actual decision outcome. Shared IPs can represent NAT, and address changes
do not reset an account's policy. Signatures compare recent observations only;
they are never added to the guard's independently reviewed normal memory.
"""
from __future__ import annotations

from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import ipaddress
from itertools import islice
import json
import math
import secrets
import threading
import time
from typing import TYPE_CHECKING

from .ip_paging import IPCursorCodec, IPPageRejected

if TYPE_CHECKING:
    from .client_ip import ClientIP

_SOURCES = frozenset({'socket', 'trusted_proxy'})
_HEADERS = frozenset({'absent', 'accepted', 'ignored_unsupported', 'ignored_untrusted_peer',
    'rejected_duplicate', 'rejected_mixed', 'rejected_invalid', 'rejected_size',
    'rejected_hops', 'rejected_all_trusted'})
_DENIALS = frozenset({400, 401, 403, 404, 421, 423})
_COUNTERS = ('read_requests', 'export_requests', 'requested_read_bytes',
    'requested_export_bytes', 'read_bytes', 'export_bytes', 'denials', 'errors',
    'unknown_read_operations', 'unknown_export_operations', 'unknown_requests',
    'unknown_requested_bytes', 'expired_requests', 'untracked_requests')
_TOTALS = ('requests', 'finished_requests', 'overflow_requests', 'ip_capacity_overflows',
    'inflight_capacity_overflows', 'expired_requests', 'expired_ips', 'late_finishes',
    'ignored_finishes', 'clock_clamps', 'encoder_errors', 'identity_errors')


@dataclass(frozen=True)
class IPWatchConfig:
    window_seconds: float = 60.0
    idle_ttl_seconds: float = 900.0
    request_timeout_seconds: float = 30.0
    max_ips: int = 2048
    max_events_per_ip: int = 128
    max_paths: int = 16
    max_identities: int = 32
    max_inflight: int = 4096
    burst_requests: int = 30
    split_requests: int = 8
    small_request_bytes: int = 256
    bulk_bytes: int = 8192
    refusal_threshold: int = 4
    novelty_threshold: float = .65
    min_pattern_samples: int = 4

    def __post_init__(self):
        for name, maximum in (('window_seconds', 86400), ('idle_ttl_seconds', 604800),
                              ('request_timeout_seconds', 3600)):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= maximum:
                raise ValueError('IP observation durations must be positive finite numbers')
        bounds = {'max_ips': 16384, 'max_events_per_ip': 2048, 'max_paths': 128,
            'max_identities': 256, 'max_inflight': 65536, 'burst_requests': 100000,
            'split_requests': 100000, 'small_request_bytes': 2**31,
            'bulk_bytes': 2**53, 'refusal_threshold': 100000, 'min_pattern_samples': 64}
        for name, maximum in bounds.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('IP observation limits must be bounded exact positive integers')
        value = self.novelty_threshold
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 1:
            raise ValueError('IP observation novelty threshold must be in (0,1]')


class IPTicket:
    """Opaque local observation handle, unrelated to any guard capability."""
    __slots__ = ()

    def __repr__(self):
        return '<IPTicket local observation>'


@dataclass
class _Event:
    at: float
    path: str
    method: str
    source: str
    header_status: str
    new_route: bool = False
    finished: bool = False
    operation: str = 'other'
    requested: int = 0
    released: int | None = 0
    status: int | None = None
    novelty: float = 0.0
    pattern_change: float = 0.0
    expired: bool = False
    untracked: bool = False


@dataclass
class _State:
    ip: str
    generation: int
    first_seen: float
    last_seen: float
    requests: int = 0
    inflight: int = 0
    events: deque = field(default_factory=deque)
    paths: OrderedDict = field(default_factory=OrderedDict)
    actors: set = field(default_factory=set)
    sessions: set = field(default_factory=set)
    actor_overflow: bool = False
    session_overflow: bool = False
    shared_ip: bool = False
    decision_ids: deque = field(default_factory=deque)
    signatures: deque = field(default_factory=deque)
    lifetime: Counter = field(default_factory=Counter)
    sources: Counter = field(default_factory=Counter)
    headers: Counter = field(default_factory=Counter)
    history_lost_until: float = 0.0
    paths_lost_until: float = 0.0


@dataclass
class _Inflight:
    ticket: IPTicket
    ip: str
    generation: int
    event: _Event
    expires: float


def _text(value, maximum):
    if (type(value) is not str or not value or len(value) > maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        return False
    try:
        value.encode('utf-8')
    except UnicodeError:
        return False
    return True


class IPWatcher:
    """Observe registered requests with bounded process-local state.

    Required snapshot counters cover the rolling window; lifetime_* counters
    cover the retained IP generation. A truncated window is explicitly a lower
    bound. Only idle generations expire: capacity never evicts a live IP, and a
    skipped observation never denies the host's request. Request expiry records
    uncertainty rather than inventing a successful zero-byte transfer.
    """

    def __init__(self, config=None, *, encoder, clock=time.monotonic):
        if config is None:
            config = IPWatchConfig()
        if type(config) is not IPWatchConfig or not callable(encoder) or not callable(clock):
            raise ValueError('Use validated IP observation settings and host callbacks')
        # Revalidate frozen dataclasses even if host code bypassed immutability.
        self.config = IPWatchConfig(**asdict(config))
        self._encoder, self._clock = encoder, clock
        self._key = secrets.token_bytes(32)
        self._page_cursors = IPCursorCodec(self._key)
        self._lock = threading.RLock()
        self._states, self._inflight, self._expired = OrderedDict(), OrderedDict(), OrderedDict()
        self._generation = 0
        self._last_time = 0.0
        self._totals = Counter({key: 0 for key in _TOTALS})

    def _now(self):
        failed, current = False, None
        try:
            current = self._clock()
            if type(current) not in (int, float) or not math.isfinite(current):
                raise ValueError
            current = float(current)
        except Exception:
            failed = True
        if failed:
            raise ValueError('IP observation clock is unavailable') from None
        if current < self._last_time:
            self._totals['clock_clamps'] += 1
            current = self._last_time
        self._last_time = current
        return current

    @staticmethod
    def _client(client):
        failed, result = False, None
        try:
            address, source, header = client.address, client.source, client.header_status
            if not _text(address, 64) or '%' in address:
                raise ValueError
            parsed = ipaddress.ip_address(address)
            if type(parsed) is ipaddress.IPv6Address and parsed.ipv4_mapped is not None:
                parsed = parsed.ipv4_mapped
            result = (str(parsed), source if source in _SOURCES else 'other',
                      header if header in _HEADERS else 'other')
        except Exception:
            failed = True
        if failed:
            raise ValueError('Use a resolved client address') from None
        return result

    def _prune_state(self, state, now):
        floor = now - self.config.window_seconds
        while state.events and state.events[0].at <= floor:
            state.events.popleft()
        while state.signatures and state.signatures[0][0] <= floor:
            state.signatures.popleft()

    def _prune(self, now):
        while self._inflight:
            key, active = next(iter(self._inflight.items()))
            if active.expires > now:
                break
            self._inflight.pop(key)
            self._expired[key] = active.ticket
            while len(self._expired) > self.config.max_inflight:
                self._expired.popitem(last=False)
            state = self._states.get(active.ip)
            if state is not None and state.generation == active.generation:
                state.inflight -= 1
                active.event.expired = True
                active.event.released = None
                state.lifetime['expired_requests'] += 1
                state.lifetime['unknown_requests'] += 1
            self._totals['expired_requests'] += 1
        while self._states:
            ip, state = next(iter(self._states.items()))
            if state.last_seen + self.config.idle_ttl_seconds > now:
                break
            self._states.pop(ip)
            self._totals['expired_ips'] += 1

    def begin(self, client: ClientIP, path: str, method: str) -> IPTicket | None:
        ip, source, header = self._client(client)
        if (not _text(path, 256) or '?' in path or '#' in path or '\\' in path
                or not (path.startswith('/') or path == '<unregistered>')
                or not _text(method, 16) or not method.isascii() or not method.isalpha()):
            raise ValueError('Use a bounded registered route and HTTP method') from None
        with self._lock:
            now = self._now()
            self._prune(now)
            self._totals['requests'] += 1
            state = self._states.get(ip)
            if state is None:
                if len(self._states) >= self.config.max_ips:
                    self._totals['overflow_requests'] += 1
                    self._totals['ip_capacity_overflows'] += 1
                    return None
                self._generation += 1
                state = _State(ip, self._generation, now, now)
                self._states[ip] = state
            self._prune_state(state, now)
            new_route = path not in state.paths and state.requests >= self.config.min_pattern_samples
            state.requests += 1
            state.last_seen = now
            self._states.move_to_end(ip)
            state.sources[source] += 1
            state.headers[header] += 1
            state.paths[path] = now
            state.paths.move_to_end(path)
            while len(state.paths) > self.config.max_paths:
                _path, stamp = state.paths.popitem(last=False)
                state.paths_lost_until = max(state.paths_lost_until, stamp + self.config.window_seconds)
            event = _Event(now, path, method.upper(), source, header, new_route=new_route)
            while len(state.events) >= self.config.max_events_per_ip:
                old = state.events.popleft()
                state.history_lost_until = max(state.history_lost_until, old.at + self.config.window_seconds)
            state.events.append(event)
            if len(self._inflight) >= self.config.max_inflight:
                event.untracked, event.released = True, None
                state.lifetime['untracked_requests'] += 1
                state.lifetime['unknown_requests'] += 1
                self._totals['overflow_requests'] += 1
                self._totals['inflight_capacity_overflows'] += 1
                return None
            ticket = IPTicket()
            timeout = min(self.config.request_timeout_seconds, self.config.idle_ttl_seconds)
            self._inflight[id(ticket)] = _Inflight(ticket, ip, state.generation, event, now + timeout)
            state.inflight += 1
            return ticket

    def _identity(self, principal):
        if principal is None:
            return None
        try:
            actor, tenant, session = principal.actor, principal.tenant, principal.session
            if not all(_text(value, 256) for value in (actor, tenant, session)):
                raise ValueError
            def reference(domain, fields):
                body = json.dumps(fields, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
                return hmac.new(self._key, domain + body, hashlib.sha256).hexdigest()
            return reference(b'FlyGuard IP actor v1\0', [tenant, actor]), \
                reference(b'FlyGuard IP session v1\0', [tenant, actor, session])
        except Exception:
            self._totals['identity_errors'] += 1
            return None

    def _signature(self, state, event, now):
        features = {'ip_operation': event.operation, 'ip_method': event.method,
            'ip_route': event.path, 'ip_requested_size': 'small' if event.requested <= self.config.small_request_bytes else 'large',
            'ip_outcome': 'unknown' if event.released is None else
                'denied' if event.status in _DENIALS else 'fault' if event.status >= 500 else 'completed',
            'ip_source': event.source}
        failed, signature = False, None
        try:
            cells = tuple(islice(iter(self._encoder(features)), 257))
            if not cells or len(cells) > 256 or any(type(cell) is not int or not 0 <= cell <= 2**31 - 1 for cell in cells):
                raise ValueError
            signature = tuple(sorted(set(cells)))
        except Exception:
            failed = True
        if failed:
            self._totals['encoder_errors'] += 1
            return
        if len(state.signatures) >= self.config.min_pattern_samples:
            current = set(signature)
            similarities = [len(current & set(previous)) / len(current | set(previous))
                            for _stamp, previous in state.signatures]
            event.pattern_change = 1.0 - max(similarities)
        state.signatures.append((now, signature))
        limit = min(self.config.max_events_per_ip, max(8, self.config.min_pattern_samples))
        while len(state.signatures) > limit:
            state.signatures.popleft()

    @staticmethod
    def _observe_counts(counter, event):
        operation = event.operation
        if operation in {'read', 'export'}:
            counter[operation + '_requests'] += 1
            counter['requested_' + operation + '_bytes'] += event.requested
            if event.released is None:
                counter['unknown_' + operation + '_operations'] += 1
                counter['unknown_requested_bytes'] += event.requested
            else:
                counter[operation + '_bytes'] += event.released
        if event.released is None:
            counter['unknown_requests'] += 1
        if event.status in _DENIALS:
            counter['denials'] += 1
        if event.status is not None and event.status >= 500:
            counter['errors'] += 1

    def finish(self, ticket, *, principal=None, operation='other', requested_bytes=0,
               released_bytes=0, status=200, decision_id=None, code=None, novelty=0.0):
        if (type(operation) is not str or operation not in {'read', 'export', 'other'}
                or type(requested_bytes) is not int or not 0 <= requested_bytes <= 2**63 - 1
                or (released_bytes is not None and (type(released_bytes) is not int
                    or not 0 <= released_bytes <= 2**63 - 1))
                or type(status) is not int or not 100 <= status <= 599
                or (decision_id is not None and (type(decision_id) is not int or not 1 <= decision_id <= 2**63 - 1))
                or (code is not None and not _text(code, 80))
                or type(novelty) not in (int, float) or not math.isfinite(novelty) or not 0 <= novelty <= 1):
            raise ValueError('Use bounded host-reported IP observation fields') from None
        with self._lock:
            now = self._now()
            self._prune(now)
            active = self._inflight.get(id(ticket)) if type(ticket) is IPTicket else None
            if active is None or active.ticket is not ticket:
                if type(ticket) is IPTicket and self._expired.get(id(ticket)) is ticket:
                    self._expired.pop(id(ticket))
                    self._totals['late_finishes'] += 1
                else:
                    self._totals['ignored_finishes'] += 1
                return None
            self._inflight.pop(id(ticket))
            state = self._states.get(active.ip)
            if state is None or state.generation != active.generation:
                self._totals['late_finishes'] += 1
                return None
            state.inflight -= 1
            state.last_seen = now
            self._states.move_to_end(state.ip)
            self._prune_state(state, now)
            event = active.event
            event.finished, event.operation = True, operation
            event.requested, event.released, event.status = requested_bytes, released_bytes, status
            event.novelty = float(novelty)
            self._observe_counts(state.lifetime, event)
            self._totals['finished_requests'] += 1
            identity = self._identity(principal)
            if identity is not None:
                actor, session = identity
                if actor not in state.actors:
                    if len(state.actors) < self.config.max_identities:
                        state.actors.add(actor)
                    else:
                        state.actor_overflow = True
                if session not in state.sessions:
                    if len(state.sessions) < self.config.max_identities:
                        state.sessions.add(session)
                    else:
                        state.session_overflow = True
                state.shared_ip = state.shared_ip or len(state.actors) > 1 or state.actor_overflow
            if decision_id is not None and decision_id not in state.decision_ids:
                state.decision_ids.append(decision_id)
                while len(state.decision_ids) > self.config.max_events_per_ip:
                    state.decision_ids.popleft()
            self._signature(state, event, now)
            return self._row(state, now)

    def _row(self, state, now):
        self._prune_state(state, now)
        events, counts = list(state.events), Counter()
        sources, headers = Counter(), Counter()
        small, novel, changed, new_route = 0, False, False, False
        for event in events:
            sources[event.source] += 1
            headers[event.header_status] += 1
            if event.finished:
                self._observe_counts(counts, event)
                small += int(event.operation in {'read', 'export'} and event.requested <= self.config.small_request_bytes)
                novel = novel or event.novelty >= self.config.novelty_threshold
                changed = changed or event.pattern_change >= self.config.novelty_threshold
            elif event.expired or event.untracked:
                counts['unknown_requests'] += 1
                counts['expired_requests'] += int(event.expired)
                counts['untracked_requests'] += int(event.untracked)
            new_route = new_route or event.new_route
        truncated = now < max(state.history_lost_until, state.paths_lost_until)
        identity_truncated = state.actor_overflow or state.session_overflow
        reasons = []
        if len(events) >= self.config.burst_requests:
            reasons.append('request_burst')
        if small >= self.config.split_requests:
            reasons.append('small_request_sequence')
        if counts['requested_read_bytes'] + counts['requested_export_bytes'] >= self.config.bulk_bytes:
            reasons.append('bulk_volume')
        if counts['denials'] >= self.config.refusal_threshold:
            reasons.append('repeated_refusals')
        if new_route:
            reasons.append('new_route')
        if novel:
            reasons.append('guard_novelty')
        if changed:
            reasons.append('observed_pattern_change')
        if counts['unknown_requests']:
            reasons.append('receipt_unknown')
        if truncated or identity_truncated:
            reasons.append('history_capacity')
        behavioral = {'request_burst', 'small_request_sequence', 'bulk_volume', 'repeated_refusals',
                      'new_route', 'guard_novelty', 'observed_pattern_change'}
        signals = behavioral & set(reasons)
        attention = 'elevated' if 'repeated_refusals' in signals or len(signals) > 1 else (
            'watch' if reasons else 'normal')
        unclassified_unknowns = (counts['unknown_requests'] - counts['unknown_read_operations']
                                - counts['unknown_export_operations'])
        complete = not truncated and not unclassified_unknowns and not state.inflight
        return {'ip': state.ip, 'requests': len(events), **{key: counts[key] for key in _COUNTERS},
            'read_bytes_complete': complete and not counts['unknown_read_operations'],
            'export_bytes_complete': complete and not counts['unknown_export_operations'],
            'unknown_released_bytes': None if counts['unknown_requests'] or state.inflight or truncated else 0,
            'inflight_requests': state.inflight, 'window_seconds': float(self.config.window_seconds),
            'request_rate_per_second': len(events) / self.config.window_seconds,
            'counts_are_lower_bounds': truncated, 'history_truncated': truncated,
            'identity_history_truncated': identity_truncated,
            'attention': attention, 'reasons': reasons, 'actor_refs': sorted(state.actors),
            'session_refs': sorted(state.sessions), 'shared_ip': state.shared_ip,
            'actor_count_at_least': len(state.actors) + int(state.actor_overflow),
            'paths': list(state.paths), 'decision_ids': list(state.decision_ids),
            'source_counts': dict(sources), 'header_status_counts': dict(headers),
            'pattern_samples_retained': len(state.signatures),
            'lifetime_requests': state.requests,
            **{'lifetime_' + key: state.lifetime[key] for key in _COUNTERS},
            'lifetime_source_counts': dict(state.sources), 'lifetime_header_status_counts': dict(state.headers),
            'first_seen': state.first_seen, 'last_seen': state.last_seen,
            'enforcement_actions': 0, 'automatic_normal_learning': False}

    def snapshot(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError('Use a bounded IP observation page size') from None
        with self._lock:
            now = self._now()
            self._prune(now)
            selected = islice(reversed(self._states.values()), limit)
            rows = [self._row(state, now) for state in selected]
            identity_truncated = sum(state.actor_overflow or state.session_overflow
                                     for state in self._states.values())
            return {'ips': rows, 'active_ips': len(self._states), 'has_more': len(self._states) > limit,
                'identity_history_truncated_ips': identity_truncated,
                'inflight_requests': len(self._inflight), 'observations_only': True,
                'degraded': bool(self._totals['overflow_requests'] or self._totals['encoder_errors']
                                 or self._totals['identity_errors'] or identity_truncated),
                **dict(self._totals), 'scope': 'Process-local registered HTTP observations. No IP enforcement or automatic learning.'}

    def page(self, limit=100, cursor=None):
        """Enumerate retained generations, without freezing their live contents.

        The initial generation watermark excludes later generations. Activity
        cannot reorder this walk; idle expiry can remove a not-yet-read row.
        Cursors bind position and expiry, never identity or guard authority.
        """
        if type(limit) is not int or not 1 <= limit <= 200:
            raise IPPageRejected() from None
        with self._lock:
            now = self._now()
            self._prune(now)
            if cursor is None:
                after, upper, expires = 0, self._generation, now + 60.0
                if not math.isfinite(expires) or expires <= now:
                    raise ValueError('IP observation clock is unavailable') from None
            else:
                after, upper, expires = self._page_cursors.parse(cursor, now=now,
                    current_generation=self._generation)
            eligible = sorted((state for state in self._states.values()
                               if after < state.generation <= upper), key=lambda state: state.generation)
            selected, more = eligible[:limit], len(eligible) > limit
            rows = [{**self._row(state, now), 'ip_generation':state.generation} for state in selected]
            next_cursor = self._page_cursors.issue(selected[-1].generation, upper, expires) if more else None
            identity_truncated = sum(state.actor_overflow or state.session_overflow
                                     for state in self._states.values())
            return {'ips':rows, 'active_ips':len(self._states), 'has_more':more,
                'next_cursor':next_cursor, 'generation_watermark':upper,
                'inventory_page':True, 'inventory_consistency':'live-watermark',
                'cursor_expires_in_seconds':max(0.0, expires-now),
                'excluded_new_generations':sum(state.generation > upper for state in self._states.values()),
                'identity_history_truncated_ips':identity_truncated,
                'inflight_requests':len(self._inflight), 'observations_only':True,
                'enforcement_actions':0, 'automatic_normal_learning':False,
                'degraded':bool(self._totals['overflow_requests'] or self._totals['encoder_errors']
                                or self._totals['identity_errors'] or identity_truncated),
                **dict(self._totals),
                'scope':'Live process-local IP inventory. No atomic snapshot, IP enforcement or automatic learning.'}

    def summary(self):
        with self._lock:
            now = self._now()
            self._prune(now)
            rows = [self._row(state, now) for state in self._states.values()]
            identity_truncated = sum(row['identity_history_truncated'] for row in rows)
            return {'active_ips': len(rows), 'inflight_requests': len(self._inflight),
                'watch_ips': sum(row['attention'] == 'watch' for row in rows),
                'elevated_ips': sum(row['attention'] == 'elevated' for row in rows),
                'shared_ips': sum(row['shared_ip'] for row in rows),
                'unknown_read_operations': sum(row['unknown_read_operations'] for row in rows),
                'unknown_export_operations': sum(row['unknown_export_operations'] for row in rows),
                'unknown_requests': sum(row['unknown_requests'] for row in rows),
                'history_truncated_ips': sum(row['history_truncated'] for row in rows),
                'identity_history_truncated_ips': identity_truncated,
                'observations_only': True, 'enforcement_actions': 0, 'automatic_normal_learning': False,
                'degraded': bool(self._totals['overflow_requests'] or self._totals['encoder_errors']
                                 or self._totals['identity_errors'] or identity_truncated),
                **dict(self._totals)}
