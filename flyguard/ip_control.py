"""Opt-in, process-local control for registered protected HTTP requests.

Holds are operator intents, not attack classifications.  Cancellation is
cooperative: active records remain until finish(), and a hold cannot retract
bytes already sent.  Neither holds nor revision numbers survive a restart.
"""
from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass
import hashlib
import hmac
import ipaddress
import json
import math
import secrets
import threading
import time

from .cancellation import CancellationToken
from .client_ip import ClientIP


_MAX_INT = 2**63 - 1
_STAGES = ('admitted', 'inspecting', 'authorizing', 'releasing')
_SESSION_PREFIX = 'ips_'
_SESSION_DOMAIN = b'FlyGuard IP control session v1\0'


class IPControlDenied(PermissionError):
    def __init__(self):
        super().__init__('IP control denied.')


class IPControlUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('IP control unavailable.')


class IPControlRejected(ValueError):
    def __init__(self):
        super().__init__('IP control request rejected.')


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _text(value, maximum=256):
    return (type(value) is str and 0 < len(value) <= maximum
            and not any(ord(char) < 32 or ord(char) == 127 for char in value))


def _ip(value):
    if not _text(value, 64) or '%' in value:
        raise IPControlRejected() from None
    try:
        parsed = ipaddress.ip_address(value)
        if type(parsed) is ipaddress.IPv6Address and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped
        if parsed.is_unspecified or parsed.is_multicast:
            raise ValueError
        return str(parsed)
    except (ValueError, TypeError):
        raise IPControlRejected() from None


def _session(value):
    if value is None:
        return None
    if (type(value) is not str or len(value) != 68 or not value.startswith(_SESSION_PREFIX)
            or any(char not in '0123456789abcdef' for char in value[4:])):
        raise IPControlRejected() from None
    return value


@dataclass(frozen=True)
class IPControlConfig:
    enabled: bool = False
    max_holds: int = 2048
    max_requests: int = 4096
    max_requests_per_ip: int = 64
    max_history: int = 256
    max_hold_seconds: int = 300

    def __post_init__(self):
        if (type(self.enabled) is not bool or not _integer(self.max_holds, 1, 65536)
                or not _integer(self.max_requests, 1, 65536)
                or not _integer(self.max_requests_per_ip, 1, 65536)
                or not _integer(self.max_history, 1, 4096)
                or not _integer(self.max_hold_seconds, 1, 86400)):
            raise IPControlRejected() from None


class IPControlTicket:
    """Host-local identity handle.  It is neither a credential nor a wire token."""
    __slots__ = ()

    def __repr__(self):
        return 'IPControlTicket(<host-local>)'

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError('IPControlTicket cannot be serialized') from None

    def __copy__(self):
        raise TypeError('IPControlTicket cannot be copied') from None

    def __deepcopy__(self, _memo):
        raise TypeError('IPControlTicket cannot be copied') from None


@dataclass
class _Active:
    request_ref: str
    ip: str
    session_ref: str
    path: str
    started: float
    token: CancellationToken
    stage: str = 'admitted'
    cancelled: bool = False


@dataclass(frozen=True)
class _Hold:
    ip: str
    session_ref: str | None
    revision: int
    started: float
    expires: float


class IPControl:
    def __init__(self, config=None, clock=time.monotonic):
        if config is None:
            config = IPControlConfig()
        if type(config) is not IPControlConfig or not callable(clock):
            raise IPControlRejected() from None
        self.config = IPControlConfig(**asdict(config))
        self._clock = clock
        self._key = secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._active = OrderedDict()
        self._per_ip = Counter()
        self._holds = {}
        self._recent = deque(maxlen=self.config.max_history)
        self._revision = 0
        self._last_time = None
        self._totals = Counter({'admitted_requests': 0, 'finished_requests': 0,
            'hold_commands': 0, 'resume_commands': 0, 'expired_holds': 0,
            'finish_clock_errors': 0, 'finish_metadata_errors': 0})

    def _time(self):
        try:
            value = self._clock()
            if type(value) not in (int, float) or not math.isfinite(value):
                raise ValueError
            return float(value)
        except Exception:
            raise IPControlUnavailable() from None

    def _time_locked(self, now, *, update=True):
        # Calls sample their clock before taking the registry lock.  Clamp to
        # the last admitted time so lock acquisition order cannot manufacture
        # a clock fault or resurrect an expired hold.  check() does not update.
        if self._last_time is not None:
            now = max(now, self._last_time)
        if update:
            self._last_time = now
        return now

    def _prune_locked(self, now):
        expired = [key for key, hold in self._holds.items() if hold.expires <= now]
        for key in expired:
            del self._holds[key]
        self._totals['expired_holds'] += len(expired)

    def session_reference(self, principal):
        try:
            values = [principal.tenant, principal.actor, principal.session]
            if not all(_text(value) for value in values):
                raise ValueError
            payload = json.dumps(values, separators=(',', ':'), ensure_ascii=True).encode('ascii')
            return _SESSION_PREFIX + hmac.new(self._key, _SESSION_DOMAIN + payload,
                                               hashlib.sha256).hexdigest()
        except Exception:
            raise IPControlUnavailable() from None

    @staticmethod
    def _matches(record, ip, session_ref):
        return record.ip == ip and (session_ref is None or record.session_ref == session_ref)

    def _held_locked(self, ip, session_ref, now):
        return any(hold is not None and hold.expires > now for hold in (
            self._holds.get((ip, None)), self._holds.get((ip, session_ref))))

    def _record_locked(self, ticket):
        if type(ticket) is not IPControlTicket or ticket not in self._active:
            raise IPControlUnavailable() from None
        return self._active[ticket]

    def _check_locked(self, ticket, now):
        now = self._time_locked(now, update=False)
        record = self._record_locked(ticket)
        if record.cancelled or record.token.is_cancelled or self._held_locked(record.ip, record.session_ref, now):
            raise IPControlDenied() from None
        return record

    def begin(self, client, principal, *, path='<unregistered>'):
        if not self.config.enabled:
            return None
        if (type(client) is not ClientIP or not _text(path) or '?' in path or '#' in path
                or '\\' in path or not (path.startswith('/') or path == '<unregistered>')):
            raise IPControlUnavailable() from None
        try:
            address = _ip(client.address)
        except IPControlRejected:
            raise IPControlUnavailable() from None
        session_ref = self.session_reference(principal)
        now = self._time()
        with self._lock:
            now = self._time_locked(now)
            self._prune_locked(now)
            if self._held_locked(address, session_ref, now):
                raise IPControlDenied() from None
            if (len(self._active) >= self.config.max_requests
                    or self._per_ip[address] >= self.config.max_requests_per_ip):
                raise IPControlUnavailable() from None
            ticket = IPControlTicket()
            self._active[ticket] = _Active('ipr_' + secrets.token_hex(16), address,
                session_ref, path, now, CancellationToken())
            self._per_ip[address] += 1
            self._totals['admitted_requests'] += 1
            return ticket

    def token(self, ticket):
        if not self.config.enabled and ticket is None:
            return None
        with self._lock:
            return self._record_locked(ticket).token

    def check(self, ticket):
        if not self.config.enabled and ticket is None:
            return None
        now = self._time()
        with self._lock:
            self._check_locked(ticket, now)
        return None

    def advance(self, ticket, stage):
        if not self.config.enabled and ticket is None:
            return None
        if type(stage) is not str or stage not in _STAGES[1:]:
            raise IPControlRejected() from None
        now = self._time()
        with self._lock:
            record = self._check_locked(ticket, now)
            if _STAGES.index(stage) < _STAGES.index(record.stage):
                raise IPControlRejected() from None
            self._time_locked(now)
            record.stage = stage
        return None

    @staticmethod
    def _public_active(record):
        return {'request_ref': record.request_ref, 'ip': record.ip, 'session_ref': record.session_ref,
            'path': record.path, 'stage': record.stage, 'started': record.started,
            'cancelled': record.cancelled or record.token.is_cancelled}

    def finish(self, ticket, *, released_bytes=0, decision_id=None, code=None):
        # Cleanup must not depend on the clock or optional diagnostic metadata.
        if not self.config.enabled and ticket is None:
            return None
        try:
            now = self._time()
        except IPControlUnavailable:
            now = None
        metadata_valid = ((released_bytes is None or _integer(released_bytes, 0, _MAX_INT))
            and (decision_id is None or _integer(decision_id, 1, _MAX_INT))
            and (code is None or _text(code, 80)))
        with self._lock:
            if type(ticket) is not IPControlTicket:
                return None
            record = self._active.pop(ticket, None)
            if record is None:
                return None
            self._per_ip[record.ip] -= 1
            if not self._per_ip[record.ip]:
                del self._per_ip[record.ip]
            if now is None:
                self._totals['finish_clock_errors'] += 1
            else:
                now = self._time_locked(now)
            if not metadata_valid:
                released_bytes, decision_id, code = None, None, None
                self._totals['finish_metadata_errors'] += 1
            result = {**self._public_active(record), 'finished': now,
                'clock_available': now is not None, 'released_bytes': released_bytes,
                'receipt_known': released_bytes is not None, 'decision_id': decision_id, 'code': code}
            self._recent.append(result)
            self._totals['finished_requests'] += 1
            return dict(result)

    def _receipt(self, hold, affected, action):
        try:
            now = self._time()
        except IPControlUnavailable:
            now = None
        with self._lock:
            if now is not None:
                now = self._time_locked(now, update=False)
            remaining = sum(self._matches(record, hold.ip, hold.session_ref)
                            for record in self._active.values())
            current = self._holds.get((hold.ip, hold.session_ref))
            return {'action': action, 'ip': hold.ip, 'session_ref': hold.session_ref,
                'revision': hold.revision, 'affected_requests': affected, 'active_requests': remaining,
                'quiesced': remaining == 0,
                'remaining_seconds': 0.0 if action == 'resume' else (
                    None if now is None else max(0.0, hold.expires - now)),
                'hold_active': None if now is None else current is hold and hold.expires > now,
                'clock_available': now is not None, 'process_local': True, 'durable': False}

    def hold(self, ip, *, session_ref=None, seconds=60):
        if not self.config.enabled:
            raise IPControlUnavailable() from None
        address, session_ref = _ip(ip), _session(session_ref)
        if (type(seconds) not in (int, float)
                or not 0 < seconds <= self.config.max_hold_seconds):
            raise IPControlRejected() from None
        now = self._time()
        with self._lock:
            now = self._time_locked(now)
            expires = now + seconds
            if not math.isfinite(expires) or expires <= now:
                raise IPControlUnavailable() from None
            self._prune_locked(now)
            key = (address, session_ref)
            if key not in self._holds and len(self._holds) >= self.config.max_holds:
                raise IPControlUnavailable() from None
            self._revision += 1
            hold = _Hold(address, session_ref, self._revision, now, expires)
            self._holds[key] = hold
            records = [record for record in self._active.values()
                       if self._matches(record, address, session_ref)]
            for record in records:
                # Sticky before callbacks: even a racing resume cannot revive
                # a request captured by this operator hold.
                record.cancelled = True
            self._totals['hold_commands'] += 1
        for record in records:
            record.token.cancel()
        return self._receipt(hold, len(records), 'hold')

    def resume(self, ip, *, session_ref=None, expected_revision):
        if not self.config.enabled:
            raise IPControlUnavailable() from None
        address, session_ref = _ip(ip), _session(session_ref)
        if not _integer(expected_revision, 1, _MAX_INT):
            raise IPControlRejected() from None
        now = self._time()
        with self._lock:
            now = self._time_locked(now)
            self._prune_locked(now)
            key = (address, session_ref)
            hold = self._holds.get(key)
            if hold is None or hold.revision != expected_revision:
                raise IPControlRejected() from None
            del self._holds[key]
            self._totals['resume_commands'] += 1
        return self._receipt(hold, 0, 'resume')

    def _counts_locked(self):
        return {'enabled': self.config.enabled, 'active_requests': len(self._active),
            'held_scopes': len(self._holds), 'recent_count': len(self._recent),
            'cancelled_active_requests': sum(record.cancelled or record.token.is_cancelled
                                            for record in self._active.values()),
            'process_local': True, 'durable': False, **dict(self._totals)}

    def summary(self):
        now = self._time() if self.config.enabled else None
        with self._lock:
            if now is not None:
                now = self._time_locked(now)
                self._prune_locked(now)
            return self._counts_locked()

    def snapshot(self, limit=100):
        if not _integer(limit, 1, 200):
            raise IPControlRejected() from None
        now = self._time() if self.config.enabled else None
        with self._lock:
            if now is not None:
                now = self._time_locked(now)
                self._prune_locked(now)
            active = list(self._active.values())
            holds = sorted(self._holds.values(), key=lambda hold: hold.revision, reverse=True)
            recent = list(reversed(self._recent))
            truncated = {'active_truncated': len(active) > limit, 'holds_truncated': len(holds) > limit,
                         'recent_truncated': len(recent) > limit}
            return {**self._counts_locked(), 'active': [self._public_active(record) for record in active[:limit]],
                'holds': [{'ip': hold.ip, 'session_ref': hold.session_ref, 'revision': hold.revision,
                    'started': hold.started, 'remaining_seconds': max(0.0, hold.expires - now)}
                    for hold in holds[:limit]],
                'recent': [dict(row) for row in recent[:limit]], **truncated,
                'has_more': any(truncated.values())}
