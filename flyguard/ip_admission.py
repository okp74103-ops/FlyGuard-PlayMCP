"""Opt-in, process-local pre-release review of protected request attempts.

Scopes bind canonical IP plus server-authenticated tenant/actor/session.
Counts reserve attempts, not received bytes. Review requests cooperative
cancellation of registered I/O; partial receipt can remain unknown. It never
bans an entire NAT or changes authority or learning. Opt-in checkpoint restore
recovers conservative review holds, never active I/O or attempt histories.
"""
from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass, field, fields
import hashlib
import hmac
import ipaddress
import json
import math
import secrets
import threading
import time

from .client_ip import ClientIP
from .cancellation import CancellationToken
from .models import Operation


_MAX_INT = 2**63 - 1
_SPLIT = 'ip_admission_split_review'
_BULK = 'ip_admission_bulk_review'
_HISTORY = 'ip_admission_history_review'
_CODES = frozenset((_SPLIT, _BULK, _HISTORY))
_DOMAIN = b'FlyGuard IP admission scope v1\0'
_POLICY_DOMAIN = b'FlyGuard IP admission policy v1\0'
_MAX_EPOCH = 2**53


class IPAdmissionHeld(PermissionError):
    def __init__(self, code, evidence=None, checkpoint=None):
        if type(code) is not str or code not in _CODES:
            raise ValueError('Invalid IP admission review code.') from None
        if evidence is not None and (type(evidence) is not IPReviewEvidence or evidence.code != code):
            raise ValueError('Invalid IP review evidence.') from None
        if checkpoint is not None and (type(checkpoint) is not IPReviewCheckpoint or evidence is None
                or checkpoint.review_ref != evidence.review_ref or checkpoint.scope_ref != evidence.scope_ref
                or checkpoint.ip != evidence.ip):
            raise ValueError('Invalid IP review checkpoint.') from None
        self.code = code
        self.evidence = evidence
        self.checkpoint = checkpoint
        super().__init__('IP admission requires review.')


class IPAdmissionUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('IP admission unavailable.')


def _integer(value, lower=1, upper=_MAX_INT):
    return type(value) is int and lower <= value <= upper


def _seconds(value, maximum):
    return type(value) in (int, float) and 0 < value <= maximum


def _text(value):
    return (type(value) is str and 0 < len(value) <= 256
            and not any(ord(char) < 32 or ord(char) == 127 for char in value))


def _reference(value, prefix, digits):
    return (type(value) is str and len(value) == len(prefix) + digits and value.startswith(prefix)
            and all(char in '0123456789abcdef' for char in value[len(prefix):]))


def _epoch(value, *, allow_zero=False):
    return (type(value) in (int, float) and (0 <= value if allow_zero else 0 < value)
            and value <= _MAX_EPOCH)


@dataclass(frozen=True, slots=True, repr=False)
class IPReviewEvidence:
    """Captured host metadata: not authority, a permit, or proof of receipt."""
    review_ref: str
    scope_ref: str
    ip: str
    code: str
    trigger_action: str
    trigger_amount: int
    attempted_requests: int
    attempted_bytes: int
    small_requests: int
    small_bytes: int
    active_requests: int
    cancel_requested_requests: int
    window_seconds: float
    review_seconds: float
    history_limited: bool

    def __post_init__(self):
        counts = (self.attempted_requests, self.small_requests, self.active_requests,
                  self.cancel_requested_requests)
        if (not _reference(self.review_ref, 'iprv_', 32)
                or not _reference(self.scope_ref, 'ipa_', 64)
                or type(self.ip) is not str or not 0 < len(self.ip) <= 64 or '%' in self.ip
                or type(self.code) is not str or self.code not in _CODES
                or type(self.trigger_action) is not str or self.trigger_action not in ('read', 'export')
                or not _integer(self.trigger_amount, 0)
                or not all(_integer(value, 0, 4096) for value in counts)
                or not _integer(self.attempted_bytes, 0, 4096 * _MAX_INT)
                or not _integer(self.small_bytes, 0, 4096 * _MAX_INT)
                or self.small_requests > self.attempted_requests
                or self.small_bytes > self.attempted_bytes
                or self.active_requests > self.attempted_requests
                or self.cancel_requested_requests != self.active_requests
                or not _seconds(self.window_seconds, 86400)
                or not _seconds(self.review_seconds, 86400)
                or type(self.history_limited) is not bool):
            raise ValueError('Invalid IP review evidence.') from None
        try:
            address = ipaddress.ip_address(self.ip)
            if type(address) is ipaddress.IPv6Address and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if str(address) != self.ip or address.is_unspecified or address.is_multicast:
                raise ValueError
        except (ValueError, TypeError):
            raise ValueError('Invalid IP review evidence.') from None

    def __repr__(self):
        return 'IPReviewEvidence(<host-metadata>)'

    __str__ = __repr__


@dataclass(frozen=True, slots=True, repr=False)
class IPReviewCheckpoint:
    """Host recovery metadata, not a permit or evidence of data receipt."""
    review_ref: str
    scope_ref: str
    ip: str
    scope_key_sha256: str
    policy_fingerprint: str
    captured_wall: float
    review_until_wall: float
    recovery_until_wall: float

    def __post_init__(self):
        if (not _reference(self.review_ref, 'iprv_', 32)
                or not _reference(self.scope_ref, 'ipa_', 64)
                or not _reference(self.scope_key_sha256, '', 64)
                or not _reference(self.policy_fingerprint, '', 64)
                or type(self.ip) is not str or not 0 < len(self.ip) <= 64 or '%' in self.ip
                or not _epoch(self.captured_wall) or not _epoch(self.review_until_wall)
                or not _epoch(self.recovery_until_wall)
                or not self.captured_wall < self.review_until_wall <= self.recovery_until_wall):
            raise ValueError('Invalid IP review checkpoint.') from None
        try:
            address = ipaddress.ip_address(self.ip)
            if type(address) is ipaddress.IPv6Address and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if str(address) != self.ip or address.is_unspecified or address.is_multicast:
                raise ValueError
        except (ValueError, TypeError):
            raise ValueError('Invalid IP review checkpoint.') from None

    def __repr__(self):
        return 'IPReviewCheckpoint(<host-metadata>)'

    __str__ = __repr__


@dataclass(frozen=True)
class IPAdmissionConfig:
    enabled: bool = False
    persist_reviews: bool = False
    window_seconds: float = 60
    idle_ttl_seconds: float = 900
    review_seconds: float = 15
    max_scopes: int = 2048
    max_events_per_scope: int = 128
    max_active: int = 4096
    split_requests: int = 8
    small_request_bytes: int = 256
    split_bytes: int = 256
    bulk_bytes: int = 8192

    def __post_init__(self):
        if (type(self.enabled) is not bool or type(self.persist_reviews) is not bool
                or (self.persist_reviews and not self.enabled) or not _seconds(self.window_seconds, 86400)
                or not _seconds(self.idle_ttl_seconds, 604800)
                or not _seconds(self.review_seconds, 86400)
                or self.idle_ttl_seconds < self.window_seconds
                or not _integer(self.max_scopes, 1, 65536)
                or not _integer(self.max_events_per_scope, 1, 4096)
                or not _integer(self.max_active, 1, 65536)
                or not _integer(self.split_requests, 1, 65536)
                or not _integer(self.small_request_bytes)
                or not _integer(self.split_bytes) or not _integer(self.bulk_bytes)):
            raise ValueError('Invalid IP admission configuration.') from None


def validate_admission_config(config=None):
    if config is None:
        config = IPAdmissionConfig()
    if type(config) is not IPAdmissionConfig:
        raise ValueError('Invalid IP admission configuration.') from None
    return IPAdmissionConfig(**asdict(config))


def admission_policy_fingerprint(config):
    validated = validate_admission_config(config)
    payload = json.dumps(asdict(validated), sort_keys=True, separators=(',', ':'),
                         ensure_ascii=True, allow_nan=False).encode('ascii')
    return hashlib.sha256(_POLICY_DOMAIN + payload).hexdigest()


class IPAdmissionTicket:
    """Host-local identity handle, not a credential or a reusable permit."""
    __slots__ = ()

    def __repr__(self):
        return 'IPAdmissionTicket(<host-local>)'

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError('IPAdmissionTicket cannot be serialized') from None

    def __copy__(self):
        raise TypeError('IPAdmissionTicket cannot be copied') from None

    def __deepcopy__(self, _memo):
        raise TypeError('IPAdmissionTicket cannot be copied') from None


@dataclass
class _Event:
    at: float
    amount: int
    action: str
    active: bool = False


@dataclass
class _Scope:
    ip: str
    scope_ref: str
    last_seen: float
    events: deque = field(default_factory=deque)
    active: set = field(default_factory=set)
    review_until: float = float('-inf')
    history_until: float = float('-inf')
    review_code: str | None = None
    evidence: IPReviewEvidence | None = None
    checkpoint: IPReviewCheckpoint | None = None
    recovery_until: float = float('-inf')
    recovered_from_incomplete: bool = False
    shared_generation_event_id: int = 0


@dataclass
class _Pending:
    scope: _Scope
    event: _Event
    token: CancellationToken = field(default_factory=CancellationToken)
    blocked_code: str | None = None
    blocked_evidence: IPReviewEvidence | None = None
    blocked_checkpoint: IPReviewCheckpoint | None = None


class IPAdmission:
    def __init__(self, config=None, clock=time.monotonic, *, scope_key=None, wall_clock=time.time):
        self.config = validate_admission_config(config)
        if (not callable(clock) or not callable(wall_clock)
                or (scope_key is not None and (type(scope_key) is not bytes or len(scope_key) != 32))
                or (self.config.persist_reviews and scope_key is None)):
            raise ValueError('Invalid IP admission configuration.') from None
        self._clock = clock
        self._wall_clock = wall_clock
        self._key = secrets.token_bytes(32) if scope_key is None else scope_key
        self._key_sha256 = hashlib.sha256(self._key).hexdigest()
        self._policy_fingerprint = admission_policy_fingerprint(self.config)
        self._lock = threading.RLock()
        self._scopes = OrderedDict()
        self._active = {}
        self._last_time = None
        self._wall_floor = 0.0
        self._restore_done = False
        self._totals = Counter({'admission_attempts': 0, 'admitted_requests': 0,
            'held_requests': 0, 'capacity_refusals': 0, 'history_overflows': 0,
            'review_intents': 0, 'finished_requests': 0, 'expired_scopes': 0,
            'live_releases_applied': 0, 'live_releases_skipped': 0,
            'shared_generation_transitions': 0, 'generation_cancel_requests': 0})

    def _time(self):
        try:
            now = self._clock()
            if type(now) not in (int, float) or not math.isfinite(now):
                raise ValueError
            return float(now)
        except Exception:
            raise IPAdmissionUnavailable() from None

    def _wall_time(self):
        try:
            now = self._wall_clock()
            if not _epoch(now):
                raise ValueError
            return float(now)
        except Exception:
            raise IPAdmissionUnavailable() from None

    def _now_locked(self, now, *, update=True):
        # Clock sampling is outside the registry lock.  Different acquisition
        # order cannot manufacture a regression or resurrect expired history.
        if self._last_time is not None:
            now = max(now, self._last_time)
        if update:
            self._last_time = now
        return now

    @staticmethod
    def _expiry(now, seconds):
        expires = now + seconds
        if not math.isfinite(expires) or expires <= now:
            raise IPAdmissionUnavailable() from None
        return expires

    def _scope_identity(self, client, principal, op):
        try:
            if type(client) is not ClientIP or not _text(client.address) or '%' in client.address:
                raise ValueError
            address = ipaddress.ip_address(client.address)
            if type(address) is ipaddress.IPv6Address and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if address.is_unspecified or address.is_multicast:
                raise ValueError
            values = [principal.tenant, principal.actor, principal.session]
            if not all(_text(value) for value in values):
                raise ValueError
            if any(type(value) is not str for value in (op.tenant, op.actor, op.session)):
                raise ValueError
            if values != [op.tenant, op.actor, op.session]:
                raise ValueError
            address = str(address)
            payload = json.dumps([address, *values], separators=(',', ':'), ensure_ascii=True).encode('ascii')
            reference = 'ipa_' + hmac.new(self._key, _DOMAIN + payload, hashlib.sha256).hexdigest()
            return address, reference
        except Exception:
            raise IPAdmissionUnavailable() from None

    def review_scope(self, client, principal, op):
        """Identify a trusted host query without admitting or creating work.

        The handler owns protection classification and authority checks. A
        scope identifier is not a grant; this lookup performs no I/O, clock
        sampling, cancellation, pruning or counter changes, even for public
        metadata whose identity still has to match the authenticated caller.
        """
        if (not self.config.enabled or not self.config.persist_reviews or type(op) is not Operation
                or type(op.classification) is not str or op.classification not in ('public', 'internal', 'restricted')
                or type(op.action) is not str or op.action not in ('read', 'export')
                or (op.source_bytes is not None and not _integer(op.source_bytes, 0))):
            raise IPAdmissionUnavailable() from None
        return self._scope_identity(client, principal, op)

    def ticket_scope(self, ticket):
        """Read an active host ticket's scope, including a retired generation.

        Existing pending records retain their scope after a live release.
        Reading it neither changes their sticky refusal nor cancels any I/O.
        """
        if type(ticket) is not IPAdmissionTicket:
            raise IPAdmissionUnavailable() from None
        with self._lock:
            pending = self._active.get(ticket)
            if pending is None:
                raise IPAdmissionUnavailable() from None
            return (pending.scope.ip, pending.scope.scope_ref)

    def _generation_scope(self, scope):
        if not self.config.enabled or not self.config.persist_reviews:
            raise IPAdmissionUnavailable() from None
        try:
            if (type(scope) is not tuple or len(scope) != 2 or type(scope[0]) is not str
                    or not 0 < len(scope[0]) <= 64 or '%' in scope[0]
                    or not _reference(scope[1], 'ipa_', 64)):
                raise ValueError
            address = ipaddress.ip_address(scope[0])
            if type(address) is ipaddress.IPv6Address and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if str(address) != scope[0] or address.is_unspecified or address.is_multicast:
                raise ValueError
        except (ValueError, TypeError):
            raise IPAdmissionUnavailable() from None
        return scope

    def _generation_pair(self, scope, evidence, checkpoint):
        evidence = self._release_evidence(evidence)
        if type(checkpoint) is not IPReviewCheckpoint:
            raise IPAdmissionUnavailable() from None
        try:
            checkpoint = IPReviewCheckpoint(**{item.name:getattr(checkpoint, item.name)
                                               for item in fields(IPReviewCheckpoint)})
        except (ValueError, TypeError, OverflowError, AttributeError):
            raise IPAdmissionUnavailable() from None
        if (scope != (evidence.ip, evidence.scope_ref)
                or checkpoint.review_ref != evidence.review_ref
                or (checkpoint.ip, checkpoint.scope_ref) != scope
                or checkpoint.scope_key_sha256 != self._key_sha256
                or checkpoint.policy_fingerprint != self._policy_fingerprint
                or checkpoint.review_until_wall != checkpoint.captured_wall + evidence.review_seconds
                or checkpoint.recovery_until_wall != checkpoint.captured_wall
                    + max(evidence.window_seconds, evidence.review_seconds)):
            raise IPAdmissionUnavailable() from None
        return evidence, checkpoint

    def verify_local_review(self, evidence, checkpoint):
        """Detach the exact current local hold for a trusted peer publisher.

        This is neither a grant nor publication. Clock callbacks run before
        taking the registry lock; no I/O, cancellation or learning occurs.
        """
        if type(evidence) is not IPReviewEvidence:
            raise IPAdmissionUnavailable() from None
        scope_key = self._generation_scope((evidence.ip, evidence.scope_ref))
        evidence, checkpoint = self._generation_pair(scope_key, evidence, checkpoint)
        sampled = self._time()
        with self._lock:
            now = self._now_locked(sampled, update=False)
            scope = self._scopes.get(scope_key[1])
            if (scope is None or scope.ip != scope_key[0]
                    or scope.evidence != evidence or scope.checkpoint != checkpoint
                    or self._code(scope, now) != evidence.code):
                raise IPAdmissionUnavailable() from None
            return evidence, checkpoint

    def _local_generation_candidate(self, scope):
        """Detach one current RAM hold for a trusted fresh-request coordinator."""
        if self._lock._is_owned():
            raise IPAdmissionUnavailable() from None
        scope = self._generation_scope(scope)
        for _ in range(3):
            with self._lock:
                if len(self._scopes)>self.config.max_scopes:
                    raise IPAdmissionUnavailable() from None
                current = self._scopes.get(scope[1])
                if current is None:
                    return None
                if current.ip!=scope[0] or not _integer(current.shared_generation_event_id,0):
                    raise IPAdmissionUnavailable() from None
                if current.evidence is None or current.checkpoint is None or current.review_code is None:
                    if (current.evidence is None and current.checkpoint is None and current.review_code is None
                            and all(type(value) is float and value==float('-inf') for value in
                                (current.review_until,current.history_until,current.recovery_until))):
                        # Synchronization is not admission: a structural no-op
                        # needs no clock/proof I/O. Ordinary final guards remain.
                        return None
                    raise IPAdmissionUnavailable() from None
                floor = self._wall_floor
                if not _epoch(floor,allow_zero=True):
                    raise IPAdmissionUnavailable() from None
            sampled,wall = self._time(),self._wall_time()
            with self._lock:
                if (wall<floor or not _epoch(self._wall_floor,allow_zero=True)
                        or self._wall_floor<floor or len(self._scopes)>self.config.max_scopes):
                    # Below the floor known BEFORE sampling is a real invalid
                    # observation, not a later thread's legitimate advance.
                    raise IPAdmissionUnavailable() from None
                if wall<self._wall_floor:
                    # Another capture advanced the floor after our sample.
                    # Resample outside the lock, with a new known baseline.
                    continue
                now = self._now_locked(sampled,update=False)
                current = self._scopes.get(scope[1])
                if current is None:
                    return None
                if current.ip!=scope[0] or not _integer(current.shared_generation_event_id,0):
                    raise IPAdmissionUnavailable() from None
                code = self._code(current,now)
                if code is None:
                    return None
                evidence,checkpoint = self._generation_pair(scope,current.evidence,current.checkpoint)
                if evidence.code!=code or checkpoint.captured_wall>wall:
                    raise IPAdmissionUnavailable() from None
                return evidence,checkpoint,current.shared_generation_event_id
        raise IPAdmissionUnavailable() from None

    def _reconcile_generation_stop(self, scope, candidate, current_Main7fieldproof):
        """Retire exactly one reviewed RAM generation, never revive old work.

        The trusted caller has independently confirmed the exact durable
        control release and current Main approval. This private primitive is
        not authentication or a cross-worker fence and performs no I/O.
        """
        if self._lock._is_owned():
            raise IPAdmissionUnavailable() from None
        scope = self._generation_scope(scope)
        if (type(candidate) is not tuple or len(candidate)!=3
                or not _integer(candidate[2],0) or type(current_Main7fieldproof) is not dict):
            raise IPAdmissionUnavailable() from None
        evidence,checkpoint = self._generation_pair(scope,candidate[0],candidate[1])
        captured = candidate[2]
        generation,approved_evidence,approved_checkpoint = self._generation_proof(scope,current_Main7fieldproof)
        if generation<=captured:
            raise IPAdmissionUnavailable() from None
        for _ in range(3):
            with self._lock:
                floor = self._wall_floor
                if not _epoch(floor,allow_zero=True) or len(self._scopes)>self.config.max_scopes:
                    raise IPAdmissionUnavailable() from None
            sampled,wall = self._time(),self._wall_time()
            with self._lock:
                if (wall<floor or not _epoch(self._wall_floor,allow_zero=True)
                        or self._wall_floor<floor or len(self._scopes)>self.config.max_scopes):
                    raise IPAdmissionUnavailable() from None
                if wall<self._wall_floor:
                    # Only a floor advanced since this attempt began permits
                    # a bounded, lease-free retry. Never clamp a bad wall time.
                    continue
                now = self._now_locked(sampled,update=False)
                if wall<checkpoint.captured_wall or wall<approved_checkpoint.captured_wall:
                    raise IPAdmissionUnavailable() from None
                current = self._scopes.get(scope[1])
                if current is None:
                    return False
                if current.ip!=scope[0] or not _integer(current.shared_generation_event_id,0):
                    raise IPAdmissionUnavailable() from None
                if (current.evidence!=evidence or current.checkpoint!=checkpoint
                        or current.shared_generation_event_id!=captured
                        or self._code(current,now) is None):
                    return False
                if self._code(current,now)!=evidence.code:
                    raise IPAdmissionUnavailable() from None
                pending_records = []
                for pending in self._active.values():
                    old = pending.scope
                    if old.scope_ref!=scope[1]:
                        continue
                    if (old.ip!=scope[0] or not _integer(old.shared_generation_event_id,0)
                            or old.shared_generation_event_id>captured or type(pending.token) is not CancellationToken):
                        raise IPAdmissionUnavailable() from None
                    if pending.blocked_code is not None:
                        old_evidence,_ = self._generation_pair(scope,
                            pending.blocked_evidence,pending.blocked_checkpoint)
                        if old_evidence.code!=pending.blocked_code:
                            raise IPAdmissionUnavailable() from None
                    elif pending.blocked_evidence is not None or pending.blocked_checkpoint is not None:
                        raise IPAdmissionUnavailable() from None
                    pending_records.append(pending)
                replacement = _Scope(scope[0],scope[1],now,shared_generation_event_id=generation)
                cancellations = tuple(pending.token for pending in pending_records)
                for pending in pending_records:
                    if pending.blocked_code is None:
                        pending.blocked_code = evidence.code
                        pending.blocked_evidence,pending.blocked_checkpoint = evidence,checkpoint
                self._scopes[scope[1]] = replacement
                self._last_time = now
                self._wall_floor = max(self._wall_floor,wall)
                self._totals['shared_generation_transitions'] = min(_MAX_INT,
                    self._totals['shared_generation_transitions']+1)
                self._totals['generation_cancel_requests'] = min(_MAX_INT,
                    self._totals['generation_cancel_requests']+len(pending_records))
                break
        else:
            raise IPAdmissionUnavailable() from None
        # Sticky final fences already cover every old pending request, even
        # when an abort callback is slow or its host hook is unavailable.
        for token in cancellations:
            try:
                token.cancel()
            except Exception:
                pass
        return True

    def _shared_review_request(self, ticket, scope, action, amount, *, expected_generation):
        """Check a trusted preview's exact live request without clock or I/O."""
        scope = self._generation_scope(scope)
        if (type(ticket) is not IPAdmissionTicket or type(action) is not str
                or action not in ('read', 'export') or not _integer(amount, 0)
                or not _integer(expected_generation, 0)):
            raise IPAdmissionUnavailable() from None
        with self._lock:
            pending = self._active.get(ticket)
            if (pending is None or (pending.scope.ip, pending.scope.scope_ref) != scope
                    or self._scopes.get(scope[1]) is not pending.scope
                    or pending.scope.shared_generation_event_id != expected_generation
                    or pending.event.action != action or pending.event.amount != amount):
                raise IPAdmissionUnavailable() from None
            if pending.blocked_code is not None:
                evidence, checkpoint = self._generation_pair(scope,
                    pending.blocked_evidence, pending.blocked_checkpoint)
                if evidence.code != pending.blocked_code:
                    raise IPAdmissionUnavailable() from None
                return evidence, checkpoint
            return None

    def _apply_shared_review(self, ticket, scope, action, amount, evidence, checkpoint,
                             *, expected_generation):
        """Install a verified host preview; it is not an attempt reservation.

        Global active counts remain untracked in evidence. Actual local final
        fences are marked together, then callbacks run outside the core lock.
        Original capture deadlines are projected onto the local monotonic clock.
        """
        scope = self._generation_scope(scope)
        evidence, checkpoint = self._generation_pair(scope, evidence, checkpoint)
        sampled, wall = self._time(), self._wall_time()
        cancellations = ()
        with self._lock:
            previous = self._shared_review_request(ticket, scope, action, amount,
                expected_generation=expected_generation)
            now = self._now_locked(sampled, update=False)
            pending = self._active[ticket]
            current = pending.scope
            # A prior local refusal always keeps its original sticky source,
            # including a retry after the short peer deadline has passed.
            if previous is not None:
                return IPAdmissionHeld(previous[0].code, *previous)
            if (wall < self._wall_floor or wall < checkpoint.captured_wall
                    or wall >= checkpoint.review_until_wall):
                raise IPAdmissionUnavailable() from None
            old_code = self._code(current, now)
            if old_code is not None:
                old_evidence, old_checkpoint = self._generation_pair(scope,
                    current.evidence, current.checkpoint)
                if old_evidence.code != old_code:
                    raise IPAdmissionUnavailable() from None
                return IPAdmissionHeld(old_code,old_evidence,old_checkpoint)
            remaining = checkpoint.review_until_wall - wall
            review_until = self._expiry(now, remaining)
            history_until = current.history_until
            if evidence.history_limited:
                history_remaining = checkpoint.captured_wall + self.config.window_seconds - wall
                if history_remaining > 0:
                    history_until = max(history_until,self._expiry(now,history_remaining))
            records = tuple(self._active[handle] for handle in current.active)
            if any(type(record.token) is not CancellationToken or record.scope is not current
                   for record in records):
                raise IPAdmissionUnavailable() from None
            current.review_until, current.review_code = review_until,evidence.code
            current.evidence,current.checkpoint = evidence,checkpoint
            current.recovery_until = float('-inf')
            current.history_until = history_until
            current.recovered_from_incomplete = False
            self._wall_floor = max(self._wall_floor,wall)
            self._last_time = now
            for record in records:
                if record.blocked_code is None:
                    record.blocked_code = evidence.code
                    record.blocked_evidence,record.blocked_checkpoint = evidence,checkpoint
            cancellations = tuple(record.token for record in records)
            self._totals['review_intents'] += 1
            self._totals['held_requests'] += 1
        for token in cancellations:
            token.cancel()
        return IPAdmissionHeld(evidence.code,evidence,checkpoint)

    def _generation_proof(self, scope, proof):
        scope = self._generation_scope(scope)
        if proof is None:
            return 0, None, None
        if type(proof) is not dict:
            raise IPAdmissionUnavailable() from None
        proof = proof.copy()
        expected = frozenset(('evidence', 'checkpoint', 'checkpoint_event_id',
            'through_checkpoint_event_id', 'release_event_id', 'scope_key_sha256', 'policy_fingerprint'))
        if (proof.keys() != expected or not _reference(proof['scope_key_sha256'], '', 64)
                or proof['scope_key_sha256'] != self._key_sha256
                or not _reference(proof['policy_fingerprint'], '', 64)
                or proof['policy_fingerprint'] != self._policy_fingerprint):
            raise IPAdmissionUnavailable() from None
        basis, through, generation = (proof[name] for name in
            ('checkpoint_event_id', 'through_checkpoint_event_id', 'release_event_id'))
        if not all(_integer(value) for value in (basis, through, generation)) or not basis <= through < generation:
            raise IPAdmissionUnavailable() from None
        evidence, checkpoint = self._generation_pair(scope, proof['evidence'], proof['checkpoint'])
        return generation, evidence, checkpoint

    def prepare_generation(self, scope, proof):
        """Prepare a trusted host's independently verified release generation.

        A generation resets only nonheld history, once. Previously admitted
        work is fenced before callbacks run and retains its old scope/capacity.
        The caller must synchronize exact reviewed holds before this method;
        an unpublished or newer local hold cannot be cleared by an older proof.
        """
        generation, evidence, checkpoint = self._generation_proof(scope, proof)
        sampled = self._time()
        cancellations = ()
        with self._lock:
            now = self._now_locked(sampled, update=False)
            address, reference = scope
            current = self._scopes.get(reference)
            if current is not None and (current.ip != address
                    or not _integer(current.shared_generation_event_id, 0)
                    or current.shared_generation_event_id > generation):
                raise IPAdmissionUnavailable() from None
            pending_records = []
            for pending in self._active.values():
                old = pending.scope
                if old.scope_ref != reference:
                    continue
                if (old.ip != address or not _integer(old.shared_generation_event_id, 0)
                        or old.shared_generation_event_id > generation):
                    raise IPAdmissionUnavailable() from None
                if old.shared_generation_event_id < generation:
                    if type(pending.token) is not CancellationToken:
                        raise IPAdmissionUnavailable() from None
                    if pending.blocked_code is not None:
                        if type(pending.blocked_code) is not str or pending.blocked_code not in _CODES:
                            raise IPAdmissionUnavailable() from None
                        old_evidence, _ = self._generation_pair(scope,
                            pending.blocked_evidence, pending.blocked_checkpoint)
                        if old_evidence.code != pending.blocked_code:
                            raise IPAdmissionUnavailable() from None
                    elif pending.blocked_evidence is not None or pending.blocked_checkpoint is not None:
                        raise IPAdmissionUnavailable() from None
                    pending_records.append(pending)
            if current is not None and current.shared_generation_event_id == generation:
                return generation
            if current is not None and self._code(current, now) is not None:
                raise IPAdmissionUnavailable() from None
            self._prune_locked(now)
            if reference not in self._scopes and len(self._scopes) >= self.config.max_scopes:
                raise IPAdmissionUnavailable() from None
            replacement = _Scope(address, reference, now, shared_generation_event_id=generation)
            cancellations = tuple(pending.token for pending in pending_records)
            # No token callback runs until every old-generation request is
            # sticky blocked and the complete replacement scope is installed.
            for pending in pending_records:
                if pending.blocked_code is None:
                    pending.blocked_code = evidence.code
                    pending.blocked_evidence, pending.blocked_checkpoint = evidence, checkpoint
            self._scopes[reference] = replacement
            self._last_time = now
            self._totals['shared_generation_transitions'] = min(_MAX_INT,
                self._totals['shared_generation_transitions'] + (generation > 0))
            # Count control requests, not confirmed transport interruption.
            self._totals['generation_cancel_requests'] = min(_MAX_INT,
                self._totals['generation_cancel_requests'] + len(pending_records))
        for token in cancellations:
            token.cancel()
        return generation

    def check_generation(self, ticket, proof):
        """Read a pending generation without clocks, writes or cancellation.

        Call the ordinary check first. A newer approved release requires a
        fresh request; this comparison never revives a cancelled old request.
        """
        if type(ticket) is not IPAdmissionTicket:
            raise IPAdmissionUnavailable() from None
        with self._lock:
            pending = self._active.get(ticket)
            if pending is None:
                raise IPAdmissionUnavailable() from None
            scope = (pending.scope.ip, pending.scope.scope_ref)
        # Validation copies host snapshots before reacquiring the gate lock.
        generation, evidence, checkpoint = self._generation_proof(scope, proof)
        with self._lock:
            if self._active.get(ticket) is not pending:
                raise IPAdmissionUnavailable() from None
            current = pending.scope.shared_generation_event_id
            if not _integer(current, 0) or current > generation:
                raise IPAdmissionUnavailable() from None
            if current < generation:
                raise IPAdmissionHeld(evidence.code, evidence=evidence, checkpoint=checkpoint) from None
        return None

    def _prune_locked(self, now):
        floor = now - self.config.window_seconds
        expired = []
        for key, scope in self._scopes.items():
            scope.events = deque(event for event in scope.events if event.active or event.at > floor)
            if (not scope.active and scope.last_seen + self.config.idle_ttl_seconds <= now
                    and scope.review_until <= now and scope.history_until <= now
                    and scope.recovery_until <= now):
                expired.append(key)
        for key in expired:
            del self._scopes[key]
        self._totals['expired_scopes'] += len(expired)

    @staticmethod
    def _code(scope, now):
        if scope.recovery_until > now:
            return scope.review_code
        if scope.history_until > now:
            return _HISTORY
        if scope.review_until > now:
            return scope.review_code
        return None

    def _review_locked(self, scope, now, code, *, trigger_action, trigger_amount, wall_sample=None):
        expires = self._expiry(now, self.config.review_seconds)
        pending_records = tuple(self._active[ticket] for ticket in scope.active)
        counts = self._metrics_locked(scope, now)
        evidence = IPReviewEvidence(review_ref='iprv_' + secrets.token_hex(16),
            scope_ref=scope.scope_ref, ip=scope.ip, code=code, trigger_action=trigger_action,
            trigger_amount=trigger_amount, attempted_requests=counts['attempted_requests'],
            attempted_bytes=counts['attempted_bytes'], small_requests=counts['small_requests'],
            small_bytes=counts['small_bytes'], active_requests=len(pending_records),
            cancel_requested_requests=len(pending_records), window_seconds=self.config.window_seconds,
            review_seconds=self.config.review_seconds, history_limited=scope.history_until > now)
        checkpoint = None
        if self.config.persist_reviews:
            if not _epoch(wall_sample) or wall_sample < self._wall_floor:
                raise IPAdmissionUnavailable() from None
            try:
                checkpoint = IPReviewCheckpoint(review_ref=evidence.review_ref,
                    scope_ref=scope.scope_ref, ip=scope.ip, scope_key_sha256=self._key_sha256,
                    policy_fingerprint=self._policy_fingerprint, captured_wall=wall_sample,
                    review_until_wall=wall_sample + self.config.review_seconds,
                    recovery_until_wall=wall_sample + max(self.config.window_seconds, self.config.review_seconds))
            except ValueError:
                raise IPAdmissionUnavailable() from None
        scope.review_until, scope.review_code, scope.evidence = expires, code, evidence
        scope.checkpoint, scope.recovery_until = checkpoint, float('-inf')
        scope.recovered_from_incomplete = False
        if checkpoint is not None:
            self._wall_floor = max(self._wall_floor, checkpoint.captured_wall)
        for pending in pending_records:
            if pending.blocked_code is None:
                pending.blocked_code = code
                pending.blocked_evidence = evidence
                pending.blocked_checkpoint = checkpoint
        self._totals['review_intents'] += 1
        # All final-admission fences are sticky before any callback can run.
        # The caller cancels this stable snapshot after releasing the lock.
        return tuple(pending.token for pending in pending_records)

    def _metrics_locked(self, scope, now):
        events = scope.events
        small = [event for event in events if event.amount <= self.config.small_request_bytes]
        outside = [event for event in events if event.active and event.at <= now - self.config.window_seconds]
        blocked = sum(self._active[ticket].blocked_code is not None for ticket in scope.active)
        return {'attempted_requests': len(events), 'attempted_bytes': sum(event.amount for event in events),
            'small_requests': len(small), 'small_bytes': sum(event.amount for event in small),
            'read_attempts': sum(event.action == 'read' for event in events),
            'export_attempts': sum(event.action == 'export' for event in events),
            'active_requests': len(scope.active),
            'active_reserved_bytes': sum(event.amount for event in events if event.active),
            'active_outside_window': len(outside),
            'active_outside_window_bytes': sum(event.amount for event in outside),
            'blocked_active_requests': blocked}

    def admit(self, client, principal, op, payload_bytes, *, expected_generation=None):
        if expected_generation is not None and (not self.config.enabled or not self.config.persist_reviews
                or not _integer(expected_generation, 0)):
            raise IPAdmissionUnavailable() from None
        if not self.config.enabled:
            return None
        if (type(op) is not Operation or not _integer(payload_bytes, 0)
                or type(op.classification) is not str or op.classification not in ('public', 'internal', 'restricted')
                or type(op.action) is not str or op.action not in ('read', 'export')
                or (op.source_bytes is not None and not _integer(op.source_bytes, 0))):
            raise IPAdmissionUnavailable() from None
        if op.classification == 'public':
            return None
        address, reference = self._scope_identity(client, principal, op)
        amount = max(payload_bytes, op.source_bytes or 0)
        sampled = self._time()
        # Wall sampling can be an injected host callback. It must never run
        # while the admission registry lock is held, including held retries.
        wall_sample = self._wall_time() if self.config.persist_reviews else None
        deferred_cancellation = ()
        try:
            with self._lock:
                previous = self._scopes.get(reference)
                if expected_generation is not None and previous is not None and (
                        not _integer(previous.shared_generation_event_id, 0)
                        or previous.shared_generation_event_id != expected_generation):
                    raise IPAdmissionUnavailable() from None
                now = self._now_locked(sampled)
                if wall_sample is not None and wall_sample < self._wall_floor:
                    raise IPAdmissionUnavailable() from None
                # Invalid timer arithmetic must fail before creating a scope/event.
                for seconds in (self.config.window_seconds, self.config.review_seconds,
                                self.config.idle_ttl_seconds):
                    self._expiry(now, seconds)
                self._prune_locked(now)
                self._totals['admission_attempts'] += 1
                scope = self._scopes.get(reference)
                if scope is not None:
                    scope.last_seen = now
                    code = self._code(scope, now)
                    if code is not None:
                        self._totals['held_requests'] += 1
                        raise IPAdmissionHeld(code, evidence=scope.evidence, checkpoint=scope.checkpoint) from None
                if (len(self._active) >= self.config.max_active
                        or (scope is None and len(self._scopes) >= self.config.max_scopes)):
                    self._totals['capacity_refusals'] += 1
                    raise IPAdmissionUnavailable() from None
                if scope is None:
                    scope = _Scope(address, reference, now,
                        shared_generation_event_id=0 if expected_generation is None else expected_generation)
                    self._scopes[reference] = scope
                if len(scope.events) >= self.config.max_events_per_scope:
                    scope.history_until = self._expiry(now, self.config.window_seconds)
                    deferred_cancellation = self._review_locked(scope, now, _HISTORY,
                        trigger_action=op.action, trigger_amount=amount, wall_sample=wall_sample)
                    self._totals['history_overflows'] += 1
                    self._totals['held_requests'] += 1
                    raise IPAdmissionHeld(_HISTORY, evidence=scope.evidence, checkpoint=scope.checkpoint) from None
                event = _Event(now, amount, op.action)
                scope.events.append(event)
                counts = self._metrics_locked(scope, now)
                code = (_SPLIT if counts['small_requests'] >= self.config.split_requests
                    and counts['small_bytes'] >= self.config.split_bytes else (
                    _BULK if counts['attempted_bytes'] > self.config.bulk_bytes else None))
                if code is not None:
                    deferred_cancellation = self._review_locked(scope, now, code,
                        trigger_action=op.action, trigger_amount=amount, wall_sample=wall_sample)
                    self._totals['held_requests'] += 1
                    raise IPAdmissionHeld(code, evidence=scope.evidence, checkpoint=scope.checkpoint) from None
                ticket = IPAdmissionTicket()
                event.active = True
                scope.active.add(ticket)
                self._active[ticket] = _Pending(scope, event)
                self._totals['admitted_requests'] += 1
                return ticket
        finally:
            # CancellationToken callbacks are synchronous. A slow subscriber
            # can delay this caller and later tokens, but never holds the
            # registry lock or reopens any already-blocked final check.
            for token in deferred_cancellation:
                token.cancel()

    def token(self, ticket):
        if ticket is None:
            return None
        with self._lock:
            if type(ticket) is not IPAdmissionTicket or ticket not in self._active:
                raise IPAdmissionUnavailable() from None
            return self._active[ticket].token

    def check(self, ticket):
        if ticket is None:
            return None
        sampled = self._time()
        with self._lock:
            now = self._now_locked(sampled, update=False)
            if type(ticket) is not IPAdmissionTicket or ticket not in self._active:
                raise IPAdmissionUnavailable() from None
            pending = self._active[ticket]
            code = pending.blocked_code or self._code(pending.scope, now)
            if code is not None:
                evidence = (pending.blocked_evidence if pending.blocked_code is not None
                            else pending.scope.evidence)
                checkpoint = (pending.blocked_checkpoint if pending.blocked_code is not None
                              else pending.scope.checkpoint)
                raise IPAdmissionHeld(code, evidence=evidence, checkpoint=checkpoint) from None
            if pending.token.is_cancelled:
                # Host cancellation without a review intent has no review
                # reason to report, but must still refuse final admission.
                raise IPAdmissionUnavailable() from None
        return None

    def finish(self, ticket):
        # There is deliberately no clock call: a failing observer cannot keep
        # active capacity occupied after this registered operation completes.
        if type(ticket) is not IPAdmissionTicket:
            return None
        with self._lock:
            pending = self._active.pop(ticket, None)
            if pending is None:
                return None
            pending.scope.active.discard(ticket)
            pending.event.active = False
            self._totals['finished_requests'] += 1
        return None

    def _release_evidence(self, value):
        if type(value) is not IPReviewEvidence:
            raise IPAdmissionUnavailable() from None
        try:
            evidence = IPReviewEvidence(**{item.name:getattr(value, item.name)
                                           for item in fields(IPReviewEvidence)})
        except (ValueError, TypeError, OverflowError, AttributeError):
            raise IPAdmissionUnavailable() from None
        if (evidence.window_seconds != self.config.window_seconds
                or evidence.review_seconds != self.config.review_seconds):
            raise IPAdmissionUnavailable() from None
        return evidence

    def release_candidates(self):
        """Return detached current holds for a trusted persistence backend.

        A candidate is host metadata, never an authenticated release request.
        This method performs no I/O, pruning, cancellation or history reset.
        """
        if not self.config.enabled or not self.config.persist_reviews:
            return ()
        sampled = self._time()
        with self._lock:
            now = self._now_locked(sampled, update=False)
            if len(self._scopes) > self.config.max_scopes:
                raise IPAdmissionUnavailable() from None
            candidates = []
            for scope in self._scopes.values():
                if self._code(scope, now) is None:
                    continue
                evidence = self._release_evidence(scope.evidence)
                if evidence.scope_ref != scope.scope_ref or evidence.ip != scope.ip:
                    raise IPAdmissionUnavailable() from None
                candidates.append(evidence)
            return tuple(candidates)

    def reconcile_releases(self, rows):
        """Apply a trusted backend's committed exact-evidence release rows.

        Rows are not an external authorization API. Validate the complete
        batch before replacing any current hold. Existing cancelled requests
        retain their old scope and sticky denial; no callback is invoked and
        no token, authority, quota or unrelated attempt history is restored.
        """
        if type(rows) not in (list, tuple):
            raise IPAdmissionUnavailable() from None
        rows = tuple(rows)
        if len(rows) > self.config.max_scopes:
            raise IPAdmissionUnavailable() from None
        if not rows:
            return 0
        if not self.config.enabled or not self.config.persist_reviews:
            raise IPAdmissionUnavailable() from None
        expected = frozenset(('evidence', 'checkpoint_event_id', 'through_checkpoint_event_id',
                              'release_event_id', 'scope_key_sha256', 'policy_fingerprint'))
        validated, identities = {}, {}
        for row in rows:
            if type(row) is not dict:
                raise IPAdmissionUnavailable() from None
            row = row.copy()
            if row.keys() != expected:
                raise IPAdmissionUnavailable() from None
            evidence = self._release_evidence(row['evidence'])
            checkpoint, through, release = (row[name] for name in
                ('checkpoint_event_id', 'through_checkpoint_event_id', 'release_event_id'))
            if (not all(_integer(value) for value in (checkpoint, through, release))
                    or not checkpoint <= through < release
                    or not _reference(row['scope_key_sha256'], '', 64)
                    or not hmac.compare_digest(row['scope_key_sha256'], self._key_sha256)
                    or not _reference(row['policy_fingerprint'], '', 64)
                    or not hmac.compare_digest(row['policy_fingerprint'], self._policy_fingerprint)):
                raise IPAdmissionUnavailable() from None
            entry = (evidence, checkpoint, through, release)
            previous = validated.get(evidence.scope_ref)
            if previous is not None and previous != entry:
                raise IPAdmissionUnavailable() from None
            validated[evidence.scope_ref] = entry
            for event_id, role in ((checkpoint, 'checkpoint'), (through, 'checkpoint'), (release, 'release')):
                identity = (evidence.scope_ref, role)
                previous = identities.get(event_id)
                if previous is not None and previous != identity:
                    raise IPAdmissionUnavailable() from None
                identities[event_id] = identity
        sampled = self._time()
        with self._lock:
            now = self._now_locked(sampled, update=False)
            replacements = {}
            for reference, (evidence, _, _, _) in validated.items():
                scope = self._scopes.get(reference)
                if scope is None or scope.ip != evidence.ip or self._code(scope, now) is None:
                    continue
                # A frozen dataclass can still be bypassed by trusted host
                # code. Revalidate the current capture before resetting it.
                if self._release_evidence(scope.evidence) != evidence:
                    continue
                replacements[reference] = (scope, _Scope(scope.ip, reference, now,
                    shared_generation_event_id=scope.shared_generation_event_id))
            selected = {id(old):(old, set()) for old, _ in replacements.values()}
            for ticket, pending in self._active.items():
                entry = selected.get(id(pending.scope))
                if entry is None:
                    continue
                old, tickets = entry
                if (pending.scope is not old or type(pending.token) is not CancellationToken
                        or type(pending.blocked_code) is not str or pending.blocked_code not in _CODES
                        or pending.token.is_cancelled is not True):
                    raise IPAdmissionUnavailable() from None
                pending_evidence = self._release_evidence(pending.blocked_evidence)
                if (pending_evidence.code != pending.blocked_code or pending_evidence.scope_ref != old.scope_ref
                        or pending_evidence.ip != old.ip):
                    raise IPAdmissionUnavailable() from None
                tickets.add(ticket)
            for old, tickets in selected.values():
                if old.active != tickets:
                    raise IPAdmissionUnavailable() from None
            # Prepare the complete new registry before the single assignment.
            # Pending records intentionally keep references to their old scope;
            # finish() therefore cannot modify a replacement scope's counters.
            updated = self._scopes.copy()
            for reference, (_, replacement) in replacements.items():
                updated[reference] = replacement
            applied = len(replacements)
            self._scopes = updated
            self._last_time = now
            self._totals['live_releases_applied'] = min(_MAX_INT, self._totals['live_releases_applied'] + applied)
            self._totals['live_releases_skipped'] = min(_MAX_INT,
                self._totals['live_releases_skipped'] + len(validated) - applied)
            return applied

    def restore_reviews(self, reviews, wall_floor=0, recovered_review_refs=None):
        """Restore validated review holds once, before protected admission.

        This method performs no I/O. A host backend supplies evidence and
        checkpoints; every row is validated before any scope is installed.
        Lost attempt history requires holding through the recovery deadline.
        """
        if (not self.config.persist_reviews or type(reviews) not in (list, tuple)
                or not _epoch(wall_floor, allow_zero=True)):
            raise IPAdmissionUnavailable() from None
        recovered = frozenset()
        if recovered_review_refs is not None:
            if (type(recovered_review_refs) not in (list, tuple)
                    or any(not _reference(value, 'iprv_', 32) for value in recovered_review_refs)
                    or len(set(recovered_review_refs)) != len(recovered_review_refs)):
                raise IPAdmissionUnavailable() from None
            recovered = frozenset(recovered_review_refs)
        validated, seen_reviews, scope_ips = [], {}, {}
        required_floor = float(wall_floor)
        for pair in reviews:
            if type(pair) not in (list, tuple) or len(pair) != 2:
                raise IPAdmissionUnavailable() from None
            evidence, checkpoint = pair
            if type(evidence) is not IPReviewEvidence or type(checkpoint) is not IPReviewCheckpoint:
                raise IPAdmissionUnavailable() from None
            try:
                # Copy primitive fields directly: no deep-copy callback is
                # needed while validating host metadata after frozen bypass.
                evidence = IPReviewEvidence(**{item.name: getattr(evidence, item.name)
                                               for item in fields(IPReviewEvidence)})
                checkpoint = IPReviewCheckpoint(**{item.name: getattr(checkpoint, item.name)
                                                   for item in fields(IPReviewCheckpoint)})
            except (ValueError, TypeError, OverflowError):
                raise IPAdmissionUnavailable() from None
            if (checkpoint.review_ref != evidence.review_ref
                    or checkpoint.scope_ref != evidence.scope_ref or checkpoint.ip != evidence.ip
                    or checkpoint.scope_key_sha256 != self._key_sha256
                    or checkpoint.policy_fingerprint != self._policy_fingerprint
                    or evidence.window_seconds != self.config.window_seconds
                    or evidence.review_seconds != self.config.review_seconds
                    or checkpoint.review_until_wall != checkpoint.captured_wall + evidence.review_seconds
                    or checkpoint.recovery_until_wall != checkpoint.captured_wall
                        + max(evidence.window_seconds, evidence.review_seconds)):
                raise IPAdmissionUnavailable() from None
            previous = seen_reviews.get(evidence.review_ref)
            if previous is not None and previous != (evidence, checkpoint):
                raise IPAdmissionUnavailable() from None
            seen_reviews[evidence.review_ref] = (evidence, checkpoint)
            previous_ip = scope_ips.get(evidence.scope_ref)
            if previous_ip is not None and previous_ip != evidence.ip:
                raise IPAdmissionUnavailable() from None
            scope_ips[evidence.scope_ref] = evidence.ip
            required_floor = max(required_floor, checkpoint.captured_wall)
            validated.append((evidence, checkpoint))
        if not recovered <= seen_reviews.keys():
            raise IPAdmissionUnavailable() from None
        wall_now = self._wall_time()
        if wall_now < required_floor:
            raise IPAdmissionUnavailable() from None
        selected, expired = {}, 0
        for evidence, checkpoint in validated:
            if checkpoint.recovery_until_wall <= wall_now:
                expired += 1
                continue
            previous = selected.get(evidence.scope_ref)
            if previous is None or checkpoint.recovery_until_wall > previous[1].recovery_until_wall:
                selected[evidence.scope_ref] = (evidence, checkpoint)
            if len(selected) > self.config.max_scopes:
                raise IPAdmissionUnavailable() from None
        sampled = self._time()
        with self._lock:
            if (self._restore_done or self._scopes or self._active
                    or self._totals['admission_attempts']):
                raise IPAdmissionUnavailable() from None
            now = self._now_locked(sampled, update=False)
            restored = OrderedDict()
            for reference, (evidence, checkpoint) in selected.items():
                scope = _Scope(checkpoint.ip, reference, now)
                scope.evidence, scope.checkpoint, scope.review_code = evidence, checkpoint, evidence.code
                scope.recovered_from_incomplete = evidence.review_ref in recovered
                remaining_review = max(0.0, checkpoint.review_until_wall - wall_now)
                scope.review_until = self._expiry(now, remaining_review) if remaining_review else now
                scope.recovery_until = self._expiry(now, checkpoint.recovery_until_wall - wall_now)
                restored[reference] = scope
            # Commit the entire in-memory restoration only after every mapping
            # has succeeded; active records and tokens are deliberately empty.
            self._scopes = restored
            self._last_time, self._wall_floor, self._restore_done = now, wall_now, True
            return {'persist_reviews': True, 'loaded_reviews': len(validated),
                'expired_reviews': expired, 'restored_scopes': len(restored),
                'active_requests': 0, 'attempt_history_restored': False,
                'recovered_scopes': sum(scope.recovered_from_incomplete for scope in restored.values())}

    def _rows_locked(self, now):
        for scope in self._scopes.values():
            code = self._code(scope, now)
            restored = scope.recovery_until > now
            history = scope.history_until > now or restored
            yield {'ip': scope.ip, 'scope_ref': scope.scope_ref,
                'shared_generation_event_id':scope.shared_generation_event_id,
                **self._metrics_locked(scope, now), 'history_truncated': history,
                'counts_are_lower_bounds': history, 'held': code is not None, 'hold_code': code,
                'remaining_seconds': max(0.0, max(scope.review_until, scope.history_until,
                                                  scope.recovery_until) - now),
                'review_remaining_seconds': max(0.0, scope.review_until - now),
                'history_remaining_seconds': max(0.0, scope.history_until - now),
                'recovery_remaining_seconds': max(0.0, scope.recovery_until - now),
                'restored_review': restored, 'attempt_history_restored': False,
                'recovered_from_incomplete': scope.recovered_from_incomplete,
                'capture_origin': 'operator_recovery' if scope.recovered_from_incomplete else 'gate',
                'reasons': [] if code is None else [code], 'window_seconds': self.config.window_seconds}

    def _summary_locked(self, now):
        return {'enabled': self.config.enabled, 'persist_reviews': self.config.persist_reviews,
            'restored_scopes': sum(scope.recovery_until > now for scope in self._scopes.values()),
            'recovered_scopes': sum(scope.recovered_from_incomplete and scope.recovery_until > now
                                    for scope in self._scopes.values()),
            'attempt_history_restored': False, 'retained_scopes': len(self._scopes),
            'active_requests': len(self._active),
            'held_scopes': sum(self._code(scope, now) is not None for scope in self._scopes.values()),
            'history_limited_scopes': sum(scope.history_until > now or scope.recovery_until > now
                                         for scope in self._scopes.values()),
            'blocked_active_requests': sum(pending.blocked_code is not None for pending in self._active.values()),
            'process_local': True, 'durable': False, **dict(self._totals)}

    def summary(self):
        sampled = self._time() if self.config.enabled else 0.0
        with self._lock:
            now = self._now_locked(sampled)
            self._prune_locked(now)
            return self._summary_locked(now)

    def snapshot(self, limit=100):
        if not _integer(limit, 1, 200):
            raise IPAdmissionUnavailable() from None
        sampled = self._time() if self.config.enabled else 0.0
        with self._lock:
            now = self._now_locked(sampled)
            self._prune_locked(now)
            rows = self._rows_locked(now)
            selected = []
            for _ in range(min(limit, len(self._scopes))):
                selected.append(next(rows))
            partial = len(self._scopes) > limit
            return {**self._summary_locked(now), 'scopes': selected,
                'has_more': partial, 'scopes_truncated': partial,
                'attempt_counts_are_receipts': False}
