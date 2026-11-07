"""Committed attempt accounting for opted-in gates sharing one local SQLite.

Reservations are attempts, not received bytes or authority grants. No refund,
cross-host fencing, local cancellation or automatic learning happens here.
Whole-database rollback or rewriting still needs an independent anchor.
"""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
import hashlib
import hmac
import ipaddress
import json
import math
import secrets
import sqlite3
import threading
import weakref

from .audit import AuditLog
from .ip_admission import (IPAdmission, IPAdmissionConfig, IPAdmissionHeld,
                           IPReviewEvidence, IPReviewCheckpoint, admission_policy_fingerprint)
from .ip_review_journal import IPReviewJournal
from .ip_review_state import IPReviewState, IPReviewStateUnavailable, RELEASE_PHASE
from .ip_active_attempts import (IPActiveReceipt, IPActiveAttemptsUnavailable,
                                 IPActiveReconciliationRejected, _IPActiveLedger,
                                 PRIVATE_PHASES as _ACTIVE_PHASES)
from .sessions import SessionRegistry


BOUND_PHASE = 'ip_shared_attempts_bound'
ATTEMPT_PHASE = 'ip_shared_attempt'
PRIVATE_PHASES = frozenset((BOUND_PHASE, ATTEMPT_PHASE))
META_TABLE = 'ip_shared_attempts_meta'
_MAX_INT = 2**63 - 1
_BINDING_FIELDS = frozenset(('plane_id', 'review_plane_id', 'scope_key_sha256', 'policy_fingerprint'))
_BOUND_FIELDS = _BINDING_FIELDS | {'phase', 'schema_version', 'clock_floor', 'timestamp'}
_ATTEMPT_FIELDS = _BOUND_FIELDS | {'ip', 'scope_ref', 'action', 'amount', 'attempted_at_wall'}
_META_FIELDS = _BINDING_FIELDS | {'schema_version', 'genesis_id', 'genesis_digest',
                                'last_event_id', 'last_event_digest', 'clock_floor'}
_PREVIEW_SOURCE_FIELDS = frozenset(('main_tip_event_id','main_tip_digest','main_tip_phase','main_tip_plane_id',
    'shared_plane_id','shared_tip_event_id','shared_tip_digest','shared_tip_phase','review_plane_id',
    'active_plane_id','active_tip_event_id','active_tip_digest','active_tip_phase',
    'scope_key_sha256','policy_fingerprint','captured_wall'))


class IPSharedAttemptsUnavailable(IPReviewStateUnavailable):
    def __init__(self):
        RuntimeError.__init__(self, 'Shared IP attempts are unavailable.')


class IPSharedWriterBusy(IPSharedAttemptsUnavailable):
    """Only an unacquired writer lease; no reservation body has started."""
    def __init__(self):
        RuntimeError.__init__(self, 'Shared IP writer is busy.')


class IPSharedAttemptPreview:
    """Opaque, issuer-owned observation of one live local request."""
    __slots__ = ('__weakref__',)

    def __new__(cls):
        raise TypeError('IPSharedAttemptPreview cannot be constructed') from None

    def __repr__(self):
        return 'IPSharedAttemptPreview(<host-local>)'

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError('IPSharedAttemptPreview cannot be serialized') from None

    def __copy__(self):
        raise TypeError('IPSharedAttemptPreview cannot be copied') from None

    def __deepcopy__(self, _memo):
        raise TypeError('IPSharedAttemptPreview cannot be copied') from None


@dataclass(slots=True, repr=False)
class _Preview:
    ticket: object
    scope: tuple
    action: str
    amount: int
    generation: int
    evidence: IPReviewEvidence
    checkpoint: IPReviewCheckpoint
    source: dict
    nonce: str
    tag: str = ''
    busy: bool = False
    applied: tuple | None = None


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _hash(raw):
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _hex(value, size=64):
    return type(value) is str and len(value) == size and all(char in '0123456789abcdef' for char in value)


def _integer(value, lower=1, upper=_MAX_INT):
    return type(value) is int and lower <= value <= upper


def _wall(value):
    return type(value) in (int, float) and 0 <= value <= 2**53 and math.isfinite(value)


def _scope(value):
    if type(value) is not tuple or len(value) != 2:
        raise ValueError
    address, reference = value
    if (type(address) is not str or not 0 < len(address) <= 64 or '%' in address
            or type(reference) is not str or not reference.startswith('ipa_') or not _hex(reference[4:])):
        raise ValueError
    parsed = ipaddress.ip_address(address)
    if type(parsed) is ipaddress.IPv6Address and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if str(parsed) != address or parsed.is_unspecified or parsed.is_multicast:
        raise ValueError
    return address, reference


def _pairs(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ValueError
        result[name] = value
    return result


def _decode(raw, expected):
    if type(raw) is not str or len(raw) > 8192:
        raise ValueError
    body = json.loads(raw, object_pairs_hook=_pairs)
    if type(body) is not dict or set(body) != expected or _canonical(body) != raw:
        raise ValueError
    return body


class IPSharedAttempts:
    @staticmethod
    def assert_disabled_allowed(audit):
        """Never silently start an old mode against a bound attempts plane."""
        try:
            if not isinstance(audit, AuditLog):
                raise ValueError
            with audit.lock:
                if audit.db.in_transaction:
                    raise ValueError
                with audit.atomic():
                    if audit.verify() is not True or audit.db.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (META_TABLE,)).fetchone():
                        raise ValueError
                    with closing(audit.db.execute(
                            "SELECT 1 FROM events WHERE json_extract(body,'$.phase') IN (?,?) LIMIT 1",
                            (BOUND_PHASE, ATTEMPT_PHASE))) as cursor:
                        if cursor.fetchone() is not None:
                            raise ValueError
                    _IPActiveLedger.assert_disabled_in_transaction(audit)
        except Exception:
            raise IPSharedAttemptsUnavailable() from None

    @staticmethod
    def assert_active_disabled_allowed(audit):
        return _IPActiveLedger.assert_disabled_allowed(audit)

    def __init__(self, admission, state, *, track_active=False, recovery_authority=None):
        try:
            if type(admission) is not IPAdmission or type(state) is not IPReviewState or type(track_active) is not bool:
                raise ValueError
            if recovery_authority is not None and (type(recovery_authority) is not SessionRegistry
                                                    or recovery_authority.persistent is not True):
                raise ValueError
            self.admission, self.state, self.audit = admission, state, state.audit
            self._config = IPAdmissionConfig(**asdict(admission.config))
            self._policy = admission_policy_fingerprint(self._config)
            self._key_sha = hashlib.sha256(state.scope_key).hexdigest()
            self._clock = state._wall_clock
            self._track_active = track_active
            self._recovery_authority = recovery_authority
            self._active_ledger = _IPActiveLedger(self.audit, self._config, self._key_sha, self._policy) if track_active else None
            if (not self._config.enabled or not self._config.persist_reviews
                    or self._policy != state._policy
                    or not hmac.compare_digest(admission._key_sha256, self._key_sha)):
                raise ValueError
            self._status_lock = threading.Lock()
            self._preview_lock = threading.RLock()
            self._preview_key = secrets.token_bytes(32)
            self._previews = weakref.WeakKeyDictionary()
            self._finished_previews = weakref.WeakSet()
            self._available = True
            self._recorded, self._held, self._existing = 0, 0, 0
            with self.audit.lock:
                self._require_owned()
                self._writer_wait_seconds = self._busy_timeout() / 1000.0
                with self.audit.atomic():
                    now = self._now()
                    review, review_meta, _ = self._review_state(now)
                    table = self.audit.db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (META_TABLE,)).fetchone()
                    if not table:
                        if self.audit.db.execute(
                                "SELECT 1 FROM events WHERE json_extract(body,'$.phase') IN (?,?) LIMIT 1",
                                (BOUND_PHASE, ATTEMPT_PHASE)).fetchone():
                            raise ValueError
                        self._bootstrap(now, review_meta)
                    meta = self._verified(now, review_meta)
                    self._plane = meta['plane_id']
                    if self.track_active:
                        self._active_ledger.initialize(now, review_meta, meta)
                    else:
                        _IPActiveLedger.assert_disabled_in_transaction(self.audit)
            # No bootstrap state is acknowledged until its owned COMMIT.
        except Exception:
            raise IPSharedAttemptsUnavailable() from None

    @property
    def config(self):
        return self._config

    @property
    def track_active(self):
        return self._track_active

    @property
    def recovery_authority(self):
        return self._recovery_authority

    @property
    def writer_wait_seconds(self):
        """The original constructor-time writer budget, not a new deadline."""
        return self._writer_wait_seconds

    def _busy_timeout(self):
        with closing(self.audit.db.execute('PRAGMA busy_timeout')) as cursor:
            rows = cursor.fetchall()
        if (len(rows) != 1 or len(rows[0]) != 1
                or not _integer(rows[0][0],0,2**31-1)):
            raise ValueError
        return rows[0][0]

    def _set_busy_timeout(self, milliseconds):
        if not _integer(milliseconds,0,2**31-1):
            raise ValueError
        with closing(self.audit.db.execute('PRAGMA busy_timeout='+str(milliseconds))):
            pass

    @contextmanager
    def _reserve_writer(self, blocking):
        """Own exactly one lease, restoring the caller's connection option.

        Nonblocking BEGIN is performed directly so only that exact execute can
        be classified as retryable busy. Nested Audit.atomic still validates
        body operations; this helper alone owns their actual COMMIT/rollback.
        """
        acquired = self.audit.lock.acquire(blocking=blocking)
        if not acquired:
            raise IPSharedWriterBusy() from None
        try:
            self._require_owned()
            if blocking:
                yield
                return
            original = self._busy_timeout()
            try:
                # Always attempt restoration, including a setting call that
                # could have changed the option before reporting a host fault.
                self._set_busy_timeout(0)
                try:
                    cursor = self.audit.db.execute('BEGIN IMMEDIATE')
                except BaseException as error:
                    code = getattr(error,'sqlite_errorcode',None)
                    active = self.audit.db.in_transaction
                    if active:
                        self.audit._invalidate_counts()
                        self.audit.db.rollback()
                    if (not active and isinstance(error,sqlite3.Error) and type(code) is int
                            and code & 255 in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED)):
                        raise IPSharedWriterBusy() from None
                    raise
                try:
                    cursor.close()
                    yield
                    self.audit.db.commit()
                except BaseException:
                    self.audit._invalidate_counts()
                    if self.audit.db.in_transaction:
                        self.audit.db.rollback()
                    raise
            finally:
                self._set_busy_timeout(original)
        finally:
            self.audit.lock.release()

    def _now(self):
        value = self._clock()
        if not _wall(value):
            raise ValueError
        return value

    def _require_owned(self):
        if self.audit.db.in_transaction:
            raise ValueError
        with closing(self.audit.db.execute('PRAGMA database_list')) as cursor:
            if not any(row[1] == 'main' and type(row[2]) is str and bool(row[2]) for row in cursor):
                raise ValueError

    def _review_state(self, now):
        if (type(self.admission) is not IPAdmission or type(self.state) is not IPReviewState
                or admission_policy_fingerprint(self.config) != self._policy
                or admission_policy_fingerprint(self.admission.config) != self._policy
                or self.state._policy != self._policy
                or self.admission._key_sha256 != self._key_sha
                or hashlib.sha256(self.state.scope_key).hexdigest() != self._key_sha):
            raise ValueError
        review = IPReviewState._from_recovery_transaction(self.audit, self.config, wall_clock=lambda:now)
        if hashlib.sha256(review.scope_key).hexdigest() != self._key_sha:
            raise ValueError
        meta, active, _ = review._verified(now)
        review._require_complete(meta)
        return review, meta, active

    def _save(self, meta, *, insert=False):
        raw = _canonical(meta)
        if insert:
            self.audit.db.execute('INSERT INTO ip_shared_attempts_meta VALUES(1,?,?)', (raw, _hash(raw)))
        else:
            with closing(self.audit.db.execute(
                    'UPDATE ip_shared_attempts_meta SET body=?,digest=? WHERE singleton=1', (raw, _hash(raw)))) as cursor:
                if cursor.rowcount != 1:
                    raise ValueError

    def _bootstrap(self, now, review_meta):
        self.audit.db.execute('CREATE TABLE ip_shared_attempts_meta '
            '(singleton INTEGER PRIMARY KEY CHECK(singleton=1),body TEXT NOT NULL,digest TEXT NOT NULL)').close()
        binding = {'plane_id':secrets.token_hex(16), 'review_plane_id':review_meta['plane_id'],
                   'scope_key_sha256':self._key_sha, 'policy_fingerprint':self._policy}
        event_id = self.audit.append({'phase':BOUND_PHASE, 'schema_version':1, **binding, 'clock_floor':now})
        digest = self.audit.db.execute('SELECT digest FROM events WHERE id=?', (event_id,)).fetchone()[0]
        self._save({'schema_version':1, **binding, 'genesis_id':event_id, 'genesis_digest':digest,
                    'last_event_id':event_id, 'last_event_digest':digest, 'clock_floor':now}, insert=True)

    def _verified(self, now, review_meta):
        rows = self.audit.db.execute('SELECT singleton,body,digest FROM ip_shared_attempts_meta LIMIT 2').fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise ValueError
        meta = _decode(rows[0][1], _META_FIELDS)
        if (not _hex(rows[0][2]) or not hmac.compare_digest(rows[0][2], _hash(rows[0][1]))
                or type(meta['schema_version']) is not int or meta['schema_version'] != 1
                or not _hex(meta['plane_id'], 32) or not _hex(meta['review_plane_id'], 32)
                or meta['review_plane_id'] != review_meta['plane_id']
                or meta['scope_key_sha256'] != self._key_sha or meta['policy_fingerprint'] != self._policy
                or not _integer(meta['genesis_id']) or not _hex(meta['genesis_digest'])
                or not _integer(meta['last_event_id']) or not _hex(meta['last_event_digest'])
                or not _wall(meta['clock_floor']) or now < meta['clock_floor']
                or (hasattr(self, '_plane') and meta['plane_id'] != self._plane)):
            raise ValueError
        if self.audit.db.execute(
                "SELECT 1 FROM events WHERE json_extract(body,'$.phase')=? "
                "GROUP BY json_extract(body,'$.scope_ref') "
                "HAVING MIN(json_extract(body,'$.ip'))<>MAX(json_extract(body,'$.ip')) LIMIT 1",
                (ATTEMPT_PHASE,)).fetchone():
            raise ValueError
        seen, floor, latest = False, None, None
        with closing(self.audit.db.execute(
                "SELECT id,body,digest FROM events WHERE json_extract(body,'$.phase') IN (?,?) ORDER BY id",
                (BOUND_PHASE, ATTEMPT_PHASE))) as cursor:
            for event_id, raw, digest in cursor:
                phase = json.loads(raw, object_pairs_hook=_pairs)['phase']
                body = _decode(raw, _BOUND_FIELDS if phase == BOUND_PHASE else _ATTEMPT_FIELDS)
                if (type(body['schema_version']) is not int or body['schema_version'] != 1
                        or any(body[name] != meta[name] for name in _BINDING_FIELDS)
                        or not _wall(body['timestamp']) or not _wall(body['clock_floor'])
                        or body['clock_floor'] > now or (floor is not None and body['clock_floor'] < floor)):
                    raise ValueError
                if phase == BOUND_PHASE:
                    if seen or event_id != meta['genesis_id'] or digest != meta['genesis_digest']:
                        raise ValueError
                    seen = True
                else:
                    if (not seen or _scope((body['ip'], body['scope_ref'])) != (body['ip'], body['scope_ref'])
                            or type(body['action']) is not str or body['action'] not in ('read', 'export')
                            or not _integer(body['amount'], 0) or not _wall(body['attempted_at_wall'])
                            or body['attempted_at_wall'] != body['clock_floor']):
                        raise ValueError
                floor, latest = body['clock_floor'], (event_id, digest)
        if (not seen or latest != (meta['last_event_id'], meta['last_event_digest']) or floor != meta['clock_floor']):
            raise ValueError
        return meta

    def _last_release(self, reference):
        row = self.audit.db.execute(
            "SELECT MAX(id) FROM events WHERE json_extract(body,'$.phase')=? AND json_extract(body,'$.scope_ref')=?",
            (RELEASE_PHASE, reference)).fetchone()
        return row[0] if row and row[0] is not None else 0

    def _check_scope_capacity(self, reference, now, active_rows=()):
        rows = self.audit.db.execute(
            "SELECT DISTINCT json_extract(e.body,'$.scope_ref') FROM events e "
            "WHERE json_extract(e.body,'$.phase')=? AND json_extract(e.body,'$.attempted_at_wall')>? "
            "AND e.id>COALESCE((SELECT MAX(r.id) FROM events r WHERE json_extract(r.body,'$.phase')=? "
            "AND json_extract(r.body,'$.scope_ref')=json_extract(e.body,'$.scope_ref')),0) LIMIT ?",
            (ATTEMPT_PHASE, now - self.config.idle_ttl_seconds, RELEASE_PHASE, self.config.max_scopes + 1)).fetchall()
        references = {row[0] for row in rows} | {body['scope_ref'] for _, body in active_rows}
        if len(references) > self.config.max_scopes or (reference not in references and len(references) >= self.config.max_scopes):
            raise ValueError

    def _counts(self, reference, now, cutoff, active_rows=(), *, proposed=None):
        if proposed is not None and (type(proposed) is not tuple or len(proposed) != 2
                or proposed[0] not in ('read','export') or type(proposed[0]) is not str
                or not _integer(proposed[1],0)):
            raise ValueError
        rows = self.audit.db.execute(
            "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? AND json_extract(body,'$.scope_ref')=? "
            "AND id>? AND json_extract(body,'$.attempted_at_wall')>? ORDER BY id DESC LIMIT ?",
            (ATTEMPT_PHASE, reference, cutoff, now - self.config.window_seconds,
             self.config.max_events_per_scope + (1 if proposed is None else 0))).fetchall()
        union = {event_id:_decode(raw, _ATTEMPT_FIELDS) for event_id, raw in rows}
        for _, body in active_rows:
            if body['scope_ref'] != reference:
                continue
            previous = union.get(body['attempt_event_id'])
            if previous is not None and any(previous[name] != body[name] for name in ('ip','action','amount','attempted_at_wall')):
                raise ValueError
            union[body['attempt_event_id']] = body
        if proposed is not None:
            # A synthetic newest ID cannot collide with any committed attempt.
            # The ordinary own-TX reservation still has to append a real row.
            union[_MAX_INT + 1] = {'action':proposed[0], 'amount':proposed[1]}
        limited = len(union) > self.config.max_events_per_scope
        selected = [union[event_id] for event_id in sorted(union, reverse=True)[:4096]]
        count, amount, small_count, small_bytes = 0, 0, 0, 0
        for body in selected:
            count, amount = count + 1, amount + body['amount']
            if body['amount'] <= self.config.small_request_bytes:
                small_count, small_bytes = small_count + 1, small_bytes + body['amount']
        return count, amount, small_count, small_bytes, limited

    def _preview_initial(self):
        if (not self.track_active or self.audit.lock._is_owned() or self.admission._lock._is_owned()
                or (self.recovery_authority is not None and self.recovery_authority.lock._is_owned())
                or self.state._read_config() != self.config
                or admission_policy_fingerprint(self.admission.config) != self._policy
                or self.admission._key_sha256 != self._key_sha):
            raise ValueError

    def _preview_tag(self, record):
        payload = {'ticket_identity':id(record.ticket), 'scope':record.scope,'action':record.action,
            'amount':record.amount,'generation':record.generation,'evidence':asdict(record.evidence),
            'checkpoint':asdict(record.checkpoint),'source':record.source,'nonce':record.nonce}
        return hmac.new(self._preview_key, b'FlyGuard shared preview v1\0'
            + _canonical(payload).encode('utf-8'),hashlib.sha256).hexdigest()

    def _preview_record(self, preview):
        if type(preview) is not IPSharedAttemptPreview:
            raise ValueError
        record = self._previews.get(preview)
        if record is None or type(record) is not _Preview:
            raise ValueError
        if (not _integer(record.generation,0) or not _integer(record.amount,0)
                or type(record.action) is not str or record.action not in ('read','export')
                or _scope(record.scope) != record.scope or not _hex(record.nonce,32)
                or type(record.tag) is not str or not _hex(record.tag)
                or not hmac.compare_digest(self._preview_tag(record),record.tag)):
            raise ValueError
        if type(record.evidence) is not IPReviewEvidence or type(record.checkpoint) is not IPReviewCheckpoint:
            raise ValueError
        evidence = IPReviewEvidence(**asdict(record.evidence))
        checkpoint = IPReviewCheckpoint(**asdict(record.checkpoint))
        source = record.source
        if (type(source) is not dict or set(source) != _PREVIEW_SOURCE_FIELDS
                or not all(_integer(source[name]) for name in
                    ('main_tip_event_id','shared_tip_event_id','active_tip_event_id'))
                or not all(_hex(source[name]) for name in
                    ('main_tip_digest','shared_tip_digest','active_tip_digest','scope_key_sha256','policy_fingerprint'))
                or not all(_hex(source[name],32) for name in
                    ('shared_plane_id','review_plane_id','active_plane_id'))
                or source['shared_plane_id'] != self._plane or source['scope_key_sha256'] != self._key_sha
                or source['policy_fingerprint'] != self._policy
                or source['main_tip_event_id'] < max(source['shared_tip_event_id'],source['active_tip_event_id'],record.generation)
                or not _wall(source['captured_wall']) or source['captured_wall'] < checkpoint.captured_wall
                or source['captured_wall'] >= checkpoint.review_until_wall
                or type(source['shared_tip_phase']) is not str or source['shared_tip_phase'] not in PRIVATE_PHASES
                or type(source['active_tip_phase']) is not str or source['active_tip_phase'] not in _ACTIVE_PHASES
                or any(value is not None and (type(value) is not str or not 0<len(value)<=160
                    or any(ord(char)<32 or ord(char)==127 for char in value)) for value in
                    (source['main_tip_phase'],source['main_tip_plane_id']))):
            raise ValueError
        if ((evidence.ip,evidence.scope_ref) != record.scope
                or (checkpoint.ip,checkpoint.scope_ref) != record.scope
                or evidence.review_ref != checkpoint.review_ref
                or evidence.window_seconds != self.config.window_seconds
                or evidence.review_seconds != self.config.review_seconds
                or checkpoint.scope_key_sha256 != self._key_sha or checkpoint.policy_fingerprint != self._policy
                or checkpoint.review_until_wall != checkpoint.captured_wall+self.config.review_seconds
                or checkpoint.recovery_until_wall != checkpoint.captured_wall
                    +max(self.config.window_seconds,self.config.review_seconds)):
            raise ValueError
        return record

    def _check_preview_source(self, record, reader, shared_meta, active_meta):
        """The live proof remembers source rows, not an external rollback anchor."""
        source = record.source
        if (shared_meta['plane_id'] != source['shared_plane_id']
                or shared_meta['review_plane_id'] != source['review_plane_id']
                or active_meta['plane_id'] != source['active_plane_id']
                or active_meta['shared_plane_id'] != source['shared_plane_id']
                or active_meta['review_plane_id'] != source['review_plane_id']):
            raise ValueError
        for prefix in ('main','shared','active'):
            row = reader.audit.db.execute('SELECT body,digest FROM events WHERE id=?',
                                          (source[prefix+'_tip_event_id'],)).fetchone()
            if row is None or row[1] != source[prefix+'_tip_digest']:
                raise ValueError
            body = json.loads(row[0],object_pairs_hook=_pairs)
            if type(body) is not dict or body.get('phase') != source[prefix+'_tip_phase']:
                raise ValueError
            if prefix == 'main':
                if body.get('plane_id') != source['main_tip_plane_id']:
                    raise ValueError
            else:
                expected = shared_meta if prefix=='shared' else active_meta
                names = _BINDING_FIELDS if prefix=='shared' else (
                    'plane_id','shared_plane_id','review_plane_id','scope_key_sha256','policy_fingerprint')
                if any(type(body.get(name)) is not type(expected[name]) or body[name]!=expected[name] for name in names):
                    raise ValueError

    def preview_review(self, ticket, scope, action, amount, *, expected_generation):
        """Conservative committed-at-preview review, never a reservation/grant.

        Concurrent normal previews before either reservation can both return
        None. The later own-TX reserve and all original final guards remain
        mandatory. This lookup does not promise distributed fencing.
        """
        try:
            self._preview_initial()
            address,reference = _scope(scope)
            if (not _integer(expected_generation,0) or type(action) is not str
                    or action not in ('read','export') or not _integer(amount,0)):
                raise ValueError
            blocked = self.admission._shared_review_request(ticket,scope,action,amount,
                expected_generation=expected_generation)
            with self._preview_lock:
                for proof,candidate in tuple(self._previews.items()):
                    if candidate.ticket is ticket:
                        record = self._preview_record(proof)
                        if (record.scope,record.action,record.amount,record.generation) != (
                                scope,action,amount,expected_generation):
                            raise ValueError
                        return proof
                if blocked is not None or len(self._previews) >= self.config.max_active:
                    raise ValueError
            with self.state._readonly_snapshot(self.state._read_config()) as (reader,review_meta,active,now):
                _ledger,active_meta,shared_meta,opened = self._active_snapshot(reader,review_meta,now)
                view = object.__new__(IPSharedAttempts)
                view.audit,view._config = reader.audit,self.config
                cutoff = view._last_release(reference)
                if cutoff != expected_generation:
                    raise ValueError
                prior_ip = reader.audit.db.execute("SELECT json_extract(body,'$.ip') FROM events "
                    "WHERE json_extract(body,'$.phase')=? AND json_extract(body,'$.scope_ref')=? LIMIT 1",
                    (ATTEMPT_PHASE,reference)).fetchone()
                if prior_ip is not None and prior_ip[0] != address:
                    raise ValueError
                selected = active.get(reference)
                if selected is not None:
                    _,original_e,original_cp,_ = selected
                    evidence,checkpoint = IPReviewEvidence(**asdict(original_e)),IPReviewCheckpoint(**asdict(original_cp))
                    if evidence.ip != address:
                        raise ValueError
                else:
                    view._check_scope_capacity(reference,now,opened)
                    count,total,small_count,small_bytes,limited = view._counts(
                        reference,now,cutoff,opened,proposed=(action,amount))
                    code = ('ip_admission_history_review' if limited else
                        'ip_admission_split_review' if small_count>=self.config.split_requests
                            and small_bytes>=self.config.split_bytes else
                        'ip_admission_bulk_review' if total>self.config.bulk_bytes else None)
                    if code is None:
                        if len(opened)>=self.config.max_active:
                            raise ValueError
                        return None
                    evidence = IPReviewEvidence('iprv_'+secrets.token_hex(16),reference,address,code,action,amount,
                        count,total,small_count,small_bytes,0,0,self.config.window_seconds,
                        self.config.review_seconds,limited)
                    checkpoint = IPReviewCheckpoint(evidence.review_ref,reference,address,self._key_sha,self._policy,
                        now,now+self.config.review_seconds,now+max(self.config.window_seconds,self.config.review_seconds))
                if checkpoint.review_until_wall<=now:
                    raise ValueError
                tip = reader.audit.db.execute('SELECT id,digest,body FROM events ORDER BY id DESC LIMIT 1').fetchone()
                if tip is None or not _integer(tip[0]) or not _hex(tip[1]):
                    raise ValueError
                main_body = json.loads(tip[2],object_pairs_hook=_pairs)
                shared_body = json.loads(reader.audit.db.execute('SELECT body FROM events WHERE id=?',
                    (shared_meta['last_event_id'],)).fetchone()[0],object_pairs_hook=_pairs)
                active_body = json.loads(reader.audit.db.execute('SELECT body FROM events WHERE id=?',
                    (active_meta['last_event_id'],)).fetchone()[0],object_pairs_hook=_pairs)
                source = {'main_tip_event_id':tip[0],'main_tip_digest':tip[1],
                    'main_tip_phase':main_body.get('phase'),'main_tip_plane_id':main_body.get('plane_id'),
                    'shared_plane_id':shared_meta['plane_id'],'shared_tip_event_id':shared_meta['last_event_id'],
                    'shared_tip_digest':shared_meta['last_event_digest'],'shared_tip_phase':shared_body['phase'],
                    'review_plane_id':review_meta['plane_id'],
                    'active_plane_id':active_meta['plane_id'],'active_tip_event_id':active_meta['last_event_id'],
                    'active_tip_digest':active_meta['last_event_digest'],'active_tip_phase':active_body['phase'],
                    'scope_key_sha256':self._key_sha,
                    'policy_fingerprint':self._policy,'captured_wall':now}
                record = _Preview(ticket,scope,action,amount,expected_generation,evidence,checkpoint,
                                  source,secrets.token_hex(16))
                record.tag = self._preview_tag(record)
            self.admission._shared_review_request(ticket,scope,action,amount,expected_generation=expected_generation)
            with self._preview_lock:
                for proof,candidate in tuple(self._previews.items()):
                    if candidate.ticket is ticket:
                        return proof
                if len(self._previews)>=self.config.max_active:
                    raise ValueError
                proof = object.__new__(IPSharedAttemptPreview)
                self._previews[proof] = record
                return proof
        except Exception:
            raise IPSharedAttemptsUnavailable() from None

    def preview_generation(self, preview):
        try:
            with self._preview_lock:
                return self._preview_record(preview).generation
        except Exception:
            raise IPSharedAttemptsUnavailable() from None

    def finish_preview(self, preview):
        try:
            with self._preview_lock:
                if type(preview) is not IPSharedAttemptPreview:
                    raise ValueError
                if preview in self._finished_previews:
                    return True
                self._preview_record(preview)
                del self._previews[preview]
                self._finished_previews.add(preview)
                return True
        except Exception:
            raise IPSharedAttemptsUnavailable() from None

    def apply_review(self, preview, ticket):
        """Apply an issuer-owned observation before peer/Main publication."""
        record = None
        claimed = False
        try:
            self._preview_initial()
            with self._preview_lock:
                record = self._preview_record(preview)
                if record.ticket is not ticket or record.busy:
                    raise ValueError
                record.busy,claimed = True,True
            self.admission._shared_review_request(ticket,record.scope,record.action,record.amount,
                expected_generation=record.generation)
            # This independent fresh read can reject a newer committed release.
            # It cannot fence the final inter-database read-to-COMMIT gap.
            with self.state._readonly_snapshot(self.state._read_config()) as (reader,review_meta,_active,now):
                _ledger,_active_meta,_shared_meta,_opened = self._active_snapshot(reader,review_meta,now)
                self._check_preview_source(record,reader,_shared_meta,_active_meta)
                view = object.__new__(IPSharedAttempts)
                view.audit = reader.audit
                if view._last_release(record.scope[1]) != record.generation:
                    raise ValueError
                if record.applied is None and (now<record.checkpoint.captured_wall
                        or now>=record.checkpoint.review_until_wall):
                    raise ValueError
            held = self.admission._apply_shared_review(ticket,record.scope,record.action,record.amount,
                record.evidence,record.checkpoint,expected_generation=record.generation)
            if type(held) is not IPAdmissionHeld:
                raise ValueError
            with self._preview_lock:
                if record.applied is not None and record.applied != (held.evidence,held.checkpoint):
                    raise ValueError
                record.applied = held.evidence,held.checkpoint
            return held
        except Exception:
            raise IPSharedAttemptsUnavailable() from None
        finally:
            if claimed:
                with self._preview_lock:
                    record.busy = False

    def _append_attempt(self, expected, previous_own_id):
        """An old/phantom ID is never proof that this attempt was reserved."""
        previous = self.audit.db.execute('SELECT id,digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
        if not previous or not _integer(previous[0]) or not _hex(previous[1]):
            raise ValueError
        event_id = self.audit.append(expected)
        if not _integer(event_id) or event_id <= previous_own_id or event_id <= previous[0]:
            raise ValueError
        row = self.audit.db.execute('SELECT body,previous,digest FROM events WHERE id=?', (event_id,)).fetchone()
        if not row:
            raise ValueError
        body = _decode(row[0], _ATTEMPT_FIELDS)
        if (any(type(body[name]) is not type(value) or body[name] != value for name, value in expected.items())
                or not _wall(body['timestamp'])
                or row[1] != previous[1] or not _hex(row[2]) or _hash(row[1] + row[0]) != row[2]
                or self.audit.db.execute('SELECT id,digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
                    != (event_id, row[2])):
            raise ValueError
        return event_id, row[2]

    def _local_review(self, candidate, scope, review, review_meta, now):
        if candidate is None:
            return None
        if (type(candidate) is not tuple or len(candidate) != 2
                or type(candidate[0]) is not IPReviewEvidence
                or type(candidate[1]) is not IPReviewCheckpoint):
            raise ValueError
        evidence, checkpoint = review._captured(candidate[0], candidate[1], review_meta, now)
        if (scope != (evidence.ip, evidence.scope_ref)
                or checkpoint.recovery_until_wall <= now):
            raise ValueError
        # Validate existing bindings before any shared attempt or review is
        # appended. A changed same-ref capture or approved old ref is invalid.
        _, _, previous = review._verified(now, evidence.review_ref)
        if previous is not None:
            checkpoint_id, old_evidence, old_checkpoint, _ = previous
            if (old_evidence != evidence or old_checkpoint != checkpoint
                    or checkpoint_id <= review._release_cutoff(evidence.scope_ref)):
                raise ValueError
        journal = IPReviewJournal(self.audit)
        matches = journal._matches(evidence.review_ref)
        if len(matches) > 1:
            raise ValueError
        if matches:
            existing = journal._decode(*matches[0])
            if any(existing[name] != value for name, value in asdict(evidence).items()):
                raise ValueError
        return evidence, checkpoint

    def _publish_pair(self, review, evidence, checkpoint, now, *, after_id=None):
        intent_id = IPReviewJournal(self.audit)._record_in_transaction(evidence)
        if not _integer(intent_id) or (after_id is not None and intent_id <= after_id):
            raise ValueError
        checkpoint_id = review._record_in_transaction(evidence, checkpoint, intent_id)
        if not _integer(checkpoint_id) or checkpoint_id <= intent_id:
            raise ValueError
        # Verify both IDs identify this exact pair, including idempotent
        # publication. A helper's positive/phantom ID is not a committed pair.
        paired_meta, _, matched = review._verified(now, evidence.review_ref)
        review._require_complete(paired_meta)
        if matched != (checkpoint_id, evidence, checkpoint, intent_id):
            raise ValueError
        return intent_id, checkpoint_id

    def reserve(self, scope, action, amount, *, local_review=None, expected_generation=None, blocking=True):
        held, event_id, existing, new_global_pair, receipt_binding = None, None, False, None, None
        try:
            address, reference = _scope(scope)
            if type(action) is not str or action not in ('read', 'export') or not _integer(amount, 0):
                raise ValueError
            if expected_generation is not None and not _integer(expected_generation, 0):
                raise ValueError
            if type(blocking) is not bool:
                raise ValueError
            if local_review is not None:
                if (type(local_review) is not tuple or len(local_review)!=2
                        or type(local_review[0]) is not IPReviewEvidence
                        or type(local_review[1]) is not IPReviewCheckpoint):
                    raise ValueError
                # Structural binding errors are not temporary contention. This
                # check samples no clock and never consults the writer DB.
                local_review = self.admission._generation_pair(scope,*local_review)
            with self._reserve_writer(blocking):
                with self.audit.atomic():
                    now = self._now()
                    review, review_meta, active = self._review_state(now)
                    meta = self._verified(now, review_meta)
                    if self.track_active:
                        active_meta, active_rows = self._active_ledger.verified(now, review_meta, meta)
                    else:
                        _IPActiveLedger.assert_disabled_in_transaction(self.audit)
                        active_meta, active_rows = None, ()
                    if expected_generation is not None and self._last_release(reference) != expected_generation:
                        raise ValueError
                    local_pair = self._local_review(local_review, scope, review, review_meta, now)
                    previous_ip = self.audit.db.execute(
                        "SELECT json_extract(body,'$.ip') FROM events WHERE json_extract(body,'$.phase')=? "
                        "AND json_extract(body,'$.scope_ref')=? LIMIT 1", (ATTEMPT_PHASE, reference)).fetchone()
                    if previous_ip and previous_ip[0] != address:
                        raise ValueError
                    current = active.get(reference)
                    if current:
                        _, evidence, checkpoint, _ = current
                        if evidence.ip != address:
                            raise ValueError
                        held = (IPReviewEvidence(**asdict(evidence)), IPReviewCheckpoint(**asdict(checkpoint)))
                        existing = True
                    else:
                        self._check_scope_capacity(reference, now, active_rows)
                        cutoff = self._last_release(reference)
                        event_id, digest = self._append_attempt({'phase':ATTEMPT_PHASE, 'schema_version':1,
                            **{name:meta[name] for name in _BINDING_FIELDS}, 'clock_floor':now,
                            'ip':address, 'scope_ref':reference, 'action':action, 'amount':amount,
                            'attempted_at_wall':now}, meta['last_event_id'])
                        meta.update(last_event_id=event_id, last_event_digest=digest, clock_floor=now)
                        self._save(meta)
                        count, total, small_count, small_bytes, limited = self._counts(reference, now, cutoff, active_rows)
                        code = ('ip_admission_history_review' if limited else
                                'ip_admission_split_review' if small_count >= self.config.split_requests
                                and small_bytes >= self.config.split_bytes else
                                'ip_admission_bulk_review' if total > self.config.bulk_bytes else None)
                        if code is not None:
                            evidence = IPReviewEvidence(review_ref='iprv_' + secrets.token_hex(16),
                                scope_ref=reference, ip=address, code=code, trigger_action=action,
                                trigger_amount=amount, attempted_requests=count, attempted_bytes=total,
                                small_requests=small_count, small_bytes=small_bytes, active_requests=0,
                                cancel_requested_requests=0, window_seconds=self.config.window_seconds,
                                review_seconds=self.config.review_seconds, history_limited=limited)
                            checkpoint = IPReviewCheckpoint(evidence.review_ref, reference, address,
                                self._key_sha, self._policy, now, now + self.config.review_seconds,
                                now + max(self.config.window_seconds, self.config.review_seconds))
                            new_global_pair = evidence, checkpoint
                    if local_pair is not None:
                        # Preserve the local cancellation's original evidence
                        # even when the selected shared hold is a different ref.
                        self._publish_pair(review, *local_pair, now)
                        if held is None and new_global_pair is None:
                            held = local_pair
                    if new_global_pair is not None:
                        # Decide from the original shared snapshot, but append
                        # the new global checkpoint after its local counterpart
                        # so its acknowledgement is the scope's current MAX.
                        self._publish_pair(review, *new_global_pair, now, after_id=event_id)
                        held = new_global_pair
                    if self.track_active:
                        if held is None:
                            if len(active_rows) >= self.config.max_active:
                                raise ValueError
                            receipt_binding = self._active_ledger.register(active_meta, meta, now,
                                event_id, scope, action, amount, self._last_release(reference))
                        elif event_id is not None:
                            self._active_ledger.mirror(active_meta, meta)
                        self._active_ledger.verified(now, review_meta, meta)
            with self._status_lock:
                self._available = True
                self._recorded = min(_MAX_INT, self._recorded + (event_id is not None))
                self._held = min(_MAX_INT, self._held + (held is not None))
                self._existing = min(_MAX_INT, self._existing + existing)
        except IPSharedWriterBusy:
            raise
        except Exception:
            with self._status_lock:
                self._available = False
            raise IPSharedAttemptsUnavailable() from None
        if held is not None:
            raise IPAdmissionHeld(held[0].code, evidence=held[0], checkpoint=held[1]) from None
        return self._active_ledger.mint(receipt_binding) if self.track_active else event_id

    def _active_snapshot(self, reader, review_meta, now):
        shared = object.__new__(IPSharedAttempts)
        shared.audit, shared._config = reader.audit, self.config
        shared._key_sha, shared._policy, shared._plane = self._key_sha, self._policy, self._plane
        shared_meta = shared._verified(now, review_meta)
        ledger = self._active_ledger.reader(reader.audit)
        active_meta, opened = ledger.verified(now, review_meta, shared_meta)
        return ledger, active_meta, shared_meta, opened

    def check_active(self, receipt, scope, action, amount):
        try:
            if not self.track_active:
                raise ValueError
            address, reference = _scope(scope)
            if type(action) is not str or action not in ('read','export') or not _integer(amount, 0):
                raise ValueError
            binding, body = self._active_ledger.owned_receipt(receipt)
            if (body['ip'],body['scope_ref'],body['action'],body['amount']) != (address,reference,action,amount):
                raise ValueError
            with self.state._readonly_snapshot(self.state._read_config()) as (reader, review_meta, _active, now):
                ledger, _meta, _shared_meta, _opened = self._active_snapshot(reader, review_meta, now)
                if ledger.receipt_state(binding, body) is not None:
                    raise ValueError
            return None
        except Exception:
            raise IPActiveAttemptsUnavailable() from None

    def finish_active(self, receipt, uncertain=False):
        try:
            if not self.track_active or type(uncertain) is not bool:
                raise ValueError
            binding, body = self._active_ledger.owned_receipt(receipt)
            with self.audit.lock:
                self._require_owned()
                with self.audit.atomic():
                    now = self._now()
                    _review, review_meta, _active = self._review_state(now)
                    shared_meta = self._verified(now, review_meta)
                    active_meta, _opened = self._active_ledger.verified(now, review_meta, shared_meta)
                    self._active_ledger.finish(active_meta, now, binding, body, uncertain)
                    self._active_ledger.verified(now, review_meta, shared_meta)
            return True
        except Exception:
            raise IPActiveAttemptsUnavailable() from None

    def _active_transaction(self):
        if not self.track_active or not self.audit.db.in_transaction or not self.audit.lock._is_owned():
            raise ValueError
        now = self._now()
        _review, review_meta, _active = self._review_state(now)
        shared_meta = self._verified(now, review_meta)
        active_meta, opened = self._active_ledger.verified(now, review_meta, shared_meta)
        return now, review_meta, shared_meta, active_meta, opened

    def _inspect_active_in_transaction(self, *, limit=50, before_register_event_id=None):
        """Private operator read; its caller supplies authentication and TX."""
        try:
            _now, _review_meta, _shared_meta, _meta, opened = self._active_transaction()
            if (type(limit) is not int or not 1 <= limit <= 200
                    or (before_register_event_id is not None and not _integer(before_register_event_id))):
                raise IPActiveReconciliationRejected()
            return self._active_ledger.inspect_open(opened, limit=limit,
                before_register_event_id=before_register_event_id)
        except IPActiveReconciliationRejected:
            raise IPActiveReconciliationRejected() from None
        except Exception:
            raise IPActiveAttemptsUnavailable() from None

    def _reconcile_active_in_transaction(self, *, register_event_id, expected_register_digest,
                                         expected_tip_event_id, expected_tip_digest,
                                         operator_ref, review_note):
        """Private charge-only mutation inside the operator's current lease."""
        try:
            now, review_meta, shared_meta, meta, opened = self._active_transaction()
            result = self._active_ledger.reconcile(meta, opened, now,
                register_event_id=register_event_id, expected_register_digest=expected_register_digest,
                expected_tip_event_id=expected_tip_event_id, expected_tip_digest=expected_tip_digest,
                operator_ref=operator_ref, review_note=review_note)
            self._active_ledger.verified(now, review_meta, shared_meta)
            return result
        except IPActiveReconciliationRejected:
            raise IPActiveReconciliationRejected() from None
        except Exception:
            raise IPActiveAttemptsUnavailable() from None

    def status(self):
        with self._status_lock:
            return {'enabled':True, 'persistent':True, 'available':self._available,
                    'track_active':self.track_active,
                    'reservations_recorded':self._recorded, 'reviews_raised':self._held,
                    'existing_reviews_observed':self._existing, 'local_observation_counters':True,
                    'single_sqlite_only':True, 'distributed_io_fencing':False, 'refunded_attempts':0}
