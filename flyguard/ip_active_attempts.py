"""Opt-in unfinished charges for registered I/O in one shared local SQLite.

An unfinished registration survives windows, releases and owner restart.
Uncertain I/O is not completed or refunded. An authenticated host coordinator
can reconcile one reviewed charge; these records never prove received bytes.
"""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
import math
import secrets
import threading
import weakref

from .audit import AuditLog
from .ip_review_state import IPReviewStateUnavailable, RELEASE_PHASE
from .sessions import sanitize_review_note


BOUND_PHASE = 'ip_active_attempts_bound'
REGISTER_PHASE = 'ip_active_attempt_registered'
FINISH_PHASE = 'ip_active_attempt_finished'
UNCERTAIN_PHASE = 'ip_active_attempt_uncertain'
RECONCILE_PHASE = 'ip_active_attempt_reconciled'
PRIVATE_PHASES = frozenset((BOUND_PHASE, REGISTER_PHASE, FINISH_PHASE, UNCERTAIN_PHASE, RECONCILE_PHASE))
META_TABLE = 'ip_active_attempts_meta'
_MAX_INT = 2**63 - 1
_BINDINGS = frozenset(('plane_id', 'shared_plane_id', 'review_plane_id', 'scope_key_sha256', 'policy_fingerprint'))
_BASE = _BINDINGS | {'phase', 'schema_version', 'clock_floor', 'timestamp'}
_SOURCE = frozenset(('attempt_event_id', 'ip', 'scope_ref', 'action', 'amount', 'attempted_at_wall',
                     'generation_event_id', 'owner_ref', 'nonce_sha256'))
_REGISTER = _BASE | _SOURCE
_TERMINAL = _REGISTER | {'register_event_id'}
_RECONCILE = _TERMINAL | {'register_digest', 'prior_uncertain_event_id', 'prior_uncertain_digest',
                          'operator_ref', 'review_note', 'known_received_bytes', 'reconciled_at_wall'}
_META = _BINDINGS | {'schema_version', 'genesis_id', 'genesis_digest', 'last_event_id',
                     'last_event_digest', 'clock_floor', 'shared_tip_event_id', 'shared_tip_digest'}


class IPActiveAttemptsUnavailable(IPReviewStateUnavailable):
    def __init__(self):
        RuntimeError.__init__(self, 'Active IP attempts are unavailable.')


class IPActiveReconciliationRejected(ValueError):
    def __init__(self):
        super().__init__('Active IP reconciliation request is invalid or stale.')


class IPActiveReceipt:
    __slots__ = ('__weakref__',)

    def __new__(cls):
        raise TypeError('Active receipts are issued by their owner.') from None

    def __repr__(self):
        return 'IPActiveReceipt(<host-local>)'

    __str__ = __repr__

    def __copy__(self):
        raise TypeError('Active receipts cannot be copied.') from None

    def __deepcopy__(self, _memo):
        raise TypeError('Active receipts cannot be copied.') from None

    def __reduce_ex__(self, _protocol):
        raise TypeError('Active receipts cannot be serialized.') from None

    def __getstate__(self):
        raise TypeError('Active receipts cannot be serialized.') from None


def _integer(value, lower=1):
    return type(value) is int and lower <= value <= _MAX_INT


def _hex(value, size=64):
    return type(value) is str and len(value) == size and all(c in '0123456789abcdef' for c in value)


def _wall(value):
    return type(value) in (int, float) and 0 <= value <= 2**53 and math.isfinite(value)


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def _hash(raw):
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _decode(raw, expected):
    if type(raw) is not str or len(raw) > 8192:
        raise ValueError
    body = json.loads(raw, object_pairs_hook=_pairs)
    if type(body) is not dict or set(body) != expected or _canonical(body) != raw:
        raise ValueError
    return body


def _scope(address, reference):
    if (type(address) is not str or not 0 < len(address) <= 64 or '%' in address
            or type(reference) is not str or not reference.startswith('ipa_') or not _hex(reference[4:])):
        raise ValueError
    parsed = ipaddress.ip_address(address)
    if type(parsed) is ipaddress.IPv6Address and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if str(parsed) != address or parsed.is_unspecified or parsed.is_multicast:
        raise ValueError


def _review_note(value):
    if type(value) is not str:
        raise ValueError
    clean = sanitize_review_note(value)
    if not 1 <= len(clean) <= 480 or any(ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError
    clean.encode('utf-8')
    return clean


@dataclass(frozen=True, slots=True, repr=False)
class _ReceiptBinding:
    register_id: int
    raw: str
    nonce: bytes


class _IPActiveLedger:
    def __init__(self, audit, config, key_sha, policy):
        self.audit, self.config = audit, config
        self._key_sha, self._policy = key_sha, policy
        self._owner_ref = 'ipao_' + secrets.token_hex(16)
        self._owners_lock = threading.Lock()
        # Completed handles add no strong retention: the caller owns their
        # lifetime. Forged/copy objects are never keys in this owner registry.
        self._receipts = weakref.WeakKeyDictionary()

    @staticmethod
    def assert_disabled_in_transaction(audit):
        if not audit.db.in_transaction or not audit.lock._is_owned():
            raise ValueError
        if audit.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (META_TABLE,)).fetchone():
            raise ValueError
        with closing(audit.db.execute(
                "SELECT 1 FROM events WHERE json_extract(body,'$.phase') IN (?,?,?,?,?) LIMIT 1",
                (BOUND_PHASE, REGISTER_PHASE, FINISH_PHASE, UNCERTAIN_PHASE, RECONCILE_PHASE))) as cursor:
            if cursor.fetchone() is not None:
                raise ValueError

    @staticmethod
    def assert_disabled_allowed(audit):
        try:
            if not isinstance(audit, AuditLog):
                raise ValueError
            with audit.lock:
                if audit.db.in_transaction:
                    raise ValueError
                with audit.atomic():
                    if audit.verify() is not True:
                        raise ValueError
                    _IPActiveLedger.assert_disabled_in_transaction(audit)
        except Exception:
            raise IPActiveAttemptsUnavailable() from None

    def _owned(self):
        if not self.audit.db.in_transaction or not self.audit.lock._is_owned():
            raise ValueError

    def _save(self, meta, *, insert=False):
        raw = _canonical(meta)
        sql = ('INSERT INTO ip_active_attempts_meta VALUES(1,?,?)' if insert else
               'UPDATE ip_active_attempts_meta SET body=?,digest=? WHERE singleton=1')
        with closing(self.audit.db.execute(sql, (raw, _hash(raw)))) as cursor:
            if cursor.rowcount != 1:
                raise ValueError

    def _append(self, expected):
        before = self.audit.db.execute('SELECT id,digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
        if not before or not _integer(before[0]) or not _hex(before[1]):
            raise ValueError
        event_id = self.audit.append(expected)
        if not _integer(event_id) or event_id <= before[0]:
            raise ValueError
        row = self.audit.db.execute('SELECT body,previous,digest FROM events WHERE id=?', (event_id,)).fetchone()
        if not row:
            raise ValueError
        expected_fields = (_BASE if expected['phase'] == BOUND_PHASE else
                           _REGISTER if expected['phase'] == REGISTER_PHASE else
                           _RECONCILE if expected['phase'] == RECONCILE_PHASE else _TERMINAL)
        body = _decode(row[0], expected_fields)
        if (any(type(body[name]) is not type(value) or body[name] != value for name, value in expected.items())
                or not _wall(body['timestamp']) or row[1] != before[1] or not _hex(row[2])
                or _hash(row[1] + row[0]) != row[2]
                or self.audit.db.execute('SELECT id,digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
                    != (event_id, row[2])):
            raise ValueError
        return event_id, row[2], row[0]

    def initialize(self, now, review_meta, shared_meta):
        self._owned()
        if not self.audit.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (META_TABLE,)).fetchone():
            if self.audit.db.execute("SELECT 1 FROM events WHERE json_extract(body,'$.phase') IN (?,?,?,?,?) LIMIT 1",
                    (BOUND_PHASE, REGISTER_PHASE, FINISH_PHASE, UNCERTAIN_PHASE, RECONCILE_PHASE)).fetchone():
                raise ValueError
            self.audit.db.execute('CREATE TABLE ip_active_attempts_meta '
                '(singleton INTEGER PRIMARY KEY CHECK(singleton=1),body TEXT NOT NULL,digest TEXT NOT NULL)').close()
            binding = {'plane_id':secrets.token_hex(16), 'shared_plane_id':shared_meta['plane_id'],
                       'review_plane_id':review_meta['plane_id'], 'scope_key_sha256':self._key_sha,
                       'policy_fingerprint':self._policy}
            event_id, digest, _ = self._append({'phase':BOUND_PHASE, 'schema_version':1, **binding, 'clock_floor':now})
            self._save({'schema_version':1, **binding, 'genesis_id':event_id, 'genesis_digest':digest,
                'last_event_id':event_id, 'last_event_digest':digest, 'clock_floor':now,
                'shared_tip_event_id':shared_meta['last_event_id'], 'shared_tip_digest':shared_meta['last_event_digest']}, insert=True)
        meta, _ = self.verified(now, review_meta, shared_meta)
        self._plane = meta['plane_id']
        return meta

    def reader(self, audit):
        result = object.__new__(_IPActiveLedger)
        result.audit, result.config = audit, self.config
        result._key_sha, result._policy, result._plane = self._key_sha, self._policy, self._plane
        return result

    def _source(self, body, event_id):
        _scope(body['ip'], body['scope_ref'])
        if (not _integer(body['attempt_event_id']) or body['attempt_event_id'] >= event_id
                or type(body['action']) is not str or body['action'] not in ('read', 'export')
                or not _integer(body['amount'], 0) or not _wall(body['attempted_at_wall'])
                or body['attempted_at_wall'] > body['clock_floor']
                or not _integer(body['generation_event_id'], 0)
                or type(body['owner_ref']) is not str or not body['owner_ref'].startswith('ipao_')
                or not _hex(body['owner_ref'][5:], 32) or not _hex(body['nonce_sha256'])):
            raise ValueError
        row = self.audit.db.execute('SELECT body FROM events WHERE id=?', (body['attempt_event_id'],)).fetchone()
        if not row:
            raise ValueError
        attempt = json.loads(row[0], object_pairs_hook=_pairs)
        if (attempt.get('phase') != 'ip_shared_attempt' or attempt.get('plane_id') != body['shared_plane_id']
                or any(attempt.get(name) != body[name] for name in
                       ('ip', 'scope_ref', 'action', 'amount', 'attempted_at_wall', 'scope_key_sha256', 'policy_fingerprint', 'review_plane_id'))):
            raise ValueError

    def _terminal_rows(self, register_id):
        return self.audit.db.execute(
            "SELECT id,body,digest FROM events WHERE json_extract(body,'$.phase') IN (?,?) "
            "AND json_extract(body,'$.register_event_id')=? ORDER BY id LIMIT 2",
            (FINISH_PHASE, UNCERTAIN_PHASE, register_id)).fetchall()

    def _reconciliation_rows(self, register_id):
        return self.audit.db.execute(
            "SELECT id,body,digest FROM events WHERE json_extract(body,'$.phase')=? "
            "AND json_extract(body,'$.register_event_id')=? LIMIT 2",
            (RECONCILE_PHASE, register_id)).fetchall()

    def _validate_reconciliation(self, event_id, body, register_digest):
        if (not _hex(body['register_digest']) or body['register_digest'] != register_digest
                or type(body['operator_ref']) is not str or not body['operator_ref'].startswith('ipop_')
                or not _hex(body['operator_ref'][5:])
                or _review_note(body['review_note']) != body['review_note']
                or body['known_received_bytes'] is not None
                or not _wall(body['reconciled_at_wall']) or body['reconciled_at_wall'] != body['clock_floor']):
            raise ValueError
        previous = self._terminal_rows(body['register_event_id'])
        if len(previous) > 1:
            raise ValueError
        if not previous:
            if body['prior_uncertain_event_id'] is not None or body['prior_uncertain_digest'] is not None:
                raise ValueError
        else:
            prior_id, raw, digest = previous[0]
            terminal = _decode(raw, _TERMINAL)
            if (terminal['phase'] != UNCERTAIN_PHASE or prior_id >= event_id
                    or not _integer(body['prior_uncertain_event_id'])
                    or body['prior_uncertain_event_id'] != prior_id
                    or not _hex(body['prior_uncertain_digest']) or body['prior_uncertain_digest'] != digest):
                raise ValueError

    def verified(self, now, review_meta, shared_meta):
        if self.audit.verify() is not True:
            raise ValueError
        rows = self.audit.db.execute('SELECT singleton,body,digest FROM ip_active_attempts_meta LIMIT 2').fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise ValueError
        meta = _decode(rows[0][1], _META)
        if (not _hex(rows[0][2]) or not hmac.compare_digest(rows[0][2], _hash(rows[0][1]))
                or type(meta['schema_version']) is not int or meta['schema_version'] != 1
                or not _hex(meta['plane_id'], 32) or meta['shared_plane_id'] != shared_meta['plane_id']
                or meta['review_plane_id'] != review_meta['plane_id']
                or meta['scope_key_sha256'] != self._key_sha or meta['policy_fingerprint'] != self._policy
                or not _integer(meta['genesis_id']) or not _hex(meta['genesis_digest'])
                or not _integer(meta['last_event_id']) or not _hex(meta['last_event_digest'])
                or not _wall(meta['clock_floor']) or meta['clock_floor'] > now
                or meta['shared_tip_event_id'] != shared_meta['last_event_id']
                or meta['shared_tip_digest'] != shared_meta['last_event_digest']
                or (hasattr(self, '_plane') and self._plane != meta['plane_id'])):
            raise ValueError
        for field, phases in (('attempt_event_id', (REGISTER_PHASE,)),
                              ('register_event_id', (FINISH_PHASE, UNCERTAIN_PHASE)),
                              ('register_event_id', (RECONCILE_PHASE,))):
            if self.audit.db.execute("SELECT 1 FROM events WHERE json_extract(body,'$.phase') IN (" + ','.join('?' for _ in phases) +
                    ") GROUP BY json_extract(body,?) HAVING COUNT(*)>1 LIMIT 1", (*phases, '$.' + field)).fetchone():
                raise ValueError
        if self.audit.db.execute("SELECT 1 FROM events WHERE json_extract(body,'$.phase')=? "
                "GROUP BY json_extract(body,'$.owner_ref'),json_extract(body,'$.nonce_sha256') HAVING COUNT(*)>1 LIMIT 1",
                (REGISTER_PHASE,)).fetchone():
            raise ValueError
        seen, floor, latest = False, None, None
        with closing(self.audit.db.execute("SELECT id,body,digest FROM events WHERE json_extract(body,'$.phase') IN (?,?,?,?,?) ORDER BY id",
                (BOUND_PHASE, REGISTER_PHASE, FINISH_PHASE, UNCERTAIN_PHASE, RECONCILE_PHASE))) as cursor:
            for event_id, raw, digest in cursor:
                phase = json.loads(raw, object_pairs_hook=_pairs)['phase']
                body = _decode(raw, _BASE if phase == BOUND_PHASE else _REGISTER if phase == REGISTER_PHASE else
                               _RECONCILE if phase == RECONCILE_PHASE else _TERMINAL)
                if (type(body['schema_version']) is not int or body['schema_version'] != 1
                        or any(body[name] != meta[name] for name in _BINDINGS)
                        or not _wall(body['timestamp']) or not _wall(body['clock_floor']) or body['clock_floor'] > now
                        or (floor is not None and body['clock_floor'] < floor)):
                    raise ValueError
                if phase == BOUND_PHASE:
                    if (seen or event_id != meta['genesis_id'] or digest != meta['genesis_digest']
                            or event_id <= max(review_meta['genesis_id'], shared_meta['genesis_id'])):
                        raise ValueError
                    seen = True
                else:
                    if not seen:
                        raise ValueError
                    self._source(body, event_id)
                    if phase == REGISTER_PHASE:
                        release = self.audit.db.execute("SELECT MAX(id) FROM events WHERE id<? AND json_extract(body,'$.phase')=? "
                            "AND json_extract(body,'$.scope_ref')=?", (event_id, RELEASE_PHASE, body['scope_ref'])).fetchone()[0] or 0
                        if (body['generation_event_id'] != release or release >= body['attempt_event_id']
                                or body['attempted_at_wall'] != body['clock_floor']):
                            raise ValueError
                    else:
                        if not _integer(body['register_event_id']) or body['register_event_id'] >= event_id:
                            raise ValueError
                        row = self.audit.db.execute('SELECT body,digest FROM events WHERE id=?', (body['register_event_id'],)).fetchone()
                        if not row:
                            raise ValueError
                        register = _decode(row[0], _REGISTER)
                        if register['phase'] != REGISTER_PHASE or register['clock_floor'] > body['clock_floor'] or any(register[name] != body[name] for name in _SOURCE | _BINDINGS):
                            raise ValueError
                        if phase == RECONCILE_PHASE:
                            self._validate_reconciliation(event_id, body, row[1])
                floor, latest = body['clock_floor'], (event_id, digest)
        if not seen or latest != (meta['last_event_id'], meta['last_event_digest']) or floor != meta['clock_floor']:
            raise ValueError
        opened = []
        with closing(self.audit.db.execute("SELECT r.id,r.body FROM events r WHERE json_extract(r.body,'$.phase')=? AND NOT EXISTS "
                "(SELECT 1 FROM events f WHERE json_extract(f.body,'$.phase') IN (?,?) AND json_extract(f.body,'$.register_event_id')=r.id) "
                'ORDER BY r.id LIMIT ?', (REGISTER_PHASE, FINISH_PHASE, RECONCILE_PHASE, self.config.max_active + 1))) as cursor:
            for event_id, raw in cursor:
                opened.append((event_id, _decode(raw, _REGISTER)))
        per_scope = {}
        for _, row in opened:
            per_scope[row['scope_ref']] = per_scope.get(row['scope_ref'], 0) + 1
        if (len(opened) > self.config.max_active or len(per_scope) > self.config.max_scopes
                or any(count > self.config.max_events_per_scope for count in per_scope.values())):
            raise ValueError
        return meta, opened

    def mirror(self, meta, shared_meta):
        self._owned()
        meta = dict(meta)
        meta.update(shared_tip_event_id=shared_meta['last_event_id'], shared_tip_digest=shared_meta['last_event_digest'])
        self._save(meta)
        return meta

    def register(self, meta, shared_meta, now, attempt_id, scope, action, amount, generation):
        self._owned()
        nonce = secrets.token_bytes(32)
        expected = {'phase':REGISTER_PHASE, 'schema_version':1,
            **{name:meta[name] for name in _BINDINGS}, 'clock_floor':now,
            'attempt_event_id':attempt_id, 'ip':scope[0], 'scope_ref':scope[1], 'action':action,
            'amount':amount, 'attempted_at_wall':now, 'generation_event_id':generation,
            'owner_ref':self._owner_ref, 'nonce_sha256':hashlib.sha256(nonce).hexdigest()}
        event_id, digest, raw = self._append(expected)
        meta = dict(meta)
        meta.update(last_event_id=event_id, last_event_digest=digest, clock_floor=now,
                    shared_tip_event_id=shared_meta['last_event_id'], shared_tip_digest=shared_meta['last_event_digest'])
        self._save(meta)
        return _ReceiptBinding(event_id, raw, nonce)

    def mint(self, binding):
        receipt = object.__new__(IPActiveReceipt)
        with self._owners_lock:
            self._receipts[receipt] = binding
        return receipt

    def owned_receipt(self, receipt):
        if type(receipt) is not IPActiveReceipt:
            raise ValueError
        with self._owners_lock:
            binding = self._receipts.get(receipt)
        if type(binding) is not _ReceiptBinding:
            raise ValueError
        body = _decode(binding.raw, _REGISTER)
        if body['owner_ref'] != self._owner_ref or not hmac.compare_digest(body['nonce_sha256'], hashlib.sha256(binding.nonce).hexdigest()):
            raise ValueError
        return binding, body

    def receipt_state(self, binding, body):
        row = self.audit.db.execute('SELECT body FROM events WHERE id=?', (binding.register_id,)).fetchone()
        if not row or row[0] != binding.raw:
            raise ValueError
        reconciled = self._reconciliation_rows(binding.register_id)
        if len(reconciled) > 1:
            raise ValueError
        if reconciled:
            return RECONCILE_PHASE
        terminal = self._terminal_rows(binding.register_id)
        if len(terminal) > 1:
            raise ValueError
        return _decode(terminal[0][1], _TERMINAL)['phase'] if terminal else None

    def inspect_open(self, opened, *, limit, before_register_event_id):
        self._owned()
        selected = [(event_id, body) for event_id, body in reversed(opened)
                    if before_register_event_id is None or event_id < before_register_event_id]
        records = []
        for event_id, body in selected[:limit]:
            digest = self.audit.db.execute('SELECT digest FROM events WHERE id=?', (event_id,)).fetchone()[0]
            terminal = self._terminal_rows(event_id)
            uncertain = terminal[0] if terminal else None
            if uncertain is not None and _decode(uncertain[1], _TERMINAL)['phase'] != UNCERTAIN_PHASE:
                raise ValueError
            records.append({'register_event_id':event_id, 'register_digest':digest,
                **{name:body[name] for name in ('attempt_event_id','ip','scope_ref','action','amount',
                                              'generation_event_id','owner_ref')},
                'status':'uncertain' if uncertain is not None else 'pending', 'known_received_bytes':None,
                'uncertain_event_id':None if uncertain is None else uncertain[0],
                'uncertain_digest':None if uncertain is None else uncertain[2]})
        recent = []
        with closing(self.audit.db.execute(
                "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? ORDER BY id DESC LIMIT ?",
                (RECONCILE_PHASE, min(limit, 50)))) as cursor:
            for event_id, raw in cursor:
                recent.append({'event_id':event_id, **_decode(raw, _RECONCILE)})
        tip = self.audit.db.execute('SELECT id,digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
        more = len(selected) > limit
        return {'records':records, 'has_more':more,
                'next_before_register_event_id':records[-1]['register_event_id'] if more else None,
                'tip_event_id':tip[0], 'tip_digest':tip[1], 'recent_reconciliations':recent}

    def reconcile(self, meta, opened, now, *, register_event_id, expected_register_digest,
                  expected_tip_event_id, expected_tip_digest, operator_ref, review_note):
        self._owned()
        if (not _integer(register_event_id) or not _hex(expected_register_digest)
                or not _integer(expected_tip_event_id) or not _hex(expected_tip_digest)
                or type(operator_ref) is not str or not operator_ref.startswith('ipop_')
                or not _hex(operator_ref[5:])):
            raise IPActiveReconciliationRejected()
        try:
            note = _review_note(review_note)
        except Exception:
            raise IPActiveReconciliationRejected() from None
        tip = self.audit.db.execute('SELECT id,digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
        if tip != (expected_tip_event_id, expected_tip_digest):
            raise IPActiveReconciliationRejected()
        selected = next((body for event_id, body in opened if event_id == register_event_id), None)
        if selected is None:
            raise IPActiveReconciliationRejected()
        register_digest = self.audit.db.execute('SELECT digest FROM events WHERE id=?', (register_event_id,)).fetchone()[0]
        if register_digest != expected_register_digest:
            raise IPActiveReconciliationRejected()
        previous = self._terminal_rows(register_event_id)
        if len(previous) > 1:
            raise ValueError
        uncertain = previous[0] if previous else None
        if uncertain is not None and _decode(uncertain[1], _TERMINAL)['phase'] != UNCERTAIN_PHASE:
            raise IPActiveReconciliationRejected()
        expected = {name:value for name,value in selected.items() if name not in ('phase','timestamp','clock_floor')}
        expected.update(phase=RECONCILE_PHASE, clock_floor=now, register_event_id=register_event_id,
            register_digest=register_digest, prior_uncertain_event_id=None if uncertain is None else uncertain[0],
            prior_uncertain_digest=None if uncertain is None else uncertain[2],
            operator_ref=operator_ref, review_note=note, known_received_bytes=None, reconciled_at_wall=now)
        event_id, digest, _ = self._append(expected)
        meta = dict(meta)
        meta.update(last_event_id=event_id, last_event_digest=digest, clock_floor=now)
        self._save(meta)
        return {'reconcile_event_id':event_id, 'register_event_id':register_event_id,
                'attempt_event_id':selected['attempt_event_id'], 'ip':selected['ip'], 'scope_ref':selected['scope_ref'],
                'removed_charge':True, 'authority_restored':False, 'quota_reset':False,
                'known_received_bytes':None, 'tip_event_id':event_id, 'tip_digest':digest}

    def finish(self, meta, now, binding, body, uncertain):
        self._owned()
        terminal = self.receipt_state(binding, body)
        phase = UNCERTAIN_PHASE if uncertain else FINISH_PHASE
        if terminal is not None:
            if terminal == RECONCILE_PHASE:
                return
            if terminal != phase:
                raise ValueError
            return
        expected = {name:value for name,value in body.items() if name not in ('phase', 'timestamp', 'clock_floor')}
        expected.update(phase=phase, clock_floor=now, register_event_id=binding.register_id)
        event_id, digest, _ = self._append(expected)
        meta = dict(meta)
        meta.update(last_event_id=event_id, last_event_digest=digest, clock_floor=now)
        self._save(meta)
