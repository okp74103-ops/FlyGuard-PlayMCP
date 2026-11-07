"""Opt-in recovery of automatic-review intent, never authority or receipts.

The independent metadata marker detects a partial checkpoint tail deletion or
metadata rollback. A host rewriting or restoring the entire database needs an
external anchor to be detected. This backend is for one live admission gate.
"""
from dataclasses import asdict, fields
from contextlib import closing, contextmanager
import hashlib
import hmac
import ipaddress
import json
import math
from pathlib import Path
import secrets
import sqlite3
import threading
import time

from .audit import AuditLog
from .ip_admission import (IPAdmissionConfig, IPReviewEvidence, IPReviewCheckpoint,
                           admission_policy_fingerprint)
from .ip_review_journal import IPReviewJournal, PHASE as IP_REVIEW_PHASE
from .sessions import sanitize_review_note


BOUND_PHASE = 'ip_admission_state_bound'
CHECKPOINT_PHASE = 'ip_admission_review_checkpoint'
RECOVERY_PHASE = 'ip_admission_review_recovery'
RELEASE_PHASE = 'ip_admission_review_release'
PRIVATE_PHASES = frozenset((BOUND_PHASE, CHECKPOINT_PHASE, RECOVERY_PHASE, RELEASE_PHASE))
META_TABLE = 'ip_admission_state_meta'
_TABLE = META_TABLE
_MAX_ID = 2**63 - 1
_EVIDENCE_FIELDS = frozenset(field.name for field in fields(IPReviewEvidence))
_CHECKPOINT_FIELDS = frozenset(field.name for field in fields(IPReviewCheckpoint))
_GENESIS_FIELDS = frozenset(('phase', 'schema_version', 'plane_id',
                            'scope_key_sha256', 'policy_fingerprint',
                            'clock_floor', 'timestamp'))
_EVENT_FIELDS = (_EVIDENCE_FIELDS | _CHECKPOINT_FIELDS |
                 {'phase', 'schema_version', 'plane_id', 'intent_event_id',
                  'clock_floor', 'timestamp'})
_RECOVERY_FIELDS = frozenset(('phase', 'schema_version', 'plane_id',
    'scope_key_sha256', 'policy_fingerprint', 'clock_floor', 'timestamp',
    'source_intent_event_id', 'source_review_ref', 'intent_event_id',
    'checkpoint_event_id', 'review_ref', 'operator_ref', 'review_note',
    'recovered_at_wall', 'original_capture_wall_known', 'evidence_basis'))
_RELEASE_FIELDS = frozenset(('phase', 'schema_version', 'plane_id',
    'scope_key_sha256', 'policy_fingerprint', 'clock_floor', 'timestamp',
    'scope_ref', 'ip', 'through_checkpoint_event_id', 'through_review_ref',
    'basis_checkpoint_event_id', 'operator_ref', 'review_note',
    'released_at_wall', 'release_basis'))
_META_FIELDS = frozenset(('schema_version', 'plane_id', 'scope_key',
                         'scope_key_sha256', 'policy_fingerprint', 'genesis_id',
                         'genesis_digest', 'last_checkpoint_id',
                         'last_checkpoint_digest', 'clock_floor'))


class IPReviewStateUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('IP review state is unavailable.')


class IPReviewRecoveryRejected(ValueError):
    def __init__(self):
        super().__init__('IP review recovery request is invalid or stale.')


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _hex(value, size=64):
    return (type(value) is str and len(value) == size
            and all(char in '0123456789abcdef' for char in value))


def _number(value):
    return (type(value) in (int, float) and 0 <= value <= 2**53
            and math.isfinite(value))


def _positive(value):
    return type(value) is int and 1 <= value <= _MAX_ID


def _review_note(value):
    if type(value) is not str:
        raise ValueError
    clean = sanitize_review_note(value)
    if (not 1 <= len(clean) <= 480 or any(ord(char) < 32 or ord(char) == 127 for char in clean)):
        raise ValueError
    clean.encode('utf-8')
    return clean


def _pairs(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ValueError
        result[name] = value
    return result


def _decode(raw, expected):
    if type(raw) is not str or len(raw) > 16384:
        raise ValueError
    value = json.loads(raw, object_pairs_hook=_pairs)
    if type(value) is not dict or set(value) != expected or _canonical(value) != raw:
        raise ValueError
    return value


class _ReadOnlyAudit:
    """Only the narrow chain-reader surface; never the parent connection."""
    __slots__ = ('db', 'lock', 'path')
    verify = AuditLog.verify

    def __init__(self, connection, path):
        self.db, self.path = connection, path
        self.lock = threading.RLock()


class IPReviewState:
    @staticmethod
    def assert_disabled_allowed(audit):
        """A persisted plane cannot silently become an unprotected RAM gate."""
        try:
            if not isinstance(audit, AuditLog):
                raise ValueError
            with audit.lock:
                if audit.db.in_transaction:
                    raise ValueError
                with audit.atomic():
                    if audit.verify() is not True or audit.db.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (_TABLE,)).fetchone():
                        raise ValueError
                    with closing(audit.db.execute(
                            'SELECT body FROM events WHERE body LIKE ?',
                            ('%"phase":"ip_admission_state_bound"%',))) as cursor:
                        for row in cursor:
                            if json.loads(row[0], object_pairs_hook=_pairs).get('phase') == BOUND_PHASE:
                                raise ValueError
        except Exception:
            raise IPReviewStateUnavailable() from None

    def __init__(self, audit, config, wall_clock=time.time):
        try:
            if (not isinstance(audit, AuditLog) or type(config) is not IPAdmissionConfig
                    or not callable(wall_clock)):
                raise ValueError
            config = IPAdmissionConfig(**asdict(config))
            if not config.enabled or not config.persist_reviews:
                raise ValueError
            self.audit, self.config, self._wall_clock = audit, config, wall_clock
            self._readonly_uri = Path(audit.path).resolve().as_uri() + '?mode=ro'
            self._policy = admission_policy_fingerprint(config)
            if not _hex(self._policy):
                raise ValueError
            with audit.lock:
                self._require_owned()
                with audit.atomic():
                    now = self._now()
                    table = audit.db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (_TABLE,)).fetchone()
                    if not table:
                        if audit.db.execute(
                                "SELECT 1 FROM events WHERE json_extract(body,'$.phase') IN (?,?,?,?) LIMIT 1",
                                tuple(PRIVATE_PHASES)).fetchone():
                            raise ValueError
                        self._bootstrap(now)
                    meta, _, _ = self._verified(now)
                    self._require_complete(meta)
                    scope_key = bytes.fromhex(meta['scope_key'])
            self._scope_key = scope_key
        except Exception:
            raise IPReviewStateUnavailable() from None

    @classmethod
    def _from_recovery_transaction(cls, audit, config, *, wall_clock=time.time):
        """Inspect an existing plane inside an authenticated owner's transaction.

        This private factory never bootstraps, changes a key or grants access.
        The caller supplies the operator/session lease and commits the result.
        """
        try:
            if (cls is not IPReviewState or not isinstance(audit, AuditLog)
                    or type(config) is not IPAdmissionConfig or not callable(wall_clock)):
                raise ValueError
            config = IPAdmissionConfig(**asdict(config))
            if not config.enabled or not config.persist_reviews:
                raise ValueError
            state = object.__new__(cls)
            state.audit, state.config, state._wall_clock = audit, config, wall_clock
            state._readonly_uri = Path(audit.path).resolve().as_uri() + '?mode=ro'
            state._policy = admission_policy_fingerprint(config)
            state._require_recovery_transaction()
            meta, _, _ = state._verified(state._now())
            # Skip only the missing-checkpoint refusal. Malformed or ambiguous
            # post-genesis intents are not an operator-recoverable condition.
            with closing(state._incomplete_intents(meta)) as pending:
                for _ in pending:
                    pass
            state._scope_key = bytes.fromhex(meta['scope_key'])
            return state
        except Exception:
            raise IPReviewStateUnavailable() from None

    @property
    def scope_key(self):
        return self._scope_key

    def _now(self):
        value = self._wall_clock()
        if not _number(value):
            raise ValueError
        return value

    def _require_owned(self):
        if self.audit.db.in_transaction or not any(
                row[1] == 'main' and type(row[2]) is str and bool(row[2])
                for row in self.audit.db.execute('PRAGMA database_list')):
            raise ValueError

    def _require_recovery_transaction(self):
        if not self.audit.db.in_transaction or not self.audit.lock._is_owned():
            raise ValueError
        with closing(self.audit.db.execute('PRAGMA database_list')) as cursor:
            if not any(row[1] == 'main' and type(row[2]) is str and bool(row[2]) for row in cursor):
                raise ValueError

    def _save_meta(self, meta, insert=False):
        raw = _canonical(meta)
        if insert:
            self.audit.db.execute('INSERT INTO ip_admission_state_meta VALUES(1,?,?)', (raw, _digest(raw)))
        else:
            cursor = self.audit.db.execute(
                'UPDATE ip_admission_state_meta SET body=?,digest=? WHERE singleton=1', (raw, _digest(raw)))
            if cursor.rowcount != 1:
                raise ValueError

    def _bootstrap(self, now):
        if self.audit.verify() is not True:
            raise ValueError
        self.audit.db.execute('CREATE TABLE ip_admission_state_meta '
                              '(singleton INTEGER PRIMARY KEY CHECK(singleton=1),'
                              'body TEXT NOT NULL,digest TEXT NOT NULL)')
        key = secrets.token_bytes(32)
        meta = {'schema_version':1, 'plane_id':secrets.token_hex(16),
                'scope_key':key.hex(), 'scope_key_sha256':hashlib.sha256(key).hexdigest(),
                'policy_fingerprint':self._policy, 'clock_floor':now}
        event_id = self.audit.append({'phase':BOUND_PHASE, 'schema_version':1,
            **{name:meta[name] for name in ('plane_id', 'scope_key_sha256', 'policy_fingerprint', 'clock_floor')}})
        digest = self.audit.db.execute('SELECT digest FROM events WHERE id=?', (event_id,)).fetchone()[0]
        meta.update(genesis_id=event_id, genesis_digest=digest,
                    last_checkpoint_id=event_id, last_checkpoint_digest=digest)
        self._save_meta(meta, insert=True)

    def _meta(self):
        rows = self.audit.db.execute('SELECT singleton,body,digest FROM ip_admission_state_meta LIMIT 2').fetchall()
        if len(rows) != 1 or type(rows[0][0]) is not int or rows[0][0] != 1:
            raise ValueError
        meta = _decode(rows[0][1], _META_FIELDS)
        if (not _hex(rows[0][2]) or not hmac.compare_digest(rows[0][2], _digest(rows[0][1]))
                or type(meta['schema_version']) is not int or meta['schema_version'] != 1
                or not _hex(meta['plane_id'], 32) or not _hex(meta['scope_key'])
                or not _hex(meta['scope_key_sha256']) or not _hex(meta['policy_fingerprint'])
                or meta['policy_fingerprint'] != self._policy
                or not _positive(meta['genesis_id']) or not _hex(meta['genesis_digest'])
                or not _positive(meta['last_checkpoint_id']) or not _hex(meta['last_checkpoint_digest'])
                or not _number(meta['clock_floor'])
                or not hmac.compare_digest(meta['scope_key_sha256'],
                        hashlib.sha256(bytes.fromhex(meta['scope_key'])).hexdigest())):
            raise ValueError
        if hasattr(self, '_scope_key') and not hmac.compare_digest(self._scope_key, bytes.fromhex(meta['scope_key'])):
            raise ValueError
        return meta

    def _captured(self, evidence, checkpoint, meta, now):
        if type(evidence) is not IPReviewEvidence or type(checkpoint) is not IPReviewCheckpoint:
            raise ValueError
        evidence = IPReviewEvidence(**asdict(evidence))
        checkpoint = IPReviewCheckpoint(**asdict(checkpoint))
        for name in ('review_ref', 'scope_ref', 'ip'):
            if getattr(evidence, name) != getattr(checkpoint, name):
                raise ValueError
        if (checkpoint.scope_key_sha256 != meta['scope_key_sha256']
                or checkpoint.policy_fingerprint != self._policy
                or evidence.window_seconds != self.config.window_seconds
                or evidence.review_seconds != self.config.review_seconds
                or not _number(checkpoint.captured_wall) or checkpoint.captured_wall > now
                or checkpoint.review_until_wall != checkpoint.captured_wall + self.config.review_seconds
                or checkpoint.recovery_until_wall != checkpoint.captured_wall + max(
                    self.config.window_seconds, self.config.review_seconds)):
            raise ValueError
        return evidence, checkpoint

    def _intent(self, intent_id, evidence):
        if not _positive(intent_id):
            raise ValueError
        row = self.audit.db.execute('SELECT id,body FROM events WHERE id=?', (intent_id,)).fetchone()
        if not row:
            raise ValueError
        record = IPReviewJournal._decode(*row)
        if any(record[name] != getattr(evidence, name) for name in _EVIDENCE_FIELDS):
            raise ValueError
        matches = self.audit.db.execute(
            "SELECT id FROM events WHERE json_extract(body,'$.phase')='ip_admission_review' "
            "AND json_extract(body,'$.review_ref')=? LIMIT 2", (evidence.review_ref,)).fetchall()
        if len(matches) != 1 or matches[0][0] != intent_id:
            raise ValueError

    def _checkpoints_for_intent(self, intent_id):
        return self.audit.db.execute(
            "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? "
            "AND json_extract(body,'$.intent_event_id')=? LIMIT 2",
            (CHECKPOINT_PHASE, intent_id)).fetchall()

    def _recoveries_for_source(self, intent_id):
        return self.audit.db.execute(
            "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? "
            "AND json_extract(body,'$.source_intent_event_id')=? LIMIT 2",
            (RECOVERY_PHASE, intent_id)).fetchall()

    def _validate_recovery(self, event_id, body, meta):
        source_id, intent_id, checkpoint_id = (body[name] for name in
            ('source_intent_event_id', 'intent_event_id', 'checkpoint_event_id'))
        if (not all(_positive(value) for value in (source_id, intent_id, checkpoint_id))
                or not meta['genesis_id'] < source_id < intent_id < checkpoint_id < event_id
                or body['scope_key_sha256'] != meta['scope_key_sha256']
                or body['policy_fingerprint'] != self._policy
                or type(body['operator_ref']) is not str or not body['operator_ref'].startswith('ipop_')
                or not _hex(body['operator_ref'][5:])
                or _review_note(body['review_note']) != body['review_note']
                or body['original_capture_wall_known'] is not False
                or body['evidence_basis'] != 'historical_intent_snapshot'
                or not _number(body['recovered_at_wall'])
                or body['recovered_at_wall'] > body['clock_floor']):
            raise ValueError
        originals = self.audit.db.execute('SELECT id,body FROM events WHERE id=?', (source_id,)).fetchone()
        replacements = self.audit.db.execute('SELECT id,body FROM events WHERE id=?', (intent_id,)).fetchone()
        checkpoint_row = self.audit.db.execute('SELECT id,body FROM events WHERE id=?', (checkpoint_id,)).fetchone()
        if not originals or not replacements or not checkpoint_row or self._checkpoints_for_intent(source_id):
            raise ValueError
        source = IPReviewJournal._decode(*originals)
        replacement = IPReviewJournal._decode(*replacements)
        source_evidence = IPReviewEvidence(**{name:source[name] for name in _EVIDENCE_FIELDS})
        self._intent(source_id, source_evidence)
        if (source['review_ref'] != body['source_review_ref']
                or replacement['review_ref'] != body['review_ref']
                or source['review_ref'] == replacement['review_ref']
                or any(source[name] != replacement[name] for name in _EVIDENCE_FIELDS - {'review_ref'})):
            raise ValueError
        checkpoint_body = _decode(checkpoint_row[1], _EVENT_FIELDS)
        replacement_evidence, checkpoint = self._captured(
            IPReviewEvidence(**{name:replacement[name] for name in _EVIDENCE_FIELDS}),
            IPReviewCheckpoint(**{name:checkpoint_body[name] for name in _CHECKPOINT_FIELDS}),
            meta, checkpoint_body['clock_floor'])
        self._intent(intent_id, replacement_evidence)
        if (checkpoint_body['intent_event_id'] != intent_id
                or checkpoint_body['plane_id'] != meta['plane_id']
                or checkpoint.captured_wall != body['recovered_at_wall']
                or checkpoint_body['clock_floor'] > body['clock_floor']
                or any(checkpoint_body[name] != replacement[name] for name in _EVIDENCE_FIELDS)):
            raise ValueError

    def _release_cutoff(self, scope_ref, before_event_id=None):
        clause, params = '', [RELEASE_PHASE, scope_ref]
        if before_event_id is not None:
            clause = ' AND id<?'
            params.append(before_event_id)
        row = self.audit.db.execute(
            "SELECT body FROM events WHERE json_extract(body,'$.phase')=? "
            "AND json_extract(body,'$.scope_ref')=?" + clause + ' ORDER BY id DESC LIMIT 1', params).fetchone()
        if not row:
            return 0
        cutoff = _decode(row[0], _RELEASE_FIELDS)['through_checkpoint_event_id']
        if not _positive(cutoff):
            raise ValueError
        return cutoff

    def _scope_checkpoint_state(self, scope_ref, at_wall, before_event_id=None):
        """Reconstruct one scope at an event boundary without retaining history."""
        cutoff = self._release_cutoff(scope_ref, before_event_id)
        clause, params = '', [CHECKPOINT_PHASE, scope_ref]
        if before_event_id is not None:
            clause = ' AND id<?'
            params.append(before_event_id)
        through, basis, address = None, None, None
        with closing(self.audit.db.execute(
                "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? "
                "AND json_extract(body,'$.scope_ref')=?" + clause + ' ORDER BY id', params)) as cursor:
            for event_id, raw in cursor:
                body = _decode(raw, _EVENT_FIELDS)
                if address is not None and address != body['ip']:
                    raise ValueError
                address, through = body['ip'], (event_id, body)
                if body['clock_floor'] > at_wall:
                    raise ValueError
                if event_id <= cutoff or body['recovery_until_wall'] <= at_wall:
                    continue
                if basis is None or body['recovery_until_wall'] >= basis[1]['recovery_until_wall']:
                    basis = (event_id, body)
        return through, basis, cutoff

    def _validate_release(self, event_id, body, meta, previous_floor):
        scope_ref = body['scope_ref']
        if (type(scope_ref) is not str or not scope_ref.startswith('ipa_') or not _hex(scope_ref[4:])
                or not _positive(body['through_checkpoint_event_id'])
                or not _positive(body['basis_checkpoint_event_id'])
                or body['scope_key_sha256'] != meta['scope_key_sha256']
                or body['policy_fingerprint'] != self._policy
                or type(body['operator_ref']) is not str or not body['operator_ref'].startswith('ipop_')
                or not _hex(body['operator_ref'][5:])
                or _review_note(body['review_note']) != body['review_note']
                or not _number(body['released_at_wall'])
                or body['released_at_wall'] != body['clock_floor']
                or body['released_at_wall'] < previous_floor
                or body['release_basis'] != 'operator_scope_review'):
            raise ValueError
        through, basis, cutoff = self._scope_checkpoint_state(scope_ref, body['released_at_wall'], event_id)
        if (through is None or basis is None
                or not meta['genesis_id'] < basis[0] <= through[0] < event_id
                or through[0] != body['through_checkpoint_event_id']
                or through[1]['review_ref'] != body['through_review_ref']
                or basis[0] != body['basis_checkpoint_event_id']
                or through[1]['ip'] != body['ip'] or basis[1]['ip'] != body['ip']
                or cutoff >= body['through_checkpoint_event_id']):
            raise ValueError

    def _verified(self, now, review_ref=None):
        if self.audit.verify() is not True:
            raise ValueError
        meta = self._meta()
        if now < meta['clock_floor']:
            raise ValueError
        if self.audit.db.execute(
                "SELECT 1 FROM events WHERE json_extract(body,'$.phase')=? "
                "GROUP BY json_extract(body,'$.review_ref') HAVING COUNT(*)>1 LIMIT 1",
                (CHECKPOINT_PHASE,)).fetchone():
            raise ValueError
        for name in ('source_intent_event_id', 'intent_event_id', 'checkpoint_event_id', 'review_ref'):
            if self.audit.db.execute(
                    "SELECT 1 FROM events WHERE json_extract(body,'$.phase')=? "
                    "GROUP BY json_extract(body,?) HAVING COUNT(*)>1 LIMIT 1",
                    (RECOVERY_PHASE, '$.' + name)).fetchone():
                raise ValueError
        seen_genesis, previous_floor, latest = False, None, None
        active, matched = {}, None
        with closing(self.audit.db.execute(
            "SELECT id,body,digest FROM events WHERE json_extract(body,'$.phase') IN (?,?,?,?) ORDER BY id",
            (BOUND_PHASE, CHECKPOINT_PHASE, RECOVERY_PHASE, RELEASE_PHASE))) as cursor:
            for event_id, raw, digest in cursor:
                phase = json.loads(raw, object_pairs_hook=_pairs)['phase']
                expected = (_GENESIS_FIELDS if phase == BOUND_PHASE else
                            _RECOVERY_FIELDS if phase == RECOVERY_PHASE else
                            _RELEASE_FIELDS if phase == RELEASE_PHASE else _EVENT_FIELDS)
                body = _decode(raw, expected)
                if (type(body['schema_version']) is not int or body['schema_version'] != 1
                        or body['plane_id'] != meta['plane_id'] or not _number(body['timestamp'])
                        or not _number(body['clock_floor']) or body['clock_floor'] > now):
                    raise ValueError
                if phase == BOUND_PHASE:
                    if (seen_genesis or event_id != meta['genesis_id'] or digest != meta['genesis_digest']
                            or body['scope_key_sha256'] != meta['scope_key_sha256']
                            or body['policy_fingerprint'] != self._policy):
                        raise ValueError
                    seen_genesis = True
                elif phase == RECOVERY_PHASE:
                    if not seen_genesis or body['clock_floor'] < previous_floor:
                        raise ValueError
                    self._validate_recovery(event_id, body, meta)
                elif phase == RELEASE_PHASE:
                    if not seen_genesis or body['clock_floor'] < previous_floor:
                        raise ValueError
                    self._validate_release(event_id, body, meta, previous_floor)
                    previous = active.get(body['scope_ref'])
                    if previous is not None and previous[0] <= body['through_checkpoint_event_id']:
                        del active[body['scope_ref']]
                else:
                    if not seen_genesis or body['clock_floor'] < previous_floor:
                        raise ValueError
                    evidence, checkpoint = self._captured(
                        IPReviewEvidence(**{name:body[name] for name in _EVIDENCE_FIELDS}),
                        IPReviewCheckpoint(**{name:body[name] for name in _CHECKPOINT_FIELDS}), meta, body['clock_floor'])
                    if body['intent_event_id'] >= event_id:
                        raise ValueError
                    self._intent(body['intent_event_id'], evidence)
                    record = (event_id, evidence, checkpoint, body['intent_event_id'])
                    if evidence.review_ref == review_ref:
                        matched = record
                    # Validate the historical cursor without retaining expired
                    # snapshots or every historical review of the same scope.
                    if checkpoint.recovery_until_wall > now:
                        previous = active.get(checkpoint.scope_ref)
                        if previous is None or checkpoint.recovery_until_wall >= previous[2].recovery_until_wall:
                            active[checkpoint.scope_ref] = record
                        if len(active) > self.config.max_scopes:
                            raise ValueError
                previous_floor, latest = body['clock_floor'], (event_id, digest)
        if (not seen_genesis or latest != (meta['last_checkpoint_id'], meta['last_checkpoint_digest'])
                or previous_floor != meta['clock_floor']):
            raise ValueError
        return meta, active, matched

    def _active(self, reviews, now):
        selected = {}
        for _, evidence, checkpoint, _ in reviews.values():
            if checkpoint.recovery_until_wall <= now:
                continue
            previous = selected.get(checkpoint.scope_ref)
            if previous is None or checkpoint.recovery_until_wall >= previous[1].recovery_until_wall:
                selected[checkpoint.scope_ref] = (evidence, checkpoint)
        if len(selected) > self.config.max_scopes:
            raise ValueError
        return list(selected.values())

    def _incomplete_intents(self, meta):
        """Yield unconfirmed intents after globally verifying each binding."""
        intents = self.audit.db.execute(
            "SELECT id,body FROM events WHERE id>? AND json_extract(body,'$.phase')=? ORDER BY id DESC",
            (meta['genesis_id'], IP_REVIEW_PHASE))
        try:
            for intent_id, raw in intents:
                intent = IPReviewJournal._decode(intent_id, raw)
                self._intent(intent_id, IPReviewEvidence(**{name:intent[name] for name in _EVIDENCE_FIELDS}))
                checkpoints = self._checkpoints_for_intent(intent_id)
                if not checkpoints:
                    recovered = self._recoveries_for_source(intent_id)
                    if len(recovered) > 1:
                        raise ValueError
                    if not recovered:
                        yield intent
                    continue
                if len(checkpoints) != 1 or checkpoints[0][0] <= intent_id:
                    raise ValueError
                checkpoint = _decode(checkpoints[0][1], _EVENT_FIELDS)
                if any(checkpoint[name] != intent[name] for name in _EVIDENCE_FIELDS):
                    raise ValueError
        finally:
            # Early refusal can retain its frame through an exception context.
            # Never let that context retain an active SQLite statement/handle.
            intents.close()

    def _require_complete(self, meta):
        """Startup stays closed unless all bound intents have been resolved.

        A validated operator recovery resolves only its source orphan and
        introduces a distinct conservative hold. It never erases the source.
        ``record`` remains a separate live host's explicit completion path.
        """
        with closing(self._incomplete_intents(meta)) as pending:
            for _ in pending:
                raise ValueError

    def load(self):
        try:
            with self.audit.lock:
                self._require_owned()
                with self.audit.atomic():
                    now = self._now()
                    meta, reviews, _ = self._verified(now)
                    self._require_complete(meta)
                    result = {'reviews':self._active(reviews, now), 'wall_floor':meta['clock_floor']}
                    recovered = []
                    for evidence, _ in result['reviews']:
                        if self.audit.db.execute(
                                "SELECT 1 FROM events WHERE json_extract(body,'$.phase')=? "
                                "AND json_extract(body,'$.review_ref')=? LIMIT 1",
                                (RECOVERY_PHASE, evidence.review_ref)).fetchone():
                            recovered.append(evidence.review_ref)
                    if recovered:
                        result['recovered_review_refs'] = recovered
            return result
        except Exception:
            raise IPReviewStateUnavailable() from None

    def _record_in_transaction(self, evidence, checkpoint, intent_event_id):
        """Complete a checkpoint within an outer owner's audit transaction."""
        if not self.audit.db.in_transaction or not self.audit.lock._is_owned():
            raise IPReviewStateUnavailable()
        now = self._now()
        meta, reviews, previous = self._verified(
            now, evidence.review_ref if type(evidence) is IPReviewEvidence else None)
        evidence, checkpoint = self._captured(evidence, checkpoint, meta, now)
        self._intent(intent_event_id, evidence)
        if self._recoveries_for_source(intent_event_id):
            raise ValueError
        if previous:
            event_id, old_evidence, old_checkpoint, old_intent = previous
            if (old_evidence != evidence or old_checkpoint != checkpoint or old_intent != intent_event_id):
                raise ValueError
            if event_id <= self._release_cutoff(checkpoint.scope_ref):
                raise ValueError
        else:
            prospective = dict(reviews)
            old_scope = prospective.get(checkpoint.scope_ref)
            if old_scope is None or checkpoint.recovery_until_wall >= old_scope[2].recovery_until_wall:
                prospective[checkpoint.scope_ref] = (0, evidence, checkpoint, intent_event_id)
            self._active(prospective, now)
            event_id = self.audit.append({'phase':CHECKPOINT_PHASE, 'schema_version':1,
                **asdict(evidence), **asdict(checkpoint), 'plane_id':meta['plane_id'],
                'intent_event_id':intent_event_id, 'clock_floor':now})
            if not _positive(event_id):
                raise ValueError
            digest = self.audit.db.execute('SELECT digest FROM events WHERE id=?', (event_id,)).fetchone()[0]
            meta.update(last_checkpoint_id=event_id, last_checkpoint_digest=digest, clock_floor=now)
            self._save_meta(meta)
        return event_id

    def record(self, evidence, checkpoint, intent_event_id):
        try:
            with self.audit.lock:
                self._require_owned()
                with self.audit.atomic():
                    event_id = self._record_in_transaction(evidence, checkpoint, intent_event_id)
            return event_id
        except Exception:
            raise IPReviewStateUnavailable() from None

    def publish(self, evidence, checkpoint, *, journal=None):
        """Commit a review intent and its recovery checkpoint as one pair.

        Existing incomplete history remains fail-closed. Completing a pending
        intent explicitly is the separate ``record`` operation.
        """
        try:
            if journal is None:
                journal = IPReviewJournal(self.audit)
            if type(journal) is not IPReviewJournal or journal.audit is not self.audit:
                raise ValueError
            with self.audit.lock:
                self._require_owned()
                with self.audit.atomic():
                    now = self._now()
                    meta, _, _ = self._verified(now)
                    self._require_complete(meta)
                    evidence, checkpoint = self._captured(evidence, checkpoint, meta, now)
                    intent_id = journal._record_in_transaction(evidence)
                    checkpoint_id = self._record_in_transaction(evidence, checkpoint, intent_id)
                    if not _positive(intent_id) or not _positive(checkpoint_id) or intent_id >= checkpoint_id:
                        raise ValueError
            # No ID escapes the public method before its own outer COMMIT.
            return (intent_id, checkpoint_id)
        except Exception:
            raise IPReviewStateUnavailable() from None

    def _tip(self):
        row = self.audit.db.execute('SELECT id,digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
        if not row or not _positive(row[0]) or not _hex(row[1]):
            raise ValueError
        return row

    def _inspect_incomplete_in_transaction(self, limit=50, before_event_id=None):
        """Private, bounded operator view inside an authenticated outer lease."""
        try:
            self._require_recovery_transaction()
            if (type(limit) is not int or not 1 <= limit <= 200
                    or (before_event_id is not None and not _positive(before_event_id))):
                raise IPReviewRecoveryRejected()
            now = self._now()
            meta, active, _ = self._verified(now)
            selected = []
            with closing(self._incomplete_intents(meta)) as pending:
                for intent in pending:
                    if ((before_event_id is None or intent['event_id'] < before_event_id)
                            and len(selected) < limit + 1):
                        selected.append({'event_id':intent['event_id'],
                            **{name:intent[name] for name in _EVIDENCE_FIELDS}})
            recent = []
            with closing(self.audit.db.execute(
                    "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? ORDER BY id DESC LIMIT ?",
                    (RECOVERY_PHASE, min(limit, 50)))) as cursor:
                for event_id, raw in cursor:
                    recent.append({'event_id':event_id, **_decode(raw, _RECOVERY_FIELDS)})
            active_candidates = []
            for scope_ref, record in active.items():
                through, basis, _ = self._scope_checkpoint_state(scope_ref, now)
                if through is None or basis is None or basis[0] != record[0]:
                    raise ValueError
                if before_event_id is None or through[0] < before_event_id:
                    active_candidates.append((through[0], record))
            active_candidates.sort(key=lambda item:item[0], reverse=True)
            active_rows = []
            for through_id, (basis_id, evidence, checkpoint, _) in active_candidates[:limit]:
                recovered = self.audit.db.execute(
                    "SELECT 1 FROM events WHERE json_extract(body,'$.phase')=? "
                    "AND json_extract(body,'$.review_ref')=? LIMIT 1", (RECOVERY_PHASE, evidence.review_ref)).fetchone()
                active_rows.append({'scope_ref':evidence.scope_ref, 'ip':evidence.ip,
                    'through_checkpoint_event_id':through_id, 'basis_checkpoint_event_id':basis_id,
                    'review_ref':evidence.review_ref, 'recovery_until_wall':checkpoint.recovery_until_wall,
                    'capture_origin':'operator_recovery' if recovered else 'gate'})
            recent_releases = []
            with closing(self.audit.db.execute(
                    "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? ORDER BY id DESC LIMIT ?",
                    (RELEASE_PHASE, min(limit, 50)))) as cursor:
                for event_id, raw in cursor:
                    recent_releases.append({'event_id':event_id, **_decode(raw, _RELEASE_FIELDS)})
            tip_id, tip_digest = self._tip()
            more = len(selected) > limit
            rows = selected[:limit]
            return {'tip_event_id':tip_id, 'tip_digest':tip_digest, 'pending':rows,
                    'has_more':more, 'next_before_event_id':rows[-1]['event_id'] if more else None,
                    'recent_recoveries':recent, 'active_reviews':active_rows,
                    'active_has_more':len(active_candidates) > limit,
                    'next_active_before_event_id':active_rows[-1]['through_checkpoint_event_id']
                        if len(active_candidates) > limit else None,
                    'recent_releases':recent_releases}
        except IPReviewRecoveryRejected:
            raise IPReviewRecoveryRejected() from None
        except Exception:
            raise IPReviewStateUnavailable() from None

    def _recover_in_transaction(self, source_intent_event_id, *, expected_tip_event_id,
                                expected_tip_digest, operator_ref, review_note):
        """Record a fresh conservative hold; the outer owner commits success.

        Authentication and step-up belong to the caller's server-side lease.
        This operation does not claim the historical capture time is known,
        restore authority, release a hold or refund a reservation.
        """
        try:
            self._require_recovery_transaction()
            if (not _positive(source_intent_event_id) or not _positive(expected_tip_event_id)
                    or not _hex(expected_tip_digest) or type(operator_ref) is not str
                    or not operator_ref.startswith('ipop_') or not _hex(operator_ref[5:])):
                raise IPReviewRecoveryRejected()
            try:
                note = _review_note(review_note)
            except Exception:
                raise IPReviewRecoveryRejected() from None
            meta, _, _ = self._verified(self._now())
            if self._tip() != (expected_tip_event_id, expected_tip_digest):
                raise IPReviewRecoveryRejected()
            source = None
            with closing(self._incomplete_intents(meta)) as pending:
                for intent in pending:
                    if intent['event_id'] == source_intent_event_id:
                        source = intent
            if source is None:
                raise IPReviewRecoveryRejected()
            captured = self._now()
            if captured < meta['clock_floor']:
                raise ValueError
            review_ref = 'iprv_' + secrets.token_hex(16)
            journal = IPReviewJournal(self.audit)
            if journal._matches(review_ref):
                raise ValueError
            evidence = IPReviewEvidence(**{
                name:review_ref if name == 'review_ref' else source[name] for name in _EVIDENCE_FIELDS})
            checkpoint = IPReviewCheckpoint(review_ref=evidence.review_ref, scope_ref=evidence.scope_ref,
                ip=evidence.ip, scope_key_sha256=meta['scope_key_sha256'], policy_fingerprint=self._policy,
                captured_wall=captured, review_until_wall=captured + self.config.review_seconds,
                recovery_until_wall=captured + max(self.config.window_seconds, self.config.review_seconds))
            evidence, checkpoint = self._captured(evidence, checkpoint, meta, captured)
            intent_id = journal._record_in_transaction(evidence)
            checkpoint_id = self._record_in_transaction(evidence, checkpoint, intent_id)
            if not _positive(intent_id) or not _positive(checkpoint_id) or not source_intent_event_id < intent_id < checkpoint_id:
                raise ValueError
            meta = self._meta()
            floor = self._now()
            if floor < meta['clock_floor']:
                raise ValueError
            recovery_id = self.audit.append({'phase':RECOVERY_PHASE, 'schema_version':1,
                'plane_id':meta['plane_id'], 'scope_key_sha256':meta['scope_key_sha256'],
                'policy_fingerprint':self._policy, 'clock_floor':floor,
                'source_intent_event_id':source_intent_event_id, 'source_review_ref':source['review_ref'],
                'intent_event_id':intent_id, 'checkpoint_event_id':checkpoint_id,
                'review_ref':review_ref, 'operator_ref':operator_ref, 'review_note':note,
                'recovered_at_wall':captured, 'original_capture_wall_known':False,
                'evidence_basis':'historical_intent_snapshot'})
            if not _positive(recovery_id) or checkpoint_id >= recovery_id:
                raise ValueError
            digest = self.audit.db.execute('SELECT digest FROM events WHERE id=?', (recovery_id,)).fetchone()[0]
            meta.update(last_checkpoint_id=recovery_id, last_checkpoint_digest=digest, clock_floor=floor)
            self._save_meta(meta)
            tip_id, tip_digest = self._tip()
            return {'source_intent_event_id':source_intent_event_id, 'intent_event_id':intent_id,
                    'checkpoint_event_id':checkpoint_id, 'recovery_event_id':recovery_id,
                    'review_ref':review_ref, 'scope_ref':evidence.scope_ref, 'ip':evidence.ip,
                    'tip_event_id':tip_id, 'tip_digest':tip_digest, 'recovered_at_wall':captured,
                    'recovery_until_wall':checkpoint.recovery_until_wall,
                    'original_capture_wall_known':False, 'evidence_basis':'historical_intent_snapshot',
                    'capture_origin':'operator_recovery', 'release_granted':False}
        except IPReviewRecoveryRejected:
            raise IPReviewRecoveryRejected() from None
        except Exception:
            raise IPReviewStateUnavailable() from None

    def _release_in_transaction(self, scope_ref, *, through_checkpoint_event_id,
                                expected_tip_event_id, expected_tip_digest,
                                operator_ref, review_note):
        """Review one exact scope offline; no authority or quota is restored.

        The caller owns authentication, step-up, the authority lease and outer
        COMMIT. Every known checkpoint of this scope through the current MAX
        is covered, so an older active review cannot reappear after restart.
        """
        try:
            self._require_recovery_transaction()
            if (type(scope_ref) is not str or not scope_ref.startswith('ipa_') or not _hex(scope_ref[4:])
                    or not _positive(through_checkpoint_event_id)
                    or not _positive(expected_tip_event_id) or not _hex(expected_tip_digest)
                    or type(operator_ref) is not str or not operator_ref.startswith('ipop_')
                    or not _hex(operator_ref[5:])):
                raise IPReviewRecoveryRejected()
            try:
                note = _review_note(review_note)
            except Exception:
                raise IPReviewRecoveryRejected() from None
            now = self._now()
            meta, _, _ = self._verified(now)
            self._require_complete(meta)
            if self._tip() != (expected_tip_event_id, expected_tip_digest):
                raise IPReviewRecoveryRejected()
            released = self._now()
            if released < now or released < meta['clock_floor']:
                raise ValueError
            through, basis, _ = self._scope_checkpoint_state(scope_ref, released)
            if through is None or basis is None or through[0] != through_checkpoint_event_id:
                raise IPReviewRecoveryRejected()
            event_id = self.audit.append({'phase':RELEASE_PHASE, 'schema_version':1,
                'plane_id':meta['plane_id'], 'scope_key_sha256':meta['scope_key_sha256'],
                'policy_fingerprint':self._policy, 'clock_floor':released,
                'scope_ref':scope_ref, 'ip':through[1]['ip'],
                'through_checkpoint_event_id':through_checkpoint_event_id,
                'through_review_ref':through[1]['review_ref'], 'basis_checkpoint_event_id':basis[0],
                'operator_ref':operator_ref, 'review_note':note,
                'released_at_wall':released, 'release_basis':'operator_scope_review'})
            if not _positive(event_id) or event_id <= through_checkpoint_event_id:
                raise ValueError
            digest = self.audit.db.execute('SELECT digest FROM events WHERE id=?', (event_id,)).fetchone()[0]
            meta.update(last_checkpoint_id=event_id, last_checkpoint_digest=digest, clock_floor=released)
            self._save_meta(meta)
            tip_id, tip_digest = self._tip()
            return {'release_event_id':event_id, 'scope_ref':scope_ref, 'ip':through[1]['ip'],
                    'through_checkpoint_event_id':through_checkpoint_event_id,
                    'basis_checkpoint_event_id':basis[0], 'released_at_wall':released,
                    'tip_event_id':tip_id, 'tip_digest':tip_digest, 'release_basis':'operator_scope_review',
                    'automatic_review_released':True, 'authority_restored':False, 'quota_reset':False}
        except IPReviewRecoveryRejected:
            raise IPReviewRecoveryRejected() from None
        except Exception:
            raise IPReviewStateUnavailable() from None

    def _read_config(self):
        if type(self.config) is not IPAdmissionConfig:
            raise ValueError
        config = IPAdmissionConfig(**asdict(self.config))
        if (not config.enabled or not config.persist_reviews
                or admission_policy_fingerprint(config) != self._policy
                or type(self._scope_key) is not bytes or len(self._scope_key) != 32):
            raise ValueError
        return config

    @contextmanager
    def _readonly_snapshot(self, config):
        """One independently committed, pinned snapshot for host-only reads."""
        # The URI was cached at construction. Never inspect, acquire or borrow
        # any part of self.audit while the caller may be inside its lease.
        with closing(sqlite3.connect(self._readonly_uri, uri=True, timeout=0,
                                    isolation_level=None)) as connection:
            connection.execute('PRAGMA query_only=ON').close()
            connection.execute('BEGIN').close()
            reader = object.__new__(IPReviewState)
            reader.audit = _ReadOnlyAudit(connection, self._readonly_uri)
            reader.config, reader._policy = config, self._policy
            reader._scope_key, reader._wall_clock = self._scope_key, self._wall_clock
            now = reader._now()
            meta, active, _ = reader._verified(now)
            reader._require_complete(meta)
            yield reader, meta, active, now

    def active_review(self, scope_ref, ip):
        """Read this exact scope's committed pre-release hold, without caching.

        This lookup alone is not distributed attempt accounting, cancellation
        of existing I/O or a cross-worker fencing protocol.
        """
        try:
            if (type(scope_ref) is not str or not scope_ref.startswith('ipa_') or not _hex(scope_ref[4:])
                    or type(ip) is not str or not 0 < len(ip) <= 64 or '%' in ip):
                raise ValueError
            address = ipaddress.ip_address(ip)
            if type(address) is ipaddress.IPv6Address and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if str(address) != ip or address.is_unspecified or address.is_multicast:
                raise ValueError
            config = self._read_config()
            with self._readonly_snapshot(config) as (reader, _meta, active, now):
                through, basis, _cutoff = reader._scope_checkpoint_state(scope_ref, now)
                if through is not None and through[1]['ip'] != ip:
                    raise ValueError
                selected = active.get(scope_ref)
                if selected is None:
                    if basis is not None:
                        raise ValueError
                    return None
                if basis is None or selected[0] != basis[0]:
                    raise ValueError
                _, evidence, checkpoint, _ = selected
                if (evidence.scope_ref != scope_ref or evidence.ip != ip
                        or checkpoint.scope_ref != scope_ref or checkpoint.ip != ip
                        or checkpoint.recovery_until_wall <= now):
                    raise ValueError
                return (IPReviewEvidence(**asdict(evidence)), IPReviewCheckpoint(**asdict(checkpoint)))
        except Exception:
            raise IPReviewStateUnavailable() from None

    def release_generation(self, scope_ref, ip):
        """Read the latest exact-scope approval as a historical watermark.

        The approval's basis can be expired and a later active checkpoint can
        still exist. This proof covers only its recorded checkpoint cutoff;
        reading it neither releases that newer hold nor changes local state.
        """
        try:
            if (type(scope_ref) is not str or not scope_ref.startswith('ipa_') or not _hex(scope_ref[4:])
                    or type(ip) is not str or not 0 < len(ip) <= 64 or '%' in ip):
                raise ValueError
            address = ipaddress.ip_address(ip)
            if type(address) is ipaddress.IPv6Address and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if str(address) != ip or address.is_unspecified or address.is_multicast:
                raise ValueError
            with self._readonly_snapshot(self._read_config()) as (reader, meta, _active, now):
                through, _basis, _cutoff = reader._scope_checkpoint_state(scope_ref, now)
                if through is not None and through[1]['ip'] != ip:
                    raise ValueError
                release_row = reader.audit.db.execute(
                    "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? "
                    "AND json_extract(body,'$.scope_ref')=? ORDER BY id DESC LIMIT 1",
                    (RELEASE_PHASE, scope_ref)).fetchone()
                if release_row is None:
                    return None
                release_id, raw = release_row
                release = _decode(raw, _RELEASE_FIELDS)
                basis_id, cutoff = release['basis_checkpoint_event_id'], release['through_checkpoint_event_id']
                if (not all(_positive(value) for value in (basis_id, cutoff, release_id))
                        or not basis_id <= cutoff < release_id or release['scope_ref'] != scope_ref
                        or release['ip'] != ip or release['scope_key_sha256'] != meta['scope_key_sha256']
                        or release['policy_fingerprint'] != self._policy):
                    raise ValueError
                row = reader.audit.db.execute('SELECT body FROM events WHERE id=?', (basis_id,)).fetchone()
                if row is None:
                    raise ValueError
                body = _decode(row[0], _EVENT_FIELDS)
                evidence, checkpoint = reader._captured(
                    IPReviewEvidence(**{name:body[name] for name in _EVIDENCE_FIELDS}),
                    IPReviewCheckpoint(**{name:body[name] for name in _CHECKPOINT_FIELDS}),
                    meta, body['clock_floor'])
                if (evidence.scope_ref != scope_ref or checkpoint.scope_ref != scope_ref
                        or evidence.ip != ip or checkpoint.ip != ip):
                    raise ValueError
                return {'evidence':evidence, 'checkpoint':checkpoint, 'checkpoint_event_id':basis_id,
                        'through_checkpoint_event_id':cutoff, 'release_event_id':release_id,
                        'scope_key_sha256':meta['scope_key_sha256'], 'policy_fingerprint':self._policy}
        except Exception:
            raise IPReviewStateUnavailable() from None

    def released_reviews(self, candidates):
        """Return only durable releases of these exact host review snapshots.

        Use a new read-only snapshot even if the parent connection owns a
        transaction or another thread owns its lock. An uncommitted operator
        release must never clear an in-memory review that survives rollback.
        This read neither changes authority nor fences multiple live workers.
        """
        try:
            config = self._read_config()
            if type(candidates) not in (list, tuple) or len(candidates) > config.max_scopes:
                raise ValueError
            detached, refs, scopes = [], set(), set()
            for candidate in candidates:
                if type(candidate) is not IPReviewEvidence:
                    raise ValueError
                evidence = IPReviewEvidence(**asdict(candidate))
                if (evidence.window_seconds != config.window_seconds
                        or evidence.review_seconds != config.review_seconds
                        or evidence.review_ref in refs or evidence.scope_ref in scopes):
                    raise ValueError
                refs.add(evidence.review_ref)
                scopes.add(evidence.scope_ref)
                detached.append(evidence)
            with self._readonly_snapshot(config) as (reader, meta, _active, _now):
                connection = reader.audit.db
                rows = []
                for evidence in detached:
                    matches = connection.execute(
                        "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? "
                        "AND json_extract(body,'$.review_ref')=? LIMIT 2",
                        (IP_REVIEW_PHASE, evidence.review_ref)).fetchall()
                    if not matches:
                        continue
                    if len(matches) != 1:
                        raise ValueError
                    intent = IPReviewJournal._decode(*matches[0])
                    if any(intent[name] != getattr(evidence, name) for name in _EVIDENCE_FIELDS):
                        raise ValueError
                    checkpoints = reader._checkpoints_for_intent(intent['event_id'])
                    if not checkpoints:
                        continue
                    if len(checkpoints) != 1:
                        raise ValueError
                    checkpoint_id, raw = checkpoints[0]
                    checkpoint = _decode(raw, _EVENT_FIELDS)
                    if any(checkpoint[name] != getattr(evidence, name) for name in _EVIDENCE_FIELDS):
                        raise ValueError
                    release = connection.execute(
                        "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? "
                        "AND json_extract(body,'$.scope_ref')=? AND id>? "
                        "AND json_extract(body,'$.through_checkpoint_event_id')>=? ORDER BY id LIMIT 1",
                        (RELEASE_PHASE, evidence.scope_ref, checkpoint_id, checkpoint_id)).fetchone()
                    if release is None:
                        continue
                    release_id, raw = release
                    release_body = _decode(raw, _RELEASE_FIELDS)
                    if (release_body['ip'] != evidence.ip
                            or release_id <= release_body['through_checkpoint_event_id']
                            or checkpoint_id > release_body['through_checkpoint_event_id']):
                        raise ValueError
                    rows.append({'evidence':evidence, 'checkpoint_event_id':checkpoint_id,
                        'through_checkpoint_event_id':release_body['through_checkpoint_event_id'],
                        'release_event_id':release_id, 'scope_key_sha256':meta['scope_key_sha256'],
                        'policy_fingerprint':self._policy})
                return tuple(rows)
        except Exception:
            raise IPReviewStateUnavailable() from None
