"""Separate durable peer-stop control, never authority or receipt evidence.

The main audit writer can be held by I/O. Only begin/publication consult its
independent committed reader; peer final checks and polling use this file alone.
Whole-file rollback/rewrite still requires an external anchor to detect.
"""
from contextlib import closing, contextmanager
from dataclasses import asdict
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import secrets
import sqlite3
import threading

from .audit import AuditLog
from .ip_admission import (IPAdmission, IPAdmissionHeld, IPReviewEvidence,
                           IPReviewCheckpoint, admission_policy_fingerprint)
from .ip_review_state import (IPReviewState, IPReviewStateUnavailable,
    RELEASE_PHASE as _MAIN_RELEASE_PHASE, CHECKPOINT_PHASE as _MAIN_CHECKPOINT_PHASE)


BOUND_PHASE = 'ip_peer_stops_bound'
STOP_PHASE = 'ip_peer_stop'
RELEASE_PHASE = 'ip_peer_stop_released'
GENERATION_STOP_PHASE = 'ip_peer_generation_stop'
GENERATION_RELEASE_PHASE = 'ip_peer_generation_released'
PRIVATE_PHASES = frozenset((BOUND_PHASE, STOP_PHASE, RELEASE_PHASE,
                            GENERATION_STOP_PHASE, GENERATION_RELEASE_PHASE))
_STOP_PHASES = (STOP_PHASE, GENERATION_STOP_PHASE)
_RELEASE_PHASES = (RELEASE_PHASE, GENERATION_RELEASE_PHASE)
META_TABLE = 'ip_peer_stops_meta'
_BINDING = frozenset(('schema_version', 'plane_id', 'main_plane_id', 'main_genesis_id',
    'main_genesis_digest', 'main_path_sha256', 'scope_key_sha256', 'policy_fingerprint'))
_COMMON = _BINDING | {'phase', 'clock_floor', 'timestamp'}
_META_FIELDS = _BINDING | {'genesis_event_id', 'genesis_digest', 'last_event_id', 'last_digest', 'clock_floor'}
_STOP_FIELDS = _COMMON | {'evidence', 'checkpoint', 'stop_until_wall'}
_RELEASE_FIELDS = _COMMON | {'stop_event_id', 'stop_digest', 'scope_ref', 'ip',
                            'source_review_ref', 'release_proof'}
_PROOF_FIELDS = frozenset(('evidence', 'checkpoint_event_id', 'through_checkpoint_event_id',
                          'release_event_id', 'scope_key_sha256', 'policy_fingerprint'))
_GENERATION_STOP_FIELDS = _STOP_FIELDS | {'expected_generation'}
_GENERATION_RELEASE_FIELDS = _RELEASE_FIELDS | {'expected_generation'}
_GENERATION_PROOF_FIELDS = _PROOF_FIELDS | {'checkpoint'}


class IPPeerCancellationUnavailable(IPReviewStateUnavailable):
    def __init__(self):
        RuntimeError.__init__(self, 'Peer IP cancellation is unavailable.')


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _hash(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _hex(value, size=64):
    return type(value) is str and len(value) == size and all(c in '0123456789abcdef' for c in value)


def _positive(value):
    return type(value) is int and 0 < value <= 2**63 - 1


def _generation(value):
    return type(value) is int and 0 <= value <= 2**63 - 1


def _number(value):
    return type(value) in (int, float) and 0 < value <= 2**53 and math.isfinite(value)


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _decode(raw, expected=None):
    if type(raw) is not str or len(raw) > 32768:
        raise ValueError
    value = json.loads(raw, object_pairs_hook=_pairs)
    if (type(value) is not dict or (expected is not None and set(value) != expected)
            or _canonical(value) != raw):
        raise ValueError
    return value


def _decode_stop(raw):
    body = _decode(raw)
    phase = body.get('phase')
    expected = _STOP_FIELDS if phase == STOP_PHASE else _GENERATION_STOP_FIELDS
    if phase not in _STOP_PHASES or set(body) != expected:
        raise ValueError
    if phase == GENERATION_STOP_PHASE and not _generation(body['expected_generation']):
        raise ValueError
    return body


def _scope(scope):
    if (type(scope) is not tuple or len(scope) != 2 or type(scope[0]) is not str
            or not 0 < len(scope[0]) <= 64 or '%' in scope[0]
            or type(scope[1]) is not str or not scope[1].startswith('ipa_') or not _hex(scope[1][4:])):
        raise ValueError
    address = ipaddress.ip_address(scope[0])
    if (str(address) != scope[0] or address.is_unspecified or address.is_multicast
            or (type(address) is ipaddress.IPv6Address and address.ipv4_mapped is not None)):
        raise ValueError
    return scope


class IPPeerStopStore:
    """One separately owned control AuditLog, with strict pinned replay."""
    @staticmethod
    def assert_disabled_allowed(path):
        try:
            if path is None:
                return True
            if not isinstance(path, (str, Path)) or str(path) in ('', ':memory:'):
                raise ValueError
            location = Path(path).resolve()
            if not location.exists():
                return True
            with closing(sqlite3.connect(location.as_uri() + '?mode=ro', uri=True,
                                        timeout=0, isolation_level=None)) as connection:
                connection.execute('PRAGMA query_only=ON').close()
                connection.execute('BEGIN').close()
                if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                      (META_TABLE,)).fetchone():
                    raise ValueError
                # Only an ordinary valid, empty, unbound Audit file is allowed.
                with closing(connection.execute('SELECT id,ts,body,previous,digest FROM events ORDER BY id')) as cursor:
                    if cursor.fetchone() is not None:
                        raise ValueError
            return True
        except Exception:
            raise IPPeerCancellationUnavailable() from None

    def __init__(self, admission, state, path):
        audit = None
        try:
            if type(admission) is not IPAdmission or type(state) is not IPReviewState:
                raise ValueError
            self.admission, self.state = admission, state
            self.config = state._read_config()
            if (admission.config != self.config or admission._key_sha256 != _hash_bytes(state.scope_key)
                    or admission._policy_fingerprint != admission_policy_fingerprint(self.config)):
                raise ValueError
            self._main_lock = state.audit.lock
            self._require_initial()
            if not isinstance(path, (str, Path)) or str(path) in ('', ':memory:'):
                raise ValueError
            main_path = Path(state.audit.path).resolve()
            if str(state.audit.path) == ':memory:':
                raise ValueError
            location = Path(path).resolve()
            if (str(location).casefold() == str(main_path).casefold()
                    or (location.exists() and main_path.exists() and os.path.samefile(location, main_path))):
                raise ValueError
            self.path = str(location)
            self._uri = location.as_uri() + '?mode=ro'
            with state._readonly_snapshot(self.config) as (_, main_meta, _, _):
                self._pins = {'main_plane_id':main_meta['plane_id'], 'main_genesis_id':main_meta['genesis_id'],
                    'main_genesis_digest':main_meta['genesis_digest'], 'main_path_sha256':_hash(str(main_path).casefold()),
                    'scope_key_sha256':main_meta['scope_key_sha256'], 'policy_fingerprint':main_meta['policy_fingerprint']}
            self._closed = False
            audit = AuditLog(location)
            self.audit = audit
            now = self._now()
            with audit.lock:
                self._require_owned()
                with audit.atomic():
                    exists = audit.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                              (META_TABLE,)).fetchone()
                    if exists is None:
                        if audit.db.execute('SELECT 1 FROM events LIMIT 1').fetchone():
                            raise ValueError
                        audit.db.execute('CREATE TABLE ' + META_TABLE
                            + ' (singleton INTEGER PRIMARY KEY CHECK(singleton=1),body TEXT NOT NULL,digest TEXT NOT NULL)').close()
                        binding = {'schema_version':1, 'plane_id':secrets.token_hex(16), **self._pins}
                        event = {**binding, 'phase':BOUND_PHASE, 'clock_floor':now}
                        event_id, body, digest = self._append(event, 0)
                        meta = {**binding, 'genesis_event_id':event_id, 'genesis_digest':digest,
                            'last_event_id':event_id, 'last_digest':digest, 'clock_floor':body['clock_floor']}
                        self._save(meta)
                    self._verified(audit.db, now)
        except Exception:
            if audit is not None:
                audit.close()
            raise IPPeerCancellationUnavailable() from None

    def _require_initial(self):
        # Inspection only: never borrow/acquire the main writer lease.
        if self._main_lock._is_owned():
            raise ValueError

    def _require_owned(self):
        if self._closed or not self.audit.lock._is_owned() or self.audit.db.in_transaction:
            raise ValueError

    def _now(self):
        now = self.state._wall_clock()
        if not _number(now):
            raise ValueError
        return float(now)

    def _pair(self, evidence, checkpoint):
        if type(evidence) is not IPReviewEvidence or type(checkpoint) is not IPReviewCheckpoint:
            raise ValueError
        evidence, checkpoint = IPReviewEvidence(**asdict(evidence)), IPReviewCheckpoint(**asdict(checkpoint))
        _scope((evidence.ip, evidence.scope_ref))
        if (checkpoint.review_ref != evidence.review_ref or checkpoint.ip != evidence.ip
                or checkpoint.scope_ref != evidence.scope_ref
                or checkpoint.scope_key_sha256 != self._pins['scope_key_sha256']
                or checkpoint.policy_fingerprint != self._pins['policy_fingerprint']
                or evidence.window_seconds != self.config.window_seconds
                or evidence.review_seconds != self.config.review_seconds
                or checkpoint.review_until_wall != checkpoint.captured_wall + self.config.review_seconds
                or checkpoint.recovery_until_wall != checkpoint.captured_wall
                    + max(self.config.window_seconds, self.config.review_seconds)):
            raise ValueError
        return evidence, checkpoint

    def _body_pair(self, body):
        if type(body['evidence']) is not dict or type(body['checkpoint']) is not dict:
            raise ValueError
        return self._pair(IPReviewEvidence(**body['evidence']), IPReviewCheckpoint(**body['checkpoint']))

    def _proof(self, proof, evidence):
        if type(proof) is not dict or set(proof) != _PROOF_FIELDS:
            raise ValueError
        candidate = proof['evidence']
        if type(candidate) is dict:
            candidate = IPReviewEvidence(**candidate)
        if type(candidate) is not IPReviewEvidence or IPReviewEvidence(**asdict(candidate)) != evidence:
            raise ValueError
        checkpoint, through, release = (proof[key] for key in
            ('checkpoint_event_id', 'through_checkpoint_event_id', 'release_event_id'))
        if (not all(_positive(value) for value in (checkpoint, through, release))
                or not checkpoint <= through < release
                or proof['scope_key_sha256'] != self._pins['scope_key_sha256']
                or proof['policy_fingerprint'] != self._pins['policy_fingerprint']):
            raise ValueError
        return {**proof, 'evidence':asdict(candidate)}

    def _generation_proof(self, proof, scope, *, after=None):
        if type(proof) is not dict or set(proof) != _GENERATION_PROOF_FIELDS:
            raise ValueError
        evidence, checkpoint = proof['evidence'],proof['checkpoint']
        if type(evidence) is dict:
            evidence = IPReviewEvidence(**evidence)
        if type(checkpoint) is dict:
            checkpoint = IPReviewCheckpoint(**checkpoint)
        evidence,checkpoint = self._pair(evidence,checkpoint)
        basis,through,release = (proof[name] for name in
            ('checkpoint_event_id','through_checkpoint_event_id','release_event_id'))
        if ((evidence.ip,evidence.scope_ref) != _scope(scope)
                or not all(_positive(value) for value in (basis,through,release))
                or not basis<=through<release
                or (after is not None and (not _generation(after) or release<=after))
                or proof['scope_key_sha256'] != self._pins['scope_key_sha256']
                or proof['policy_fingerprint'] != self._pins['policy_fingerprint']):
            raise ValueError
        return {**proof,'evidence':asdict(evidence),'checkpoint':asdict(checkpoint)}

    def _main_pins(self, meta):
        if any(meta[key] != self._pins[pin] for key,pin in
                (('plane_id','main_plane_id'),('genesis_id','main_genesis_id'),
                 ('genesis_digest','main_genesis_digest'),('scope_key_sha256','scope_key_sha256'),
                 ('policy_fingerprint','policy_fingerprint'))):
            raise ValueError

    def _main_proof_source(self, reader, proof):
        """Check a remembered approval against this committed Main snapshot.

        This detects a valid older backup relative to the control witness; it
        is not an external anchor against rewriting/restoring both databases.
        """
        release = reader.audit.db.execute('SELECT body FROM events WHERE id=?',
                                         (proof['release_event_id'],)).fetchone()
        checkpoint = reader.audit.db.execute('SELECT body FROM events WHERE id=?',
                                            (proof['checkpoint_event_id'],)).fetchone()
        if release is None or checkpoint is None:
            raise ValueError
        release_body = json.loads(release[0],object_pairs_hook=_pairs)
        checkpoint_body = json.loads(checkpoint[0],object_pairs_hook=_pairs)
        if (type(release_body) is not dict or type(checkpoint_body) is not dict
                or release_body.get('phase') != _MAIN_RELEASE_PHASE
                or checkpoint_body.get('phase') != _MAIN_CHECKPOINT_PHASE
                or release_body.get('plane_id') != self._pins['main_plane_id']
                or checkpoint_body.get('plane_id') != self._pins['main_plane_id']
                or release_body.get('scope_ref') != proof['evidence']['scope_ref']
                or release_body.get('ip') != proof['evidence']['ip']
                or type(release_body.get('basis_checkpoint_event_id')) is not int
                or release_body['basis_checkpoint_event_id'] != proof['checkpoint_event_id']
                or type(release_body.get('through_checkpoint_event_id')) is not int
                or release_body['through_checkpoint_event_id'] != proof['through_checkpoint_event_id']):
            raise ValueError
        expected = {**proof['evidence'],**proof['checkpoint']}
        if any(type(checkpoint_body.get(name)) is not type(value) or checkpoint_body[name]!=value
               for name,value in expected.items()):
            raise ValueError

    def _main_generation(self, scope, *, witness=None):
        self._require_initial()
        scope = _scope(scope)
        config = self.state._read_config()
        if config != self.config:
            raise ValueError
        current = self.state.release_generation(scope[1],scope[0])
        proof = None if current is None else self._generation_proof(current,scope)
        with self.state._readonly_snapshot(config) as (reader,meta,_active,_now):
            self._main_pins(meta)
            if proof is not None:
                self._main_proof_source(reader,proof)
            if witness is not None:
                witness = self._generation_proof(witness,scope)
                if proof is None or proof['release_event_id']<witness['release_event_id']:
                    raise ValueError
                self._main_proof_source(reader,witness)
        return proof

    def _main_release(self, evidence):
        self._require_initial()
        config = self.state._read_config()
        if config != self.config:
            raise ValueError
        with self.state._readonly_snapshot(config) as (_, meta, _, _):
            self._main_pins(meta)
        rows = self.state.released_reviews((evidence,))
        if type(rows) not in (tuple, list) or len(rows) > 1:
            raise ValueError
        return None if not rows else self._proof(rows[0], evidence)

    @staticmethod
    def _latest(connection, scope):
        row = connection.execute("SELECT id,body,digest FROM events WHERE json_extract(body,'$.phase') IN (?,?) "
            "AND json_extract(body,'$.evidence.scope_ref')=? ORDER BY id DESC LIMIT 1",
            (*_STOP_PHASES, scope[1])).fetchone()
        if row is None:
            return None
        body = _decode_stop(row[1])
        if body['evidence']['ip'] != scope[0]:
            raise ValueError
        released = connection.execute("SELECT id FROM events WHERE json_extract(body,'$.phase') IN (?,?) "
            "AND json_extract(body,'$.stop_event_id')=? LIMIT 1", (*_RELEASE_PHASES, row[0])).fetchone()
        return row[0], body, row[2], released is not None

    def _verified(self, connection, now=None):
        rows = connection.execute('SELECT singleton,body,digest FROM ' + META_TABLE + ' LIMIT 2').fetchall()
        if len(rows) != 1 or rows[0][0] != 1 or _hash(rows[0][1]) != rows[0][2]:
            raise ValueError
        meta = _decode(rows[0][1], _META_FIELDS)
        if (type(meta['schema_version']) is not int or meta['schema_version'] != 1
                or not _hex(meta['plane_id'], 32) or not _hex(meta['main_plane_id'], 32)
                or not all(_positive(meta[k]) for k in ('main_genesis_id','genesis_event_id','last_event_id'))
                or not all(_hex(meta[k]) for k in ('main_genesis_digest','main_path_sha256',
                    'scope_key_sha256','policy_fingerprint','genesis_digest','last_digest'))
                or not _number(meta['clock_floor']) or (now is not None and meta['clock_floor'] > now)
                or any(meta[key] != value for key,value in self._pins.items())):
            raise ValueError
        previous, last_id, last_clock, genesis, active = '0' * 64, 0, 0., None, {}
        with closing(connection.execute('SELECT id,ts,body,previous,digest FROM events ORDER BY id')) as cursor:
            for event_id, stamp, raw, prior, digest in cursor:
                body = _decode(raw)
                phase = body.get('phase')
                expected = {BOUND_PHASE:_COMMON,STOP_PHASE:_STOP_FIELDS,RELEASE_PHASE:_RELEASE_FIELDS,
                    GENERATION_STOP_PHASE:_GENERATION_STOP_FIELDS,
                    GENERATION_RELEASE_PHASE:_GENERATION_RELEASE_FIELDS}.get(phase)
                if (phase not in PRIVATE_PHASES or set(body) != expected or not _positive(event_id)
                        or event_id <= last_id or prior != previous or _hash(previous + raw) != digest
                        or not _number(stamp) or type(body['timestamp']) not in (int,float)
                        or body['timestamp'] != stamp or type(body['schema_version']) is not int
                        or any(type(body[key]) is not type(meta[key]) or body[key] != meta[key]
                               for key in _BINDING)
                        or not _number(body['clock_floor']) or body['clock_floor'] < last_clock
                        or body['clock_floor'] > meta['clock_floor']):
                    raise ValueError
                active = {key:value for key,value in active.items() if value[1] > body['clock_floor']}
                if phase == BOUND_PHASE:
                    if genesis is not None or last_id != 0:
                        raise ValueError
                    genesis = (event_id, digest)
                elif genesis is None:
                    raise ValueError
                elif phase in _STOP_PHASES:
                    evidence, checkpoint = self._body_pair(body)
                    if (checkpoint.captured_wall > body['clock_floor']
                            or body['stop_until_wall'] != checkpoint.review_until_wall
                            or not _number(body['stop_until_wall'])
                            or body['stop_until_wall'] <= body['clock_floor']
                            or evidence.scope_ref in active):
                        raise ValueError
                    if phase == GENERATION_STOP_PHASE and not _generation(body['expected_generation']):
                        raise ValueError
                    # Historical scope/IP and review identities stay pinned without a RAM history map.
                    if connection.execute("SELECT 1 FROM events WHERE id<? AND json_extract(body,'$.phase') IN (?,?) "
                        "AND ((json_extract(body,'$.evidence.scope_ref')=? AND json_extract(body,'$.evidence.ip')!=?) "
                        "OR json_extract(body,'$.evidence.review_ref')=?) LIMIT 1",
                        (event_id,*_STOP_PHASES,evidence.scope_ref,evidence.ip,evidence.review_ref)).fetchone():
                        raise ValueError
                    history = connection.execute("SELECT COUNT(*) FROM (SELECT 1 FROM events WHERE id<=? "
                        "AND json_extract(body,'$.phase') IN (?,?) AND json_extract(body,'$.evidence.scope_ref')=? "
                        "AND json_extract(body,'$.clock_floor')>? LIMIT ?)",
                        (event_id,*_STOP_PHASES,evidence.scope_ref,body['clock_floor']-self.config.window_seconds,
                         self.config.max_events_per_scope+1)).fetchone()[0]
                    if history > self.config.max_events_per_scope:
                        raise ValueError
                    active[evidence.scope_ref] = (event_id, checkpoint.review_until_wall)
                    if len(active) > self.config.max_scopes:
                        raise ValueError
                else:
                    if not _positive(body['stop_event_id']) or body['stop_event_id'] >= event_id:
                        raise ValueError
                    source = connection.execute('SELECT body,digest FROM events WHERE id=?',
                                                (body['stop_event_id'],)).fetchone()
                    if source is None or source[1] != body['stop_digest'] or not _hex(body['stop_digest']):
                        raise ValueError
                    stop = _decode_stop(source[0])
                    evidence, _ = self._body_pair(stop)
                    if (body['scope_ref'] != evidence.scope_ref
                            or body['ip'] != evidence.ip or body['source_review_ref'] != evidence.review_ref
                            or connection.execute("SELECT 1 FROM events WHERE id<? AND json_extract(body,'$.phase') IN (?,?) "
                                "AND json_extract(body,'$.stop_event_id')=? LIMIT 1",
                                (event_id,*_RELEASE_PHASES,body['stop_event_id'])).fetchone()):
                        raise ValueError
                    if phase == GENERATION_RELEASE_PHASE:
                        if (stop['phase'] != GENERATION_STOP_PHASE
                                or not _generation(body['expected_generation'])
                                or body['expected_generation'] != stop['expected_generation']):
                            raise ValueError
                        proof = self._generation_proof(body['release_proof'],
                            (evidence.ip,evidence.scope_ref),after=stop['expected_generation'])
                        if proof['checkpoint']['captured_wall']>body['clock_floor']:
                            raise ValueError
                    else:
                        if stop['phase'] != STOP_PHASE:
                            raise ValueError
                        self._proof(body['release_proof'],evidence)
                    if evidence.scope_ref in active and active[evidence.scope_ref][0] == body['stop_event_id']:
                        del active[evidence.scope_ref]
                previous, last_id, last_clock = digest, event_id, body['clock_floor']
        if (genesis != (meta['genesis_event_id'],meta['genesis_digest'])
                or (last_id,previous,last_clock) != (meta['last_event_id'],meta['last_digest'],meta['clock_floor'])):
            raise ValueError
        return meta

    def _append(self, entry, previous_id):
        event_id = self.audit.append(entry)
        if not _positive(event_id) or event_id <= previous_id:
            raise ValueError
        row = self.audit.db.execute('SELECT body,digest FROM events WHERE id=?', (event_id,)).fetchone()
        tip = self.audit.db.execute('SELECT MAX(id) FROM events').fetchone()[0]
        if row is None or tip != event_id:
            raise ValueError
        body = _decode(row[0])
        if set(body) != set(entry) | {'timestamp'} or any(
                type(body[key]) is not type(value) or body[key] != value for key,value in entry.items()):
            raise ValueError
        return event_id, body, row[1]

    def _save(self, meta):
        raw = _canonical(meta)
        self.audit.db.execute('INSERT OR REPLACE INTO ' + META_TABLE + ' VALUES(1,?,?)', (raw,_hash(raw))).close()

    def _event(self, meta, phase, now, **details):
        entry = {key:meta[key] for key in _BINDING}
        entry.update(phase=phase, clock_floor=now, **details)
        event_id, body, digest = self._append(entry, meta['last_event_id'])
        meta.update(last_event_id=event_id,last_digest=digest,clock_floor=now)
        self._save(meta)
        return event_id

    def _generation_observation(self, scope):
        """Validate remembered Main observations without changing a stop."""
        scope = _scope(scope)
        remembered = self.audit.db.execute(
            "SELECT body FROM events WHERE json_extract(body,'$.phase')=? "
            "AND json_extract(body,'$.scope_ref')=? "
            "ORDER BY json_extract(body,'$.release_proof.release_event_id') DESC,id DESC LIMIT 1",
            (GENERATION_RELEASE_PHASE,scope[1])).fetchone()
        witness = None
        if remembered is not None:
            release = _decode(remembered[0],_GENERATION_RELEASE_FIELDS)
            witness = self._generation_proof(release['release_proof'],scope,after=release['expected_generation'])
        # A verified STOP also remembered an already-approved Main watermark.
        # Expiry, or a later legacy STOP, cannot erase that scope's observation.
        captured_floor = self.audit.db.execute(
            "SELECT MAX(json_extract(body,'$.expected_generation')) FROM events "
            "WHERE json_extract(body,'$.phase')=? AND json_extract(body,'$.evidence.scope_ref')=?",
            (GENERATION_STOP_PHASE,scope[1])).fetchone()[0]
        if captured_floor is not None and not _generation(captured_floor):
            raise ValueError
        if captured_floor is not None or witness is not None:
            current = self._main_generation(scope,witness=witness)
            actual = 0 if current is None else current['release_event_id']
            if captured_floor is not None and actual<captured_floor:
                raise ValueError
            return True,current
        return False,None

    def _sync(self, meta, latest, now):
        if latest is None:
            return latest
        evidence, _ = self._body_pair(latest[1])
        scope = evidence.ip,evidence.scope_ref
        observed,current = self._generation_observation(scope)
        if observed:
            actual = 0 if current is None else current['release_event_id']
            if latest[1]['phase'] == GENERATION_STOP_PHASE:
                captured = latest[1]['expected_generation']
                if actual<captured:
                    raise ValueError
                if not latest[3] and actual>captured:
                    proof = self._generation_proof(current,scope,after=captured)
                    self._event(meta,GENERATION_RELEASE_PHASE,now,stop_event_id=latest[0],
                        stop_digest=latest[2],scope_ref=evidence.scope_ref,ip=evidence.ip,
                        source_review_ref=evidence.review_ref,expected_generation=captured,release_proof=proof)
                    return (*latest[:3],True)
                return latest
        if latest[3]:
            return latest
        proof = self._main_release(evidence)
        if proof is not None:
            self._event(meta, RELEASE_PHASE, now, stop_event_id=latest[0],stop_digest=latest[2],
                scope_ref=evidence.scope_ref,ip=evidence.ip,source_review_ref=evidence.review_ref,release_proof=proof)
            return (*latest[:3], True)
        return latest

    def reviewed_generation_stop(self, evidence, checkpoint, *, expected_generation):
        """Commit a matching control reconciliation before returning evidence.

        Only a trusted fresh-request coordinator may use this evidence. A
        different/newer STOP is never synchronized as a side effect of asking
        about an old RAM hold. Old ticket epochs are never reset here.
        """
        try:
            if not _generation(expected_generation):
                raise ValueError
            self._require_initial()
            evidence,checkpoint = self._pair(evidence,checkpoint)
            scope = evidence.ip,evidence.scope_ref
            now = self._now()
            result = None
            with self.audit.lock:
                self._require_owned()
                with self.audit.atomic():
                    meta = self._verified(self.audit.db,now)
                    latest = self._latest(self.audit.db,scope)
                    matching = (latest is not None and latest[1]['phase']==GENERATION_STOP_PHASE
                        and latest[1]['expected_generation']==expected_generation
                        and self._body_pair(latest[1])==(evidence,checkpoint))
                    if not matching:
                        # A None result must not hide a known Main rollback.
                        self._generation_observation(scope)
                    else:
                        latest = self._sync(meta,latest,now)
                        if latest[3]:
                            rows = self.audit.db.execute(
                                "SELECT id,body,digest FROM events WHERE json_extract(body,'$.phase')=? "
                                "AND json_extract(body,'$.stop_event_id')=? LIMIT 2",
                                (GENERATION_RELEASE_PHASE,latest[0])).fetchall()
                            if len(rows)!=1:
                                raise ValueError
                            event_id,raw,digest = rows[0]
                            released = _decode(raw,_GENERATION_RELEASE_FIELDS)
                            proof = self._generation_proof(released['release_proof'],scope,
                                after=expected_generation)
                            if (not _positive(event_id) or event_id<=latest[0] or not _hex(digest)
                                    or released['stop_digest']!=latest[2]
                                    or released['expected_generation']!=expected_generation):
                                raise ValueError
                            # Fresh objects prevent callers from retaining a
                            # mutable alias into the replay/SQLite view.
                            detached_e,detached_cp = self._body_pair(latest[1])
                            result = {'evidence':detached_e,'checkpoint':detached_cp,
                                'captured_generation':expected_generation,
                                'stop_event_id':latest[0],'stop_digest':latest[2],
                                'control_release_event_id':event_id,'control_release_digest':digest,
                                'release_proof':proof}
                    self._verified(self.audit.db,now)
            return result
        except Exception:
            raise IPPeerCancellationUnavailable() from None

    def begin(self, scope):
        try:
            scope = _scope(scope)
            self._require_initial()
            now = self._now()
            held = None
            with self.audit.lock:
                self._require_owned()
                with self.audit.atomic():
                    meta = self._verified(self.audit.db, now)
                    latest = self._sync(meta, self._latest(self.audit.db, scope), now)
                    epoch = 0 if latest is None else latest[0]
                    if latest is not None and not latest[3] and latest[1]['stop_until_wall'] > now:
                        held = self._body_pair(latest[1])
                    self._verified(self.audit.db, now)
            if held is not None:
                raise IPAdmissionHeld(held[0].code, *held)
            return epoch
        except IPAdmissionHeld:
            raise
        except Exception:
            raise IPPeerCancellationUnavailable() from None

    def _check_generation(self, evidence, expected_generation):
        if expected_generation is None:
            return
        if not _generation(expected_generation):
            raise ValueError
        proof = self._main_generation((evidence.ip,evidence.scope_ref))
        actual = 0 if proof is None else proof['release_event_id']
        if actual != expected_generation:
            raise ValueError

    def publish_local(self, evidence, checkpoint, *, expected_generation=None,fence_generation=False):
        try:
            if (type(fence_generation) is not bool
                    or (fence_generation and not _generation(expected_generation))):
                raise ValueError
            self._require_initial()
            evidence, checkpoint = self.admission.verify_local_review(evidence,checkpoint)
            evidence, checkpoint = self._pair(evidence,checkpoint)
            now = self._now()
            if checkpoint.captured_wall > now or checkpoint.review_until_wall <= now:
                raise ValueError
            with self.audit.lock:
                self._require_owned()
                with self.audit.atomic():
                    meta = self._verified(self.audit.db, now)
                    self._check_generation(evidence,expected_generation)
                    latest = self._latest(self.audit.db, (evidence.ip,evidence.scope_ref))
                    # Check the requested source even when another source currently owns the stop.
                    proof = self._main_release(evidence)
                    if proof is not None:
                        if latest is not None and latest[1]['evidence']['review_ref'] == evidence.review_ref:
                            latest = self._sync(meta,latest,now)
                        result = {'published':False,'already_reviewed':True,
                                  'stop_event_id':None if latest is None else latest[0]}
                    else:
                        latest = self._sync(meta,latest,now)
                        if latest is not None and latest[1]['evidence']['review_ref'] == evidence.review_ref:
                            old_e,old_cp = self._body_pair(latest[1])
                            if (old_e != evidence or old_cp != checkpoint or latest[3]
                                    or (fence_generation and (latest[1]['phase'] != GENERATION_STOP_PHASE
                                        or latest[1]['expected_generation'] != expected_generation))):
                                raise ValueError
                            result = {'published':True,'already_reviewed':False,'stop_event_id':latest[0]}
                        elif latest is not None and not latest[3] and latest[1]['stop_until_wall'] > now:
                            result = {'published':False,'already_reviewed':False,'stop_event_id':latest[0]}
                        else:
                            # Query retained active heads only; disk history is never silently evicted.
                            active_count = self.audit.db.execute("SELECT COUNT(*) FROM events e WHERE "
                                "json_extract(e.body,'$.phase') IN (?,?) AND json_extract(e.body,'$.stop_until_wall')>? "
                                "AND NOT EXISTS(SELECT 1 FROM events r WHERE json_extract(r.body,'$.phase') IN (?,?) "
                                "AND json_extract(r.body,'$.stop_event_id')=e.id)",
                                (*_STOP_PHASES,now,*_RELEASE_PHASES)).fetchone()[0]
                            if active_count >= self.config.max_scopes:
                                raise ValueError
                            history = self.audit.db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM events WHERE "
                                "json_extract(body,'$.phase') IN (?,?) AND json_extract(body,'$.evidence.scope_ref')=? "
                                "AND json_extract(body,'$.clock_floor')>? LIMIT ?)",
                                (*_STOP_PHASES,evidence.scope_ref,now-self.config.window_seconds,
                                 self.config.max_events_per_scope+1)).fetchone()[0]
                            if history >= self.config.max_events_per_scope:
                                raise ValueError
                            details = {'expected_generation':expected_generation} if fence_generation else {}
                            stop_id = self._event(meta,GENERATION_STOP_PHASE if fence_generation else STOP_PHASE,
                                now,evidence=asdict(evidence),checkpoint=asdict(checkpoint),
                                stop_until_wall=checkpoint.review_until_wall,**details)
                            result = {'published':True,'already_reviewed':False,'stop_event_id':stop_id}
                    self._verified(self.audit.db,now)
                    # This rejects observed stale generations, but cannot make
                    # a Main read and a separate control COMMIT atomic.
                    self._check_generation(evidence,expected_generation)
            return result
        except Exception:
            raise IPPeerCancellationUnavailable() from None

    @contextmanager
    def _readonly(self):
        if self._closed:
            raise ValueError
        with closing(sqlite3.connect(self._uri,uri=True,timeout=0,isolation_level=None)) as connection:
            connection.execute('PRAGMA query_only=ON').close()
            connection.execute('BEGIN').close()
            yield connection

    def read_many(self, scopes):
        """Control-only coherent committed snapshot; includes expired/released epochs."""
        try:
            if type(scopes) not in (tuple,list) or len(scopes) > self.config.max_active:
                raise ValueError
            selected = tuple(_scope(scope) for scope in scopes)
            with self._readonly() as connection:
                # Epoch fencing needs no clock callback. A stop's expiry or
                # release never revives a ticket admitted before that stop.
                self._verified(connection)
                rows = {}
                for scope in selected:
                    latest = self._latest(connection,scope)
                    rows[scope] = None if latest is None else (latest[0],*self._body_pair(latest[1]))
                return rows
        except Exception:
            raise IPPeerCancellationUnavailable() from None

    def status(self):
        try:
            now = self._now()
            with self._readonly() as connection:
                self._verified(connection,now)
                active = connection.execute("SELECT COUNT(*) FROM events e WHERE json_extract(e.body,'$.phase') IN (?,?) "
                    "AND json_extract(e.body,'$.stop_until_wall')>? AND NOT EXISTS(SELECT 1 FROM events r "
                    "WHERE json_extract(r.body,'$.phase') IN (?,?) AND json_extract(r.body,'$.stop_event_id')=e.id)",
                    (*_STOP_PHASES,now,*_RELEASE_PHASES)).fetchone()[0]
                return {'enabled':True,'available':True,'persistent':True,'active_stops':active}
        except Exception:
            raise IPPeerCancellationUnavailable() from None

    def close(self):
        with self.audit.lock:
            if not self._closed:
                self._closed = True
                self.audit.close()
        return True


def _hash_bytes(value):
    return hashlib.sha256(value).hexdigest()
