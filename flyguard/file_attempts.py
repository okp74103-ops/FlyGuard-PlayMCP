"""Read-only, bounded file-attempt evidence from one verified ledger snapshot.

Missing outcomes remain incomplete/unknown. This is a view of committed SDK
evidence, not authorization, independent receiver proof or tail-loss detection.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3

from .file_evidence import metadata_reference
from .json_boundary import JsonBoundaryError, validate_json_bytes


MAX_EVENTS = 20000
MAX_BODY_BYTES = 1024 * 1024
MAX_SCAN_BYTES = 16 * 1024 * 1024
_HEX = re.compile(r'[0-9a-f]{64}\Z')
_ATTEMPT = re.compile(r'fread_[0-9a-f]{32}\Z')
_READER = re.compile(r'froot_[0-9a-f]{32}\Z')
_BASE = {'phase', 'attempt_id', 'reader_id', 'principal_ref', 'path_ref',
    'authority_connected', 'emitter_entered_at_record', 'stage', 'outcome', 'code', 'timestamp'}
_V1 = {'evidence_version', 'metadata_ref'}
_PAIRS = {('preflight', 'admitted', 'preflight_admitted'),
    ('preflight', 'refused', 'metadata_refused'),
    ('preflight', 'refused', 'identity_or_context_refused'),
    ('preflight', 'unavailable', 'preflight_unavailable'),
    ('buffer', 'refused', 'file_buffer_refused'),
    ('evaluation', 'unavailable', 'evaluation_unavailable'),
    ('handoff', 'ready', 'handoff_ready'), ('handoff', 'refused', 'evaluation_refused'),
    ('final', 'refused', 'final_refused')}
_META = ('actor', 'tenant', 'session', 'role', 'resource', 'classification',
    'operation', 'destination', 'encoding', 'context_id')


class FileAttemptUnavailable(RuntimeError):
    def __init__(self, reason_code='ledger_unavailable'):
        allowed = {'ledger_unavailable', 'invalid_request', 'outer_transaction',
            'capacity', 'malformed_evidence', 'evidence_conflict'}
        self.reason_code = reason_code if reason_code in allowed else 'ledger_unavailable'
        super().__init__('File attempt evidence is unavailable')


class _Invalid(Exception):
    pass


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _integer(value):
    return type(value) is int and 0 <= value <= 2**63 - 1


def _hash(value, *, nullable=False):
    return value is None and nullable or type(value) is str and _HEX.fullmatch(value) is not None


def _request(limit, before_event_id, attempt_id, max_events):
    if (type(limit) is not int or not 1 <= limit <= 200
            or type(max_events) is not int or not 1 <= max_events <= MAX_EVENTS
            or (before_event_id is not None and (not _integer(before_event_id) or before_event_id == 0))
            or (attempt_id is not None and (type(attempt_id) is not str or not _ATTEMPT.fullmatch(attempt_id)))):
        raise FileAttemptUnavailable('invalid_request') from None


def _file(record, event_id):
    version = record.get('evidence_version', 0)
    if type(version) is not int or version not in (0, 1):
        raise _Invalid
    base = _BASE | (_V1 if version == 1 else set())
    if not base <= record.keys() or not record.keys() <= base | {'decision_id', 'buffered_bytes', 'buffer_sha256'}:
        raise _Invalid
    if (type(record['attempt_id']) is not str or not _ATTEMPT.fullmatch(record['attempt_id'])
            or type(record['reader_id']) is not str or not _READER.fullmatch(record['reader_id'])
            or not _hash(record['principal_ref'], nullable=True) or not _hash(record['path_ref'], nullable=True)
            or type(record['authority_connected']) is not bool
            or record['emitter_entered_at_record'] is not False
            or (record['stage'], record['outcome'], record['code']) not in _PAIRS
            or (version == 1 and not _hash(record['metadata_ref'], nullable=True))):
        raise _Invalid
    needs_decision = record['stage'] in {'handoff', 'final'} or record['code'] == 'metadata_refused'
    needs_buffer = record['stage'] in {'evaluation', 'handoff', 'final'}
    if (('decision_id' in record) != needs_decision or ('buffered_bytes' in record) != needs_buffer
            or (needs_decision and (not _integer(record['decision_id']) or not 0 < record['decision_id'] < event_id))
            or (needs_buffer and not _integer(record['buffered_bytes']))
            or (version == 1 and (('buffer_sha256' in record) != needs_buffer
                or (needs_buffer and not _hash(record['buffer_sha256']))))
            or (version == 0 and 'buffer_sha256' in record)):
        raise _Invalid
    return {**record, 'event_id': event_id, 'version': version}


def _decision(record):
    fields = set(_META) | {'phase', 'action', 'bytes', 'payload_sha256'}
    if (not fields - {'context_id'} <= record.keys() or record.get('phase') != 'decision'
            or record.get('action') not in {'allow', 'block', 'hold'}
            or not _integer(record.get('bytes')) or not _hash(record.get('payload_sha256'))
            or any(type(record.get(key)) is not str for key in _META if key != 'context_id')
            or (record.get('context_id') is not None and type(record.get('context_id')) is not str)):
        raise _Invalid
    return {key: record.get(key) for key in fields}


def _summaries(groups, decisions, outcomes):
    results, used = [], {}
    for attempt_id, records in groups.items():
        first, last = records[0], records[-1]
        if first['stage'] != 'preflight':
            raise _Invalid
        immutable = ('reader_id', 'principal_ref', 'path_ref', 'authority_connected', 'version', 'metadata_ref')
        if any(any(row.get(key) != first.get(key) for key in immutable) for row in records):
            raise _Invalid
        sequence = [row['stage'] for row in records]
        if first['outcome'] != 'admitted':
            if len(records) != 1:
                raise _Invalid
        elif sequence not in [['preflight'], ['preflight', 'buffer'], ['preflight', 'evaluation'],
                              ['preflight', 'handoff'], ['preflight', 'handoff', 'final']]:
            raise _Invalid
        if sequence[-1] == 'final' and records[-2]['outcome'] != 'ready':
            raise _Invalid
        linked = [row for row in records if 'decision_id' in row]
        decision_id = linked[0]['decision_id'] if linked else None
        decision, deliveries, unknowns = None, [], []
        if decision_id is not None:
            if any(row['decision_id'] != decision_id for row in linked) or used.get(decision_id, attempt_id) != attempt_id:
                raise _Invalid
            used[decision_id] = attempt_id
            decision = _decision(decisions.get(decision_id, {}))
            if decision['operation'] != 'read':
                raise _Invalid
            if first['outcome'] == 'admitted' and decision_id <= first['event_id']:
                raise _Invalid
            if first['version'] == 1:
                if first['metadata_ref'] != metadata_reference(decision):
                    raise _Invalid
                for row in linked:
                    if 'buffered_bytes' in row and (row['buffered_bytes'] != decision['bytes']
                            or row['buffer_sha256'] != decision['payload_sha256']):
                        raise _Invalid
            if first['code'] == 'metadata_refused':
                if decision['action'] != 'block' or decision['bytes'] != 0:
                    raise _Invalid
            elif any(row['stage'] == 'handoff' and row['outcome'] == 'ready' for row in records):
                if decision['action'] != 'allow':
                    raise _Invalid
            elif decision['action'] == 'allow':
                raise _Invalid
            for event_id, row in outcomes.get(decision_id, []):
                if (event_id <= linked[0]['event_id']
                        or any(row.get(key) != decision[key] for key in ('actor', 'tenant', 'resource'))):
                    raise _Invalid
                amount = row.get('bytes') if row['phase'] == 'delivered' else row.get('authorized_bytes')
                if not _integer(amount) or amount != decision['bytes']:
                    raise _Invalid
                (deliveries if row['phase'] == 'delivered' else unknowns).append(event_id)
            if len(deliveries) > 1:
                raise _Invalid
        refused = (first['outcome'] != 'admitted' or last['stage'] in {'buffer', 'evaluation', 'final'}
            or last['stage'] == 'handoff' and last['outcome'] == 'refused')
        if refused and (deliveries or unknowns):
            raise _Invalid
        status, recorded, possible = 'incomplete', None, None
        if refused:
            status, recorded, possible = 'recorded_refused', 0, False
        elif last['stage'] == 'handoff':
            if first['version'] == 0:
                status = 'legacy_unbound'
            elif unknowns:
                status, possible = 'recorded_unknown', True
            elif deliveries:
                status, recorded, possible = 'recorded_delivered', decision['bytes'], True
        results.append({'attempt_id': attempt_id, 'reader_id': first['reader_id'],
            'principal_ref': first['principal_ref'], 'path_ref': first['path_ref'],
            'first_event_id': first['event_id'], 'last_file_event_id': last['event_id'],
            'last_recorded_stage': last['stage'], 'decision_id': decision_id,
            'binding_verified': first['version'] == 1 and decision is not None,
            'status': status, 'recorded_delivered_bytes': recorded, 'may_have_released': possible,
            'needs_followup': status in {'incomplete', 'legacy_unbound', 'recorded_unknown'},
            'authorized_bytes': (decision['bytes'] if decision['action'] == 'allow' else 0) if decision is not None else None,
            'delivered_event_ids': deliveries, 'unknown_event_ids': unknowns})
    return sorted(results, key=lambda row: row['first_event_id'], reverse=True)


def _collect(db, limit, before_event_id, attempt_id, max_events):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone():
        raise _Invalid
    columns = [(row[1], row[2], row[5]) for row in db.execute('PRAGMA table_info(events)')]
    if columns != [('id', 'INTEGER', 1), ('ts', 'REAL', 0), ('body', 'TEXT', 0), ('previous', 'TEXT', 0), ('digest', 'TEXT', 0)]:
        raise _Invalid
    previous, count, scanned, groups, decisions, outcomes = '0' * 64, 0, 0, {}, {}, {}
    query = '''SELECT id,ts,CASE WHEN length(CAST(body AS BLOB))<=? THEN body ELSE NULL END,previous,digest
               FROM events ORDER BY id LIMIT ?'''
    for event_id, stamp, body, recorded_previous, digest in db.execute(query, (MAX_BODY_BYTES, max_events + 1)):
        count += 1
        if count > max_events:
            raise FileAttemptUnavailable('capacity')
        if body is None:
            raise FileAttemptUnavailable('capacity')
        if (type(event_id) is not int or event_id != count or type(body) is not str
                or not _number(stamp) or not _hash(digest) or recorded_previous != previous):
            raise _Invalid
        encoded = body.encode('utf-8')
        scanned += len(encoded)
        if scanned > MAX_SCAN_BYTES:
            raise FileAttemptUnavailable('capacity')
        if hashlib.sha256(previous.encode('ascii') + encoded).hexdigest() != digest:
            raise _Invalid
        validate_json_bytes(encoded)
        record = json.loads(body)
        if (type(record) is not dict or not _number(record.get('timestamp'))
                or record['timestamp'] != stamp
                or json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False) != body):
            raise _Invalid
        previous = digest
        phase = record.get('phase')
        if phase == 'file_admission':
            row = _file(record, event_id)
            groups.setdefault(row['attempt_id'], []).append(row)
        elif phase == 'decision':
            # Do not retain arbitrary feature/trace/payload-like extensions.
            keys = set(_META) | {'phase', 'action', 'bytes', 'payload_sha256'}
            decisions[event_id] = {key: record[key] for key in keys if key in record}
        elif phase in {'delivered', 'delivery_unknown'}:
            decision_id = record.get('decision_id')
            if not _integer(decision_id) or not 0 < decision_id < event_id:
                raise _Invalid
            keys = {'phase', 'actor', 'tenant', 'resource', 'bytes', 'authorized_bytes'}
            outcomes.setdefault(decision_id, []).append((event_id, {key: record[key] for key in keys if key in record}))
    rows = _summaries(groups, decisions, outcomes)
    selected = [row for row in rows if (before_event_id is None or row['first_event_id'] < before_event_id)
        and (attempt_id is None or row['attempt_id'] == attempt_id)]
    page = selected[:limit]
    return {'available': True, 'as_of_event_id': count, 'attempts_seen': len(rows), 'attempts': page,
        'has_more': len(selected) > limit,
        'next_before_event_id': page[-1]['first_event_id'] if len(selected) > limit else None,
        'scope': 'Committed local SDK evidence snapshot; incomplete/legacy outcomes are not zero-delivery proof.'}


def _snapshot(db, *, limit, before_event_id, attempt_id, max_events):
    reason, result, owned = None, None, False
    try:
        if db.in_transaction:
            reason = 'outer_transaction'
        else:
            db.execute('BEGIN')
            owned = True
            result = _collect(db, limit, before_event_id, attempt_id, max_events)
            db.commit()
    except FileAttemptUnavailable as error:
        reason = error.reason_code
    except _Invalid:
        reason = 'evidence_conflict'
    except JsonBoundaryError:
        reason = 'malformed_evidence'
    except Exception:
        reason = 'ledger_unavailable'
    if reason is not None:
        if owned:
            try:
                db.rollback()
            except Exception:
                pass
        raise FileAttemptUnavailable(reason) from None
    return result


def read_file_attempts(audit, *, limit=20, before_event_id=None, attempt_id=None, max_events=MAX_EVENTS):
    _request(limit, before_event_id, attempt_id, max_events)
    with audit.lock:
        return _snapshot(audit.db, limit=limit, before_event_id=before_event_id,
            attempt_id=attempt_id, max_events=max_events)


def open_file_attempts(path, *, limit=20, before_event_id=None, attempt_id=None, max_events=MAX_EVENTS):
    """Open an existing database in mode=ro, with no schema creation/repair."""
    _request(limit, before_event_id, attempt_id, max_events)
    reason, result, db = None, None, None
    try:
        path = Path(path).resolve(strict=True)
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, isolation_level=None, timeout=1.0)
        result = _snapshot(db, limit=limit, before_event_id=before_event_id,
            attempt_id=attempt_id, max_events=max_events)
    except FileAttemptUnavailable as error:
        reason = error.reason_code
    except Exception:
        reason = 'ledger_unavailable'
    finally:
        if db is not None:
            db.close()
    if reason is not None:
        raise FileAttemptUnavailable(reason) from None
    return result
