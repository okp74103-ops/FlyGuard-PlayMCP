"""Read-only export decision/outcome correlation from a bounded audit snapshot.

The ledger does not identify the physical transport. Missing terminal evidence
remains incomplete, not zero delivery, and no receiver proof is manufactured.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3

from .json_boundary import JsonBoundaryError, validate_json_bytes
from .transport_evidence import transport_metadata_reference

MAX_EVENTS = 20000
MAX_BODY_BYTES = 1024 * 1024
MAX_SCAN_BYTES = 16 * 1024 * 1024
_HASH = re.compile(r'[0-9a-f]{64}\Z')
_META = ('actor', 'tenant', 'session', 'role', 'resource', 'classification', 'destination', 'encoding')
_OUTCOMES = {'release', 'delivered', 'delivery_unknown', 'permit_cancelled', 'transport_result_withheld'}
_INTENT = re.compile(r'tintent_[0-9a-f]{32}\Z')


class ExportAttemptUnavailable(RuntimeError):
    def __init__(self, reason_code='ledger_unavailable'):
        self.reason_code = reason_code if reason_code in {
            'ledger_unavailable', 'invalid_request', 'capacity', 'malformed_evidence', 'evidence_conflict'
        } else 'ledger_unavailable'
        super().__init__('Export attempt evidence is unavailable')


class _Invalid(Exception): pass


def _int(value): return type(value) is int and 0 <= value <= 2**63 - 1
def _number(value): return type(value) in (int, float) and math.isfinite(value)
def _hash(value): return type(value) is str and _HASH.fullmatch(value) is not None
def _ref(values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()


def _request(limit, before_event_id, decision_id, max_events):
    if (type(limit) is not int or not 1 <= limit <= 200
            or type(max_events) is not int or not 1 <= max_events <= MAX_EVENTS
            or any(value is not None and (not _int(value) or value == 0) for value in (before_event_id, decision_id))):
        raise ExportAttemptUnavailable('invalid_request') from None


def _events(db, max_events):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone():
        raise _Invalid
    if [(r[1], r[2], r[5]) for r in db.execute('PRAGMA table_info(events)')] != [
            ('id', 'INTEGER', 1), ('ts', 'REAL', 0), ('body', 'TEXT', 0), ('previous', 'TEXT', 0), ('digest', 'TEXT', 0)]:
        raise _Invalid
    previous, size, count = '0' * 64, 0, 0
    query = '''SELECT id,ts,CASE WHEN length(CAST(body AS BLOB))<=? THEN body ELSE NULL END,previous,digest
               FROM events ORDER BY id LIMIT ?'''
    for event_id, stamp, body, prior, digest in db.execute(query, (MAX_BODY_BYTES, max_events + 1)):
        count += 1
        if count > max_events or body is None:
            raise ExportAttemptUnavailable('capacity')
        if (type(event_id) is not int or event_id != count or type(body) is not str
                or not _number(stamp) or not _hash(digest) or prior != previous):
            raise _Invalid
        encoded = body.encode('utf-8')
        size += len(encoded)
        if size > MAX_SCAN_BYTES: raise ExportAttemptUnavailable('capacity')
        if hashlib.sha256(previous.encode('ascii') + encoded).hexdigest() != digest: raise _Invalid
        validate_json_bytes(encoded)
        row = json.loads(body)
        if (type(row) is not dict or not _number(row.get('timestamp')) or row['timestamp'] != stamp
                or json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False) != body):
            raise _Invalid
        previous = digest
        yield event_id, row


def _collect(db, *, limit, before_event_id, decision_id, max_events):
    decisions, outcomes, intents, readies, count = {}, {}, {}, {}, 0
    for event_id, row in _events(db, max_events):
        count = event_id
        phase = row.get('phase')
        if phase == 'decision':
            # Retain no arbitrary features, trace, diagnostic or payload-like fields.
            keys = set(_META) | {'action', 'operation', 'bytes', 'source_bytes', 'payload_sha256', 'context_id'}
            decisions[event_id] = {key: row[key] for key in keys if key in row}
        elif phase == 'transport_intent':
            fields = {'phase', 'evidence_version', 'attempt_id', 'decision_id', 'registered_transport',
                      'metadata_ref', 'payload_bytes', 'payload_sha256', 'endpoint_ref', 'timestamp'}
            linked = row.get('decision_id')
            if (set(row) != fields or type(row.get('evidence_version')) is not int or row['evidence_version'] != 1
                    or type(row.get('attempt_id')) is not str or not _INTENT.fullmatch(row['attempt_id'])
                    or not _int(linked) or not 0 < linked < event_id or linked in intents
                    or row.get('registered_transport') not in {'http', 'https'}
                    or not _int(row.get('payload_bytes'))
                    or any(not _hash(row.get(key)) for key in ('metadata_ref', 'payload_sha256', 'endpoint_ref'))):
                raise _Invalid
            intents[linked] = (event_id, row)
        elif phase == 'transport_ready':
            fields = {'phase', 'evidence_version', 'attempt_id', 'decision_id', 'registered_transport',
                      'metadata_ref', 'payload_bytes', 'payload_sha256', 'endpoint_ref', 'intent_event_id', 'timestamp'}
            linked, intent_id = row.get('decision_id'), row.get('intent_event_id')
            if (set(row) != fields or type(row.get('evidence_version')) is not int or row['evidence_version'] != 1
                    or type(row.get('attempt_id')) is not str or not _INTENT.fullmatch(row['attempt_id'])
                    or not _int(linked) or not 0 < linked < event_id or linked in readies
                    or not _int(intent_id) or not linked < intent_id < event_id
                    or row.get('registered_transport') not in {'http', 'https'}
                    or not _int(row.get('payload_bytes'))
                    or any(not _hash(row.get(key)) for key in ('metadata_ref', 'payload_sha256', 'endpoint_ref'))):
                raise _Invalid
            readies[linked] = (event_id, row)
        elif phase in _OUTCOMES:
            linked = row.get('decision_id')
            if not _int(linked) or not 0 < linked < event_id: raise _Invalid
            keys = {'phase', 'actor', 'tenant', 'resource', 'bytes', 'authorized_bytes', 'transport', 'code'}
            outcomes.setdefault(linked, []).append((event_id, {key: row[key] for key in keys if key in row}))
    if any(linked not in decisions for linked in outcomes): raise _Invalid
    if any(linked not in decisions or decisions[linked].get('operation') != 'export' for linked in intents): raise _Invalid
    if any(linked not in intents for linked in readies): raise _Invalid
    if len({row['attempt_id'] for _event_id, row in intents.values()}) != len(intents): raise _Invalid
    results = []
    for linked, row in decisions.items():
        if row.get('operation') != 'export': continue
        if (row.get('action') not in {'allow', 'block', 'hold'} or not _int(row.get('bytes'))
                or not _hash(row.get('payload_sha256')) or any(type(row.get(key)) is not str for key in _META)
                or ('source_bytes' in row and not _int(row['source_bytes']))):
            raise _Invalid
        groups = {key: [] for key in _OUTCOMES}
        intent_event, intent = intents.get(linked, (None, None))
        ready_event, ready = readies.get(linked, (None, None))
        if intent is not None and (row['action'] != 'allow' or intent['payload_bytes'] != row['bytes']
                or intent['payload_sha256'] != row['payload_sha256']
                or intent['metadata_ref'] != transport_metadata_reference(row)):
            raise _Invalid
        if ready is not None and (ready['intent_event_id'] != intent_event or ready_event <= intent_event
                or any(ready[key] != intent[key] for key in ('attempt_id', 'decision_id', 'registered_transport',
                    'metadata_ref', 'payload_bytes', 'payload_sha256', 'endpoint_ref'))):
            raise _Invalid
        for event_id, event in outcomes.get(linked, []):
            phase = event['phase']
            if phase in {'release', 'delivered', 'delivery_unknown'}:
                if any(event.get(key) != row[key] for key in ('actor', 'tenant', 'resource')): raise _Invalid
                amount = event.get('authorized_bytes') if phase == 'delivery_unknown' else event.get('bytes')
                if not _int(amount) or amount != row['bytes']: raise _Invalid
            if phase == 'transport_result_withheld' and (event.get('transport') not in {'http', 'https'}
                    or event.get('code') not in {'authority_seal_failed', 'cancelled_after_commit'}):
                raise _Invalid
            groups[phase].append(event_id)
            if intent_event is not None and event_id <= intent_event: raise _Invalid
            if ready_event is not None and event_id <= ready_event: raise _Invalid
        release, delivered, unknown, cancelled, withheld = (groups[key] for key in (
            'release', 'delivered', 'delivery_unknown', 'permit_cancelled', 'transport_result_withheld'))
        if len(release) > 1 or len(delivered) > 1 or len(cancelled) > 1: raise _Invalid
        if delivered and (not release or delivered[0] < release[0]): raise _Invalid
        if release and unknown and min(unknown) < release[0]: raise _Invalid
        if delivered and unknown and min(unknown) < delivered[0]: raise _Invalid
        if withheld and (not delivered or min(withheld) < delivered[0]): raise _Invalid
        if cancelled and (release or delivered or unknown or withheld): raise _Invalid
        allowed = row['action'] == 'allow'
        if not allowed and any(groups.values()): raise _Invalid
        status, amount, possible, followup = 'incomplete', None, None, True
        if not allowed:
            status, amount, possible, followup = 'recorded_refused', 0, False, False
        elif cancelled:
            status, amount, possible, followup = 'recorded_cancelled_pre_release', 0, False, False
        elif unknown:
            status, possible = 'recorded_unknown', True
        elif delivered:
            status, amount, possible, followup = 'recorded_delivered', row['bytes'], True, False
            if withheld: status, followup = 'recorded_delivered_result_withheld', True
        results.append({'decision_id': linked, 'transport': None, 'transport_attribution_verified': False,
            'registered_transport': None if intent is None else intent['registered_transport'],
            'registered_transport_binding_verified': intent is not None,
            'transport_intent_event_id': intent_event,
            'transport_attempt_id': None if intent is None else intent['attempt_id'],
            'registered_endpoint_ref': None if intent is None else intent['endpoint_ref'],
            'connection_ready_recorded': ready is not None,
            'transport_ready_event_id': ready_event,
            'principal_ref': _ref([row[key] for key in ('actor', 'tenant', 'session', 'role')]),
            'resource_ref': _ref([row[key] for key in ('tenant', 'resource', 'classification')]),
            'destination_ref': _ref([row['destination']]), 'payload_sha256': row['payload_sha256'],
            'status': status, 'authorized_payload_bytes': row['bytes'] if allowed else 0,
            'declared_source_bytes': row.get('source_bytes'),
            'recorded_delivered_bytes': amount, 'may_have_released': possible, 'needs_followup': followup,
            'receiver_verified': False, 'release_event_ids': release, 'delivered_event_ids': delivered,
            'unknown_event_ids': unknown, 'cancelled_event_ids': cancelled, 'withheld_event_ids': withheld})
    results.sort(key=lambda value: value['decision_id'], reverse=True)
    selected = [value for value in results if (before_event_id is None or value['decision_id'] < before_event_id)
                and (decision_id is None or value['decision_id'] == decision_id)]
    page = selected[:limit]
    return {'available': True, 'as_of_event_id': count, 'exports_seen': len(results), 'attempts': page,
        'has_more': len(selected) > limit,
        'next_before_event_id': page[-1]['decision_id'] if len(selected) > limit else None,
        'scope': 'Committed SDK export evidence; bound markers identify registered intent and connection readiness only. Physical transport, HTTP emission and receiver are not verified. Missing terminals are incomplete, not zero. No external anchor or tail-loss detection.'}


def open_export_attempts(path, *, limit=20, before_event_id=None, decision_id=None, max_events=MAX_EVENTS):
    """Existing mode=ro DB, one committed read snapshot, no repair or learning."""
    _request(limit, before_event_id, decision_id, max_events)
    db, result, reason = None, None, None
    try:
        path = Path(path).resolve(strict=True)
        if not path.is_file() or path.stat().st_size == 0: raise ValueError
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, isolation_level=None, timeout=1)
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BODY_BYTES + 4096)
        db.execute('PRAGMA query_only=ON')
        ticks = 0
        def progress():
            nonlocal ticks
            ticks += 1
            return int(ticks > 20000)
        db.set_progress_handler(progress, 1000)
        db.execute('BEGIN')
        result = _collect(db, limit=limit, before_event_id=before_event_id, decision_id=decision_id, max_events=max_events)
        db.commit()
    except ExportAttemptUnavailable as error:
        reason = error.reason_code
    except JsonBoundaryError:
        reason = 'malformed_evidence'
    except sqlite3.DataError:
        reason = 'capacity'
    except _Invalid:
        reason = 'evidence_conflict'
    except Exception:
        reason = 'ledger_unavailable'
    finally:
        if db is not None: db.close()
    if reason is not None: raise ExportAttemptUnavailable(reason) from None
    return result
