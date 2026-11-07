"""Committed transport intent/readiness; never proof of a peer's receipt."""
from __future__ import annotations

import hashlib
import json
import re
import secrets

_FIELDS = ('actor', 'tenant', 'session', 'role', 'resource', 'classification',
           'operation', 'destination', 'encoding', 'context_id', 'source_bytes')


def transport_metadata_reference(record):
    data = json.dumps({key: record.get(key) for key in _FIELDS}, ensure_ascii=False,
                      sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(b'FlyGuard transport decision metadata v1\0' + data.encode()).hexdigest()


def record_transport_intent(engine, decision, op, payload, transport, host, port, path):
    """Own the audit COMMIT before connection setup, or refuse the transport.

    This is a registration/preparation marker, outside the release transaction.
    It does not claim TLS, request emission, handoff or a peer's receipt.
    """
    from .engine import GuardUnavailable
    failure, event_id = False, None
    try:
        if type(payload) is not bytes or type(transport) is not str or transport not in {'http', 'https'}:
            raise ValueError
        if type(decision.event_id) is not int or decision.event_id < 1 or not decision.allowed:
            raise ValueError
        expected = {key: getattr(op, key) for key in _FIELDS if key not in {'operation', 'source_bytes'}}
        expected.update(operation=op.action, source_bytes=op.release_amount(payload))
        digest = hashlib.sha256(payload).hexdigest()
        reference = transport_metadata_reference(expected)
        endpoint = json.dumps([transport, host, port, path], ensure_ascii=False, separators=(',', ':'), allow_nan=False)
        body = {'phase': 'transport_intent', 'evidence_version': 1,
            'attempt_id': 'tintent_' + secrets.token_hex(16), 'decision_id': decision.event_id,
            'registered_transport': transport, 'metadata_ref': reference,
            'payload_bytes': len(payload), 'payload_sha256': digest,
            'endpoint_ref': hashlib.sha256(b'FlyGuard registered endpoint v1\0' + endpoint.encode()).hexdigest()}
        with engine.lock, engine.audit.lock:
            if engine.audit.db.in_transaction:
                raise ValueError('Owned transport intent transaction required')
            with engine.audit.atomic():
                record = engine.audit.get(decision.event_id)
                if (record.get('phase') != 'decision' or record.get('action') != 'allow'
                        or record.get('operation') != 'export' or type(record.get('bytes')) is not int
                        or record.get('bytes') != len(payload)
                        or record.get('payload_sha256') != digest
                        or transport_metadata_reference(record) != reference):
                    raise ValueError
                event_id = engine.audit.append(body)
                if type(event_id) is not int or event_id <= decision.event_id: raise ValueError
    except Exception:
        failure = True
    if failure:
        raise GuardUnavailable('Registered transport intent could not be committed') from None
    return event_id


def record_transport_ready(engine, decision, op, payload, transport, host, port, path, *, intent_event_id):
    """Commit the adapter's connection-ready checkpoint before release entry.

    The caller has connected (and verified TLS for HTTPS), but has not entered
    the emitter. This owns a separate transaction: nesting under the release
    transaction would lose this evidence on a process crash. No authorization,
    actual request start, physical transport attestation or receipt is inferred.
    """
    from .engine import GuardUnavailable
    failed, event_id = False, None
    try:
        if (type(payload) is not bytes or type(transport) is not str or transport not in {'http', 'https'}
                or type(decision.event_id) is not int or decision.event_id < 1 or not decision.allowed
                or type(intent_event_id) is not int or intent_event_id <= decision.event_id):
            raise ValueError
        expected = {key: getattr(op, key) for key in _FIELDS if key not in {'operation', 'source_bytes'}}
        expected.update(operation=op.action, source_bytes=op.release_amount(payload))
        digest = hashlib.sha256(payload).hexdigest()
        reference = transport_metadata_reference(expected)
        endpoint = json.dumps([transport, host, port, path], ensure_ascii=False,
                              separators=(',', ':'), allow_nan=False)
        endpoint_ref = hashlib.sha256(b'FlyGuard registered endpoint v1\0' + endpoint.encode()).hexdigest()
        with engine.lock, engine.audit.lock:
            if engine.audit.db.in_transaction:
                raise ValueError
            with engine.audit.atomic():
                record = engine.audit.get(decision.event_id)
                if (record.get('phase') != 'decision' or record.get('action') != 'allow'
                        or record.get('operation') != 'export' or type(record.get('bytes')) is not int
                        or record['bytes'] != len(payload) or record.get('payload_sha256') != digest
                        or transport_metadata_reference(record) != reference):
                    raise ValueError
                intent = engine.audit.get(intent_event_id)
                fields = {'phase', 'evidence_version', 'attempt_id', 'decision_id', 'registered_transport',
                          'metadata_ref', 'payload_bytes', 'payload_sha256', 'endpoint_ref', 'timestamp'}
                if (set(intent) != fields or intent['phase'] != 'transport_intent'
                        or type(intent['evidence_version']) is not int or intent['evidence_version'] != 1
                        or type(intent['attempt_id']) is not str
                        or re.fullmatch(r'tintent_[0-9a-f]{32}', intent['attempt_id']) is None
                        or type(intent['decision_id']) is not int or intent['decision_id'] != decision.event_id
                        or type(intent['payload_bytes']) is not int or intent['payload_bytes'] != len(payload)
                        or intent['payload_sha256'] != digest or intent['metadata_ref'] != reference
                        or intent['registered_transport'] != transport or intent['endpoint_ref'] != endpoint_ref):
                    raise ValueError
                # A repeated/stale checkpoint is never a new permission. Bound
                # this tail scan like the read-only evidence view; refuse before
                # HTTP on overflow rather than accept a partial sequence.
                seen, size, count = 0, 0, 0
                for row_id, body in engine.audit.db.execute('''SELECT id,
                        CASE WHEN length(CAST(body AS BLOB))<=1048576 THEN body ELSE NULL END
                        FROM events WHERE id>? ORDER BY id LIMIT 20001''', (decision.event_id,)):
                    count += 1
                    if count > 20000 or type(body) is not str:
                        raise ValueError
                    size += len(body.encode('utf-8'))
                    if size > 16 * 1024 * 1024:
                        raise ValueError
                    event = json.loads(body)
                    if type(event) is not dict:
                        raise ValueError
                    if event.get('decision_id') != decision.event_id:
                        continue
                    if event.get('phase') == 'transport_intent':
                        if row_id != intent_event_id:
                            raise ValueError
                        seen += 1
                    elif event.get('phase') in {'transport_ready', 'release', 'delivered', 'delivery_unknown',
                                                'permit_cancelled', 'transport_result_withheld'}:
                        raise ValueError
                if seen != 1:
                    raise ValueError
                body = {key: value for key, value in intent.items() if key not in {'phase', 'timestamp'}}
                body.update(phase='transport_ready', intent_event_id=intent_event_id)
                event_id = engine.audit.append(body)
                if type(event_id) is not int or event_id <= intent_event_id:
                    raise ValueError
    except Exception:
        failed = True
    if failed:
        raise GuardUnavailable('Registered transport readiness could not be committed') from None
    return event_id
