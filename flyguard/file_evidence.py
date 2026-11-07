"""Predelivery file evidence without paths, payloads or exception text.

These records describe admission stages, not confirmed compromise or learned
normal traffic. An admitted preflight is not a payload permit. Handoff records
join the engine's eventual delivered/unknown outcome by decision_id.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from .engine import GuardUnavailable
from .models import Operation


_STAGES = frozenset({'preflight', 'buffer', 'evaluation', 'handoff', 'final'})
_OUTCOMES = frozenset({'admitted', 'refused', 'unavailable', 'ready'})
_CODES = frozenset({'preflight_admitted', 'metadata_refused', 'identity_or_context_refused',
    'preflight_unavailable', 'file_buffer_refused', 'evaluation_unavailable',
    'handoff_ready', 'evaluation_refused', 'final_refused'})


def reader_identifier():
    return 'froot_' + secrets.token_hex(16)


def _ref(domain, value):
    return hashlib.sha256(domain + value.encode('utf-8')).hexdigest()


def metadata_reference(record):
    """Bind the operation metadata present in the ordinary decision record."""
    fields = ('actor', 'tenant', 'session', 'role', 'resource', 'classification',
              'operation', 'destination', 'encoding', 'context_id')
    encoded = json.dumps({key: record.get(key) for key in fields},
        ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return _ref(b'FlyGuard file decision metadata v1\0', encoded)


def require_owned_transaction(engine):
    # Call with both engine.lock and audit.lock held. A host-owned outer
    # transaction could roll back the evidence after filesystem I/O/delivery.
    failed = False
    try:
        failed = engine.audit.db.in_transaction
    except Exception:
        failed = True
    if failed:
        raise GuardUnavailable('File admission requires its own committed evidence') from None


class FileAdmissionEvidence:
    def __init__(self, engine, reader_id, operation, requested_path):
        self.engine = engine
        self._base = {'phase': 'file_admission', 'attempt_id': 'fread_' + secrets.token_hex(16),
            'reader_id': reader_id, 'principal_ref': None, 'path_ref': None,
            'authority_connected': engine.authority is not None, 'emitter_entered_at_record': False,
            'evidence_version': 1, 'metadata_ref': None}
        try:
            if type(operation) is Operation:
                identity = [operation.tenant, operation.actor, operation.session, operation.role, operation.step_up]
                encoded = json.dumps(identity, ensure_ascii=False, separators=(',', ':'))
                self._base['principal_ref'] = _ref(b'FlyGuard file principal v1\0', encoded)
                self._base['metadata_ref'] = metadata_reference({
                    **{key: getattr(operation, key) for key in ('actor', 'tenant', 'session', 'role',
                        'resource', 'classification', 'destination', 'encoding', 'context_id')},
                    'operation': operation.action})
            if type(requested_path) is str and 0 < len(requested_path) <= 4096:
                self._base['path_ref'] = _ref(b'FlyGuard file lookup v1\0', requested_path)
        except (TypeError, ValueError, UnicodeError):
            # A malformed SDK argument is never formatted into the evidence.
            self._base['principal_ref'] = self._base['path_ref'] = None

    def record(self, stage, outcome, code, *, decision_id=None, buffered_bytes=None, buffer_sha256=None):
        if (stage not in _STAGES or outcome not in _OUTCOMES or code not in _CODES
                or (decision_id is not None and (type(decision_id) is not int or decision_id < 1))
                or (buffered_bytes is not None and (type(buffered_bytes) is not int or buffered_bytes < 0))
                or (buffer_sha256 is not None and (type(buffer_sha256) is not str
                    or len(buffer_sha256) != 64 or any(c not in '0123456789abcdef' for c in buffer_sha256)))):
            raise GuardUnavailable('Invalid file admission evidence') from None
        body = {**self._base, 'stage': stage, 'outcome': outcome, 'code': code}
        if decision_id is not None:
            body['decision_id'] = decision_id
        if buffered_bytes is not None:
            body['buffered_bytes'] = buffered_bytes
        if buffer_sha256 is not None:
            body['buffer_sha256'] = buffer_sha256
        failed, event_id = False, None
        try:
            with self.engine.lock, self.engine.audit.lock:
                require_owned_transaction(self.engine)
                with self.engine.audit.atomic():
                    event_id = self.engine.audit.append(body)
                    if type(event_id) is not int or event_id < 1:
                        raise ValueError
        except Exception:
            failed = True
        if failed:
            raise GuardUnavailable('File admission evidence could not be committed') from None
        return event_id
