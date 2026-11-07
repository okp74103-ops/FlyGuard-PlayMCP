"""Opt-in exact local review reconciliation; never a data-release permission.

The host coordinator trusts its actual pinned Store/State implementations,
never a request/document-supplied proof. Cancelled handles remain cancelled.
"""
import hashlib
import threading

from .ip_admission import (IPAdmission, IPReviewEvidence, IPReviewCheckpoint,
                           admission_policy_fingerprint)
from .ip_peer_cancellation import IPPeerCancellation
from .ip_peer_stops import IPPeerStopStore
from .ip_review_state import IPReviewState, IPReviewStateUnavailable


class IPReviewLocalGenerationReleaseUnavailable(IPReviewStateUnavailable):
    def __init__(self):
        RuntimeError.__init__(self,
            'Local IP generation release is unavailable; inspect its state before resubmitting.')


def validate_local_generation_release(enabled, *, generation_stops):
    if type(enabled) is not bool or (enabled and generation_stops is not True):
        raise ValueError('Local IP generation release requires generation-bound stops.') from None
    return enabled


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value <= 2**63 - 1


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


class IPReviewLocalGenerationRelease:
    def __init__(self, admission, state, peer):
        self.admission, self.state, self.peer = admission, state, peer
        self._store = getattr(peer, 'store', None)
        try:
            self._binding()
        except Exception:
            raise ValueError('Local IP generation release requires its actual bound admission, state and peer gate.') from None
        self._lock = threading.Lock()
        self._available, self._checks, self._applied = True, 0, 0

    def _binding(self):
        if (type(self.admission) is not IPAdmission or type(self.state) is not IPReviewState
                or type(self.peer) is not IPPeerCancellation or type(self._store) is not IPPeerStopStore
                or self.peer.store is not self._store or self.peer.admission is not self.admission
                or self.peer.state is not self.state or self._store.admission is not self.admission
                or self._store.state is not self.state or not self.admission.config.enabled
                or not self.admission.config.persist_reviews
                or admission_policy_fingerprint(self.admission.config) != self.state._policy
                or self.admission._key_sha256 != hashlib.sha256(self.state.scope_key).hexdigest()
                or self._store._pins['scope_key_sha256'] != self.admission._key_sha256
                or self._store._pins['policy_fingerprint'] != self.state._policy):
            raise ValueError

    def _require_free(self):
        # Other threads may hold Main for I/O: the proof readers are independent.
        # Do not invoke this coordinator from inside the caller's own leases.
        if (self.admission._lock._is_owned() or self.state.audit.lock._is_owned()
                or self._store.audit.lock._is_owned()):
            raise ValueError

    def _reviewed(self, scope, candidate, result):
        keys = {'evidence', 'checkpoint', 'captured_generation', 'stop_event_id', 'stop_digest',
                'control_release_event_id', 'control_release_digest', 'release_proof'}
        if (type(result) is not dict or set(result) != keys
                or type(result['evidence']) is not IPReviewEvidence
                or type(result['checkpoint']) is not IPReviewCheckpoint
                or result['evidence'] != candidate[0] or result['checkpoint'] != candidate[1]
                or not _integer(result['captured_generation']) or result['captured_generation'] != candidate[2]
                or not _integer(result['stop_event_id'], 1)
                or not _integer(result['control_release_event_id'], 1)
                or result['control_release_event_id'] <= result['stop_event_id']
                or not _digest(result['stop_digest']) or not _digest(result['control_release_digest'])):
            raise ValueError
        return self._store._generation_proof(result['release_proof'], scope, after=candidate[2])

    def _current_proof(self, scope, witness):
        """Fresh Main validation after control COMMIT, before Core mutation."""
        proof = self._store._main_generation(scope, witness=witness)
        proof = self._store._generation_proof(proof, scope)
        if proof['release_event_id'] < witness['release_event_id']:
            raise ValueError
        return {**proof, 'evidence': IPReviewEvidence(**proof['evidence']),
                'checkpoint': IPReviewCheckpoint(**proof['checkpoint'])}

    def synchronize(self, scope):
        try:
            self._binding()
            self._require_free()
            scope = self.admission._generation_scope(scope)
            candidate = self.admission._local_generation_candidate(scope)
            applied = False
            if candidate is not None:
                if (type(candidate) is not tuple or len(candidate) != 3
                        or type(candidate[0]) is not IPReviewEvidence
                        or type(candidate[1]) is not IPReviewCheckpoint or not _integer(candidate[2])):
                    raise ValueError
                self.admission._generation_pair(scope, candidate[0], candidate[1])
                result = self._store.reviewed_generation_stop(candidate[0], candidate[1],
                    expected_generation=candidate[2])
                if result is not None:
                    witness = self._reviewed(scope, candidate, result)
                    proof = self._current_proof(scope, witness)
                    self._require_free()
                    applied = self.admission._reconcile_generation_stop(scope, candidate, proof)
                    if type(applied) is not bool:
                        raise ValueError
            with self._lock:
                self._available = True
                self._checks = min(2**63 - 1, self._checks + 1)
                self._applied = min(2**63 - 1, self._applied + int(applied))
            return int(applied)
        except Exception:
            with self._lock:
                self._available = False
            raise IPReviewLocalGenerationReleaseUnavailable() from None

    def status(self):
        with self._lock:
            return {'enabled': True, 'available': self._available, 'checks': self._checks,
                    'applied': self._applied, 'old_requests_revived': False}
