"""Opt-in local observation generations bound to committed release approvals.

Initial preparation can invalidate old local work outside engine leases. Final
checks only read committed proofs and compare tickets; they invoke no callbacks.
Authority, account quota and shared attempt reservations remain separate gates.
"""
import hashlib
import threading

from .ip_admission import IPAdmission, IPAdmissionHeld, admission_policy_fingerprint
from .ip_review_state import IPReviewState, IPReviewStateUnavailable


class IPReviewGenerationUnavailable(IPReviewStateUnavailable):
    def __init__(self):
        RuntimeError.__init__(self, 'IP review generation is unavailable.')


def validate_generation_release(enabled, config, *, shared_review, shared_attempts, live_release):
    if (type(enabled) is not bool or (enabled and (not config.enabled or not config.persist_reviews
            or shared_review is not True or shared_attempts is not True or live_release is not True))):
        raise ValueError('Coherent IP review release requires live release and shared attempts/review.') from None
    return enabled


class IPReviewGeneration:
    def __init__(self, admission, state):
        if (type(admission) is not IPAdmission or type(state) is not IPReviewState
                or not admission.config.enabled or not admission.config.persist_reviews
                or admission_policy_fingerprint(admission.config) != state._policy
                or admission._key_sha256 != hashlib.sha256(state.scope_key).hexdigest()):
            raise ValueError('Invalid IP review generation configuration.') from None
        self.admission, self.state = admission, state
        self._lock = threading.Lock()
        self._available, self._prepared, self._retried = True, 0, 0

    def _health(self, available, *, prepared=False, retried=False):
        with self._lock:
            self._available = available
            self._prepared = min(2**63 - 1, self._prepared + int(prepared))
            self._retried = min(2**63 - 1, self._retried + int(retried))

    def _proof(self, scope):
        if type(scope) is not tuple or len(scope) != 2:
            raise ValueError
        return self.state.release_generation(scope[1], scope[0])

    def prepare_scope(self, scope):
        """Initial request stage only: no engine, audit or authority lease."""
        try:
            proof = self._proof(scope)
            generation = self.admission.prepare_generation(scope, proof)
            if type(generation) is not int or not 0 <= generation <= 2**63 - 1:
                raise ValueError
        except Exception:
            self._health(False)
            raise IPReviewGenerationUnavailable() from None
        self._health(True, prepared=True)
        return generation

    def check_ticket(self, ticket):
        """Pure final guard. A prior-generation request must be resubmitted."""
        try:
            scope = self.admission.ticket_scope(ticket)
            self.admission.check_generation(ticket, self._proof(scope))
        except IPAdmissionHeld:
            self._health(True, retried=True)
            raise
        except Exception:
            self._health(False)
            raise IPReviewGenerationUnavailable() from None
        self._health(True)

    def status(self):
        with self._lock:
            return {'enabled':True, 'available':self._available,
                    'scopes_prepared':self._prepared, 'old_generation_refusals':self._retried,
                    'callbacks_in_final_check':False, 'authority_restored':False,
                    'quota_reset':False, 'already_received_bytes_recovered':False}
