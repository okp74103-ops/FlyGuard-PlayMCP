"""Opt-in committed release synchronization for one registered admission gate.

This host API does not propagate new remote holds, fence other workers, restore
authority or revive cancelled requests. Operator writes retain the existing
authentication and audit leases; those writes can wait behind ongoing I/O.
"""
import hashlib
import threading

from .ip_admission import IPAdmission, admission_policy_fingerprint
from .ip_review_recovery import IPReviewRecovery
from .ip_review_state import IPReviewState, IPReviewStateUnavailable


class IPReviewLiveReleaseUnavailable(IPReviewStateUnavailable):
    def __init__(self):
        RuntimeError.__init__(self,
            'Live review synchronization is unavailable; inspect the recorded outcome before retrying.')


def validate_live_release(enabled, config):
    """Validate wiring separately, preserving the persisted policy fingerprint."""
    if type(enabled) is not bool or (enabled and (not config.enabled or not config.persist_reviews)):
        raise ValueError('Live IP review release requires persistent admission.') from None
    return enabled


class IPReviewLiveRelease:
    def __init__(self, admission, state, *, authority=None):
        if (type(admission) is not IPAdmission or type(state) is not IPReviewState
                or not admission.config.enabled or not admission.config.persist_reviews
                or admission_policy_fingerprint(admission.config) != state._policy
                or admission._key_sha256 != hashlib.sha256(state.scope_key).hexdigest()):
            raise ValueError('Invalid live IP review release configuration.') from None
        self.admission, self.state = admission, state
        # A manager for another registry is not this gate's operator authority.
        # An unbound coordinator may read releases, but cannot approve writes.
        self._authority = authority
        self._lock = threading.Lock()
        self._available, self._synchronizations, self._applied = True, 0, 0

    def _lookup(self, candidates):
        # Never observe the caller's uncommitted engine/control writes.
        try:
            rows = self.state.released_reviews(candidates)
            applied = self.admission.reconcile_releases(rows)
            if type(applied) is not int or not 0 <= applied <= len(rows):
                raise ValueError
        except Exception:
            with self._lock:
                self._available = False
            raise IPReviewLiveReleaseUnavailable() from None
        with self._lock:
            self._available = True
            self._synchronizations = min(2**63 - 1, self._synchronizations + 1)
            self._applied = min(2**63 - 1, self._applied + applied)
        return rows, applied

    def synchronize(self):
        try:
            candidates = self.admission.release_candidates()
        except Exception:
            with self._lock:
                self._available = False
            raise IPReviewLiveReleaseUnavailable() from None
        return self._lookup(candidates)[1]

    def observe_released(self, evidence):
        """Identify an old cancelled request; never reissue or authorize it."""
        rows, _applied = self._lookup((evidence,))
        if len(rows) > 1:
            raise IPReviewLiveReleaseUnavailable() from None
        return rows[0] if rows else None

    def release(self, manager, credential, **review):
        """Authenticate, commit an exact-scope release, then synchronize RAM.

        Synchronization can fail after a committed write. Inspect that outcome
        and synchronize again; do not blindly replay the old CAS.
        """
        if (type(manager) is not IPReviewRecovery or manager.audit is not self.state.audit
                or self._authority is None or manager.authority is not self._authority
                or admission_policy_fingerprint(manager.config) != self.state._policy):
            raise ValueError('Live IP review requires its bound recovery manager.') from None
        result = manager.release(credential, **review)
        applied = self.synchronize()
        return {**result, 'runtime_synchronized':True, 'in_memory_released_scopes':applied}

    def status(self):
        with self._lock:
            return {'enabled':True, 'available':self._available,
                    'synchronizations':self._synchronizations, 'released_scopes':self._applied,
                    'single_gate_only':True, 'remote_hold_propagation':False,
                    'cancelled_requests_revived':False}
