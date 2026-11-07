"""Committed exact-scope holds at registered shared-SQLite HTTP boundaries.

This reader does not aggregate worker attempts, import RAM histories or cancel
already started I/O. Registered handlers also query inside the existing final
audit write lease, ordering release against committed review publications.
"""
from dataclasses import asdict
import hashlib
import threading

from .ip_admission import (IPAdmission, IPAdmissionHeld, IPReviewEvidence,
                           IPReviewCheckpoint, admission_policy_fingerprint)
from .ip_review_state import IPReviewState, IPReviewStateUnavailable


class IPSharedReviewUnavailable(IPReviewStateUnavailable):
    def __init__(self):
        RuntimeError.__init__(self, 'Shared IP review is unavailable.')


def validate_shared_review(enabled, config):
    if type(enabled) is not bool or (enabled and (not config.enabled or not config.persist_reviews)):
        raise ValueError('Shared IP review requires persistent admission.') from None
    return enabled


class IPSharedReview:
    def __init__(self, admission, state):
        if (type(admission) is not IPAdmission or type(state) is not IPReviewState
                or not admission.config.enabled or not admission.config.persist_reviews
                or admission_policy_fingerprint(admission.config) != state._policy
                or admission._key_sha256 != hashlib.sha256(state.scope_key).hexdigest()):
            raise ValueError('Invalid shared IP review configuration.') from None
        self.admission, self.state = admission, state
        self._lock = threading.Lock()
        self._available, self._checks, self._held = True, 0, 0

    def _health(self, available, *, checked=False, held=False):
        with self._lock:
            self._available = available
            self._checks = min(2**63 - 1, self._checks + int(checked))
            self._held = min(2**63 - 1, self._held + int(held))

    def _evidence(self, evidence):
        if type(evidence) is not IPReviewEvidence:
            raise ValueError
        evidence = IPReviewEvidence(**asdict(evidence))
        if (evidence.window_seconds != self.admission.config.window_seconds
                or evidence.review_seconds != self.admission.config.review_seconds):
            raise ValueError
        return evidence

    def check_scope(self, scope):
        try:
            if type(scope) is not tuple or len(scope) != 2:
                raise ValueError
            ip, reference = scope
            row = self.state.active_review(reference, ip)
            if row is None:
                self._health(True, checked=True)
                return None
            if type(row) is not tuple or len(row) != 2 or type(row[1]) is not IPReviewCheckpoint:
                raise ValueError
            evidence, checkpoint = self._evidence(row[0]), IPReviewCheckpoint(**asdict(row[1]))
            if (evidence.ip != ip or evidence.scope_ref != reference
                    or checkpoint.ip != ip or checkpoint.scope_ref != reference
                    or checkpoint.review_ref != evidence.review_ref
                    or checkpoint.scope_key_sha256 != self.admission._key_sha256
                    or checkpoint.policy_fingerprint != self.state._policy):
                raise ValueError
        except Exception:
            self._health(False)
            raise IPSharedReviewUnavailable() from None
        self._health(True, checked=True, held=True)
        raise IPAdmissionHeld(evidence.code, evidence=evidence, checkpoint=checkpoint) from None

    def observe_released(self, evidence):
        """Classify a stale held response without changing any local history."""
        try:
            evidence = self._evidence(evidence)
            rows = self.state.released_reviews((evidence,))
            if type(rows) is not tuple or len(rows) > 1:
                raise ValueError
            if not rows:
                self._health(True)
                return None
            row = rows[0]
            expected = {'evidence','checkpoint_event_id','through_checkpoint_event_id',
                        'release_event_id','scope_key_sha256','policy_fingerprint'}
            if type(row) is not dict or set(row) != expected or self._evidence(row['evidence']) != evidence:
                raise ValueError
            identifiers = tuple(row[name] for name in
                ('checkpoint_event_id','through_checkpoint_event_id','release_event_id'))
            if (any(type(value) is not int or not 0 < value <= 2**63 - 1 for value in identifiers)
                    or not identifiers[0] <= identifiers[1] < identifiers[2]
                    or row['scope_key_sha256'] != self.admission._key_sha256
                    or row['policy_fingerprint'] != self.state._policy):
                raise ValueError
        except Exception:
            self._health(False)
            raise IPSharedReviewUnavailable() from None
        self._health(True)
        return dict(row)

    def status(self):
        with self._lock:
            return {'enabled':True, 'available':self._available, 'scope_checks':self._checks,
                    'held_checks':self._held, 'same_local_database_only':True,
                    'cross_worker_attempt_aggregation':False, 'inflight_cancellation':False}
