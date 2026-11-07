"""Authenticated host-only reconciliation of exact unfinished IP charges.

The serving adapter pins its real local authority in IPSharedAttempts. A review
closes one logical reservation and fences its future pre-emission use; it never
certifies zero delivery, restores authority, refunds attempts, releases an IP
review checkpoint, or promises cancellation of I/O already holding the writer.
There is no public management HTTP endpoint.
"""
from .ip_active_attempts import IPActiveReconciliationRejected
from .ip_review_recovery import (
    IPReviewRecovery, IPReviewRecoveryDenied, IPReviewRecoveryUnavailable,
    IPReviewRecoveryRejected,
)
from .ip_shared_attempts import IPSharedAttempts
from .sessions import SessionRegistry


class IPActiveRecoveryDenied(PermissionError):
    def __init__(self):
        super().__init__('An authenticated active recovery operator is required.')


class IPActiveRecoveryUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('Active recovery is unavailable; inspect the recorded outcome before retrying.')


class IPActiveRecovery:
    def __init__(self, attempts, authority):
        if (type(attempts) is not IPSharedAttempts or attempts.track_active is not True
                or type(authority) is not SessionRegistry or not authority.persistent
                or attempts.recovery_authority is not authority):
            raise ValueError('Active recovery requires its serving persistent authority.') from None
        self._attempts, self._authority, self._audit = attempts, authority, attempts.audit
        # Reuse the existing current operator/step-up/allowlist checks and
        # audit -> authority lock order, retaining authority through COMMIT.
        self._manager = IPReviewRecovery(attempts.audit, authority, attempts.config,
                                         wall_clock=attempts._clock)

    @property
    def attempts(self):
        return self._attempts

    @property
    def authority(self):
        return self._authority

    @property
    def audit(self):
        return self._audit

    def _bound(self):
        if (type(self.attempts) is not IPSharedAttempts or self.attempts.track_active is not True
                or self.attempts.audit is not self.audit
                or self.attempts.recovery_authority is not self.authority
                or self._manager.audit is not self.audit
                or self._manager.authority is not self.authority
                or self._manager.config != self.attempts.config):
            raise IPActiveRecoveryUnavailable() from None

    def _execute(self, credential, apply):
        self._bound()
        def action(state, identity):
            self._bound()
            try:
                return apply(state, identity)
            except IPActiveReconciliationRejected:
                # Preserve the existing manager's rollback and fixed rejection
                # path; an invalid review is not an uncertain committed write.
                raise IPReviewRecoveryRejected() from None
        try:
            return self._manager._execute(credential, action)
        except IPReviewRecoveryDenied:
            raise IPActiveRecoveryDenied() from None
        except IPReviewRecoveryRejected:
            raise IPActiveReconciliationRejected() from None
        except IPReviewRecoveryUnavailable:
            raise IPActiveRecoveryUnavailable() from None
        except Exception:
            raise IPActiveRecoveryUnavailable() from None

    def inspect(self, credential, *, limit=50, before_register_event_id=None):
        return self._execute(credential, lambda _state, _identity:
            self.attempts._inspect_active_in_transaction(
                limit=limit, before_register_event_id=before_register_event_id))

    def reconcile(self, credential, *, register_event_id, expected_register_digest,
                  expected_tip_event_id, expected_tip_digest, review_note):
        def apply(state, identity):
            operator_ref, note = IPReviewRecovery._operator_review(
                state, identity, credential, review_note)
            return self.attempts._reconcile_active_in_transaction(
                register_event_id=register_event_id,
                expected_register_digest=expected_register_digest,
                expected_tip_event_id=expected_tip_event_id,
                expected_tip_digest=expected_tip_digest,
                operator_ref=operator_ref, review_note=note)
        return self._execute(credential, apply)
