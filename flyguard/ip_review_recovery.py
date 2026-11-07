"""Authenticated offline recovery into a fresh, conservative review hold.

Stop the registered gate before using this host API directly. Its release can
also be invoked through the explicitly enabled, bound IPReviewLiveRelease
coordinator; incomplete-intent recovery remains offline. It adds no public HTTP
management route and does not release authority, budgets, or old I/O. The local
SessionRegistry allowlist must come from the trusted operator configuration.
"""
from contextlib import ExitStack
import hashlib
import hmac
import json
import time

from .audit import AuditLog
from .ip_admission import validate_admission_config
from .ip_review_state import (IPReviewState, IPReviewRecoveryRejected,
                              IPReviewStateUnavailable)
from .models import Operation
from .sessions import (SessionRegistry, SessionDenied, sanitize_review_note)


class IPReviewRecoveryDenied(PermissionError):
    def __init__(self):
        super().__init__('An authenticated recovery operator is required.')


class IPReviewRecoveryUnavailable(RuntimeError):
    def __init__(self):
        # In particular, a failed final authority COMMIT cannot undo an
        # already committed audit write. Never tell callers it was unapplied.
        super().__init__('Recovery is unavailable; inspect the recorded outcome before retrying.')


class IPReviewRecovery:
    def __init__(self, audit, authority, config, *, wall_clock=time.time):
        config = validate_admission_config(config)
        if (not isinstance(audit, AuditLog) or type(authority) is not SessionRegistry
                or not config.enabled or not config.persist_reviews or not callable(wall_clock)):
            raise ValueError('Invalid IP review recovery configuration.') from None
        self.audit, self.authority, self.config = audit, authority, config
        self._wall_clock = wall_clock

    def _check_operator(self, identity):
        if (identity is None or identity.actor not in self.authority.administrators
                or identity.role != 'operator' or identity.step_up is not True):
            raise IPReviewRecoveryDenied() from None

    def _execute(self, credential, action):
        try:
            if type(credential) is not str or not 0 < len(credential) <= 2048:
                raise IPReviewRecoveryDenied()
            identity = self.authority.resolve(credential)
            self._check_operator(identity)
            operation = Operation(identity.actor, identity.session, identity.role,
                identity.tenant, 'flyguard-ip-review-recovery', identity.tenant,
                'internal', action='read', destination='operator-control',
                step_up=identity.step_up, process='offline-ip-review-recovery')
            # Match the engine's audit -> session lock order. Enter the live
            # authority guard only after BEGIN, but retain it past audit COMMIT.
            # No authority issue/response/restore method runs inside this lease.
            with self.audit.lock:
                if self.audit.db.in_transaction:
                    raise IPReviewStateUnavailable()
                with ExitStack() as leases:
                    with self.audit.atomic():
                        live = leases.enter_context(self.authority.release_guard(operation))
                        self._check_operator(live)
                        state = IPReviewState._from_recovery_transaction(
                            self.audit, self.config, wall_clock=self._wall_clock)
                        result = action(state, live)
            # Neither administrative success nor event IDs escape before both
            # the audit COMMIT and final authority guard have completed.
            return result
        except (IPReviewRecoveryDenied, IPReviewRecoveryRejected):
            raise
        except SessionDenied:
            raise IPReviewRecoveryDenied() from None
        except Exception:
            raise IPReviewRecoveryUnavailable() from None

    def inspect(self, credential, *, limit=50, before_event_id=None):
        return self._execute(credential, lambda state, _identity:
            state._inspect_incomplete_in_transaction(limit=limit, before_event_id=before_event_id))

    @staticmethod
    def _operator_review(state, identity, credential, review_note):
        try:
            note = sanitize_review_note(review_note)
            note = note.replace(credential, '[redacted-operator-credential]')
            note.encode('utf-8')
            if any(ord(char) < 32 or ord(char) == 127 for char in note):
                raise ValueError
        except Exception:
            raise IPReviewRecoveryRejected() from None
        material = json.dumps([identity.tenant, identity.actor, identity.session],
            ensure_ascii=True, separators=(',', ':')).encode('ascii')
        operator_ref = 'ipop_' + hmac.new(state.scope_key,
            b'FlyGuard IP review recovery operator v1\0' + material,
            hashlib.sha256).hexdigest()
        return operator_ref, note

    def recover(self, credential, *, source_intent_event_id, expected_tip_event_id,
                expected_tip_digest, review_note):
        def apply(state, identity):
            operator_ref, note = self._operator_review(state, identity, credential, review_note)
            return state._recover_in_transaction(source_intent_event_id,
                expected_tip_event_id=expected_tip_event_id,
                expected_tip_digest=expected_tip_digest,
                operator_ref=operator_ref, review_note=note)
        return self._execute(credential, apply)

    def release(self, credential, *, scope_ref, through_checkpoint_event_id,
                expected_tip_event_id, expected_tip_digest, review_note):
        """Review and release only the known automatic holds of one scope.

        Gates must be stopped and reconstructed afterwards. Future checkpoints,
        authority denial, charged budgets and old I/O are never released here.
        """
        def apply(state, identity):
            operator_ref, note = self._operator_review(state, identity, credential, review_note)
            return state._release_in_transaction(scope_ref,
                through_checkpoint_event_id=through_checkpoint_event_id,
                expected_tip_event_id=expected_tip_event_id,
                expected_tip_digest=expected_tip_digest,
                operator_ref=operator_ref, review_note=note)
        return self._execute(credential, apply)
