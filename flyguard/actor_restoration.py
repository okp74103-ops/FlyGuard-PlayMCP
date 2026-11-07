"""Current-operator authentication over the engine's two-phase actor recovery.

This host API is local-only. It preserves the engine's committed review/epoch
reset before native restoration, and never exposes a restoration capability.
"""
from __future__ import annotations

import hashlib

from .containment_response import (AuthenticatedContainmentResponse,
    ContainmentResponseDenied, ContainmentResponseUnavailable, _digest)
from .durable_authority import (DurableCancellableAuthority,
    ContainmentResponseAdmissionDenied)
from .engine import GuardEngine
from .models import Operation
from .sessions import SessionDenied, sanitize_review_note


RESTORATION_PHASE = 'authenticated_actor_restoration'
_FLAGS = frozenset(('begin_attempted', 'begin_committed', 'complete_attempted',
                    'complete_committed', 'closed'))
_REASONS = {'unknown_actor': 'Actor is not registered in this tenant',
    'invalid_restoration': 'Restoration ticket is invalid or no longer current',
    'stale_restoration': 'Actor state changed after the independent review'}


class AuthenticatedActorRestoration:
    """Bind actual operator admission to one engine and its durable authority.

    Configured administrators are global host administrators. Native restoration
    requires fresh authentication; old sessions, tasks, permits and quota are not
    restored. Existing control intents and IP holds require their own review.
    """

    def __init__(self, engine, *, operator_max_age_seconds=None):
        helper = None
        try:
            if (type(engine) is not GuardEngine
                    or type(engine.authority) is not DurableCancellableAuthority
                    or engine.lock._is_owned()
                    or engine.authority._registry.response_hook is not None):
                raise ValueError
            helper = AuthenticatedContainmentResponse(engine.audit, engine.authority,
                operator_max_age_seconds=operator_max_age_seconds)
            self._engine, self._audit = engine, engine.audit
            self._authority, self._registry = engine.authority, engine.authority._registry
            self._engine_lock = engine.lock
            self._helper = helper
        except Exception:
            if helper is not None:
                helper.close()
            raise ValueError('Invalid authenticated actor restoration configuration.') from None

    def __repr__(self):
        return 'AuthenticatedActorRestoration(<bound-local-engine>)'

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError('Restoration controllers cannot be serialized') from None

    def __copy__(self):
        raise TypeError('Restoration controllers cannot be copied') from None

    def __deepcopy__(self, _memo):
        raise TypeError('Restoration controllers cannot be copied') from None

    def _check(self):
        self._helper._check()
        if (type(self._engine) is not GuardEngine
                or self._engine.authority is not self._authority
                or self._engine.audit is not self._audit
                or self._engine.lock is not self._engine_lock
                or self._registry.response_hook is not None):
            raise ContainmentResponseUnavailable() from None

    @staticmethod
    def _status(scope):
        values = ({name: False for name in _FLAGS} if scope is None else scope.status())
        if (type(values) is not dict or set(values) != _FLAGS
                or any(type(value) is not bool for value in values.values())):
            raise ContainmentResponseUnavailable() from None
        return values

    def _record(self, status, operator_ref, target_ref, note_hash, scope, applied):
        self._check()
        flags = self._status(scope)
        with self._audit.lock:
            if self._audit.db.in_transaction:
                raise ContainmentResponseUnavailable() from None
            with self._audit.atomic():
                self._audit.verify()
                event_id = self._audit.append({'phase': RESTORATION_PHASE,
                    'status': status, 'operator_ref': operator_ref,
                    'target_ref': target_ref, 'review_note_sha256': note_hash,
                    **self._helper._freshness_record(),
                    **flags, 'native_restoration_applied': applied})
                if type(event_id) is not int or event_id < 1:
                    raise ContainmentResponseUnavailable() from None
        return event_id

    def restore_actor(self, credential, actor, review_note, *, tenant='team-a'):
        try:
            self._check()
            if self._engine_lock._is_owned() or self._engine.available is not True:
                raise ContainmentResponseUnavailable() from None
            identity = self._helper._authorize(credential)
            if type(review_note) is not str:
                raise ValueError('Invalid actor restoration target.') from None
            redacted = review_note.replace(credential, '[redacted-operator-credential]')
            clean = sanitize_review_note(redacted)
            del redacted
        finally:
            del credential, review_note
        try:
            target, clean = self._authority._target('actor', None, actor, tenant, clean)
        except Exception:
            raise ValueError('Invalid actor restoration target.') from None
        operator_ref = 'copa_' + _digest([self._helper._plane_ref, identity.tenant,
                                         identity.actor, identity.session])
        target_ref = 'cart_' + _digest([self._helper._plane_ref, target])
        note_hash = hashlib.sha256(clean.encode('utf-8')).hexdigest()
        operation = Operation(identity.actor, identity.session, identity.role,
            identity.tenant, 'authenticated-actor-restoration', identity.tenant,
            'internal', action='read', destination='operator-control',
            step_up=identity.step_up, process='authenticated-actor-restoration')

        def current_operator():
            self._check()
            try:
                live = self._registry.authorize_operation(operation)
                self._helper._check_current_operator(live)
            except (SessionDenied, ContainmentResponseDenied):
                return False
            return True

        scope = None
        with self._engine_lock:
            self._check()
            self._helper._caller_check()
            if self._engine.available is not True:
                raise ContainmentResponseUnavailable() from None
            try:
                self._record('accepted', operator_ref, target_ref, note_hash, None, None)
            except Exception:
                raise ContainmentResponseUnavailable() from None
            try:
                with self._authority._restoration_admission(target['actor'], identity.actor,
                        tenant=target['tenant'], admission_check=current_operator) as scope:
                    # Keep the original committed review, epoch reset, native
                    # completion and RAM update. Each native phase rechecks
                    # the current operator within its own Registry writer.
                    result = self._engine.restore_actor(target['actor'], identity.actor,
                        clean, tenant=target['tenant'])
                flags = self._status(scope)
                if (type(result) is not dict or result.get('local_applied') is not True
                        or result.get('new_authentication_required') is not True
                        or result.get('guard_completion_recorded') is not True
                        or not all(flags.values())):
                    raise ContainmentResponseUnavailable() from None
                self._check()
            except ContainmentResponseAdmissionDenied:
                try:
                    self._record('denied', operator_ref, target_ref, note_hash, scope, False)
                except Exception:
                    raise ContainmentResponseUnavailable() from None
                raise ContainmentResponseDenied() from None
            except SessionDenied as error:
                code = error.code
                if type(error) is not SessionDenied or code not in _REASONS:
                    raise ContainmentResponseUnavailable() from None
                try:
                    self._record('rejected', operator_ref, target_ref, note_hash, scope, False)
                except Exception:
                    raise ContainmentResponseUnavailable() from None
                raise SessionDenied(code, _REASONS[code]) from None
            except (ValueError, PermissionError) as error:
                # These are the bounded native-domain refusals preserved by
                # the scoped bridge only after a clean rollback. Callback and
                # storage exceptions become AuthorityUnavailable there.
                refusal = PermissionError if isinstance(error, PermissionError) else ValueError
                try:
                    self._record('rejected', operator_ref, target_ref, note_hash, scope, False)
                except Exception:
                    raise ContainmentResponseUnavailable() from None
                raise refusal('Actor restoration was refused.') from None
            except Exception:
                # Native restoration or the engine review may already have
                # committed. Unknown does not mean unapplied or refunded.
                try:
                    self._record('unavailable', operator_ref, target_ref, note_hash, scope, None)
                except Exception:
                    pass
                raise ContainmentResponseUnavailable() from None
            try:
                event_id = self._record('completed', operator_ref, target_ref, note_hash, scope, True)
            except Exception:
                raise ContainmentResponseUnavailable() from None
            return {**result, 'operator_authorized': True, 'operator_ref': operator_ref,
                    'management_event_id': event_id}

    def close(self):
        return self._helper.close()
