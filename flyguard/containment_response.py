"""Authenticated host commands over one existing durable containment authority.

Construct during service startup. The committed identity reader admits a
command without waiting for an in-flight delivery's Registry writer lease.
It is an initial hint, never mutation authority: the same native mutation
transaction must recheck the current operator. This is no public HTTP/SSO API.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import threading

from .audit import AuditLog
from .durable_authority import (DurableCancellableAuthority,
                               ContainmentResponseAdmissionDenied)
from .ip_identity_preflight import IPIdentityPreflight
from .models import Operation
from .operator_freshness import OperatorFreshnessPolicy, OperatorFreshnessDenied
from .sessions import (SessionDenied, SessionIdentity, SessionRegistry,
                       sanitize_review_note)


PHASE = 'authenticated_containment_response'
REVIEW_PHASE = 'authenticated_containment_review'
_RECEIPT = frozenset(('intent_revision', 'cancellation_matched',
                      'cancellation_signalled'))
_TARGET_REASONS = {'unknown_session': 'Session is not registered',
                   'identity_mismatch': 'Response target does not match the registered session',
                   'unknown_actor': 'Actor is not registered in this tenant'}


class ContainmentResponseDenied(PermissionError):
    def __init__(self):
        super().__init__('An authenticated containment operator is required.')


class ContainmentResponseUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('Containment response is unavailable; inspect recorded state before retrying.')


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                    separators=(',', ':')).encode('ascii')).hexdigest()


class AuthenticatedContainmentResponse:
    """Current local operator bearer admission plus native-transaction recheck.

    Configured administrator IDs are global host administrators, not tenant
    delegation. Initial admission can cancel matching old work before a later
    operator revocation rejects the native change. Cancellation is irreversible;
    confirmed rejection permits fresh work, not revival of those old requests.
    Audit, Registry and control commits are not one atomic transaction.
    """

    def __init__(self, audit, authority, *, operator_max_age_seconds=None):
        reader = None
        try:
            freshness = OperatorFreshnessPolicy(operator_max_age_seconds)
            if (type(audit) is not AuditLog or audit.path == ':memory:'
                    or type(authority) is not DurableCancellableAuthority
                    or type(authority._registry) is not SessionRegistry
                    or authority._registry.persistent is not True
                    or audit.lock._is_owned()):
                raise ValueError
            authority._bound()
            registry = authority._registry
            audit_path = os.path.normcase(str(Path(audit.path).resolve()))
            audit_hash = hashlib.sha256(audit_path.encode('utf-8')).hexdigest()
            if audit_hash in (registry._path_sha256, authority._binding['path_sha256']):
                raise ValueError
            with audit.lock:
                if audit.db.in_transaction:
                    raise ValueError
                audit.verify()
            reader = IPIdentityPreflight(registry)
            self._audit, self._authority, self._registry = audit, authority, registry
            self._audit_db, self._audit_path = audit.db, audit.path
            self._binding = json.loads(json.dumps(authority._binding))
            self._registry_binding = json.loads(json.dumps(registry._containment_binding))
            self._pin = registry._containment_pin
            self._plane_ref = _digest(self._binding)
            self._preflight = reader
            self._freshness_policy = freshness
            self._configured_freshness_policy = freshness
            self._freshness_limit = freshness.max_age_seconds
            self._freshness_floor = 0.0
            self._lock = threading.Lock()
            self._closed = False
        except Exception:
            if reader is not None:
                reader.close()
            raise ValueError('Invalid authenticated containment response configuration.') from None

    def __repr__(self):
        return 'AuthenticatedContainmentResponse(<bound-local-authority>)'

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError('Containment response controllers cannot be serialized') from None

    def __copy__(self):
        raise TypeError('Containment response controllers cannot be copied') from None

    def __deepcopy__(self, _memo):
        raise TypeError('Containment response controllers cannot be copied') from None

    def _check(self):
        with self._lock:
            closed = self._closed
        if (closed or type(self._freshness_policy) is not OperatorFreshnessPolicy
                or self._freshness_policy is not self._configured_freshness_policy
                or type(self._freshness_policy.max_age_seconds) is not type(self._freshness_limit)
                or self._freshness_policy.max_age_seconds != self._freshness_limit
                or type(self._authority) is not DurableCancellableAuthority
                or self._authority._registry is not self._registry
                or self._authority._closed is not False
                or self._authority._binding != self._binding
                or type(self._registry) is not SessionRegistry
                or self._registry._closed is not False
                or self._registry._containment_binding != self._registry_binding
                or self._registry._containment_pin != self._pin
                or type(self._audit) is not AuditLog
                or self._audit.db is not self._audit_db
                or self._audit.path != self._audit_path):
            raise ContainmentResponseUnavailable() from None

    def _caller_check(self):
        self._check()
        if (self._audit.lock._is_owned() or self._registry.lock._is_owned()
                or any(getattr(self._registry._local, key, 0) for key in
                       ('transaction_depth', 'release_depth', 'read_depth'))):
            raise ContainmentResponseUnavailable() from None
        # Do not wait on an active delivery's Audit writer before accepting a
        # control intent. An unleased caller transaction is instead refused.
        if self._audit.lock.acquire(blocking=False):
            try:
                if self._audit.db.in_transaction:
                    raise ContainmentResponseUnavailable() from None
            finally:
                self._audit.lock.release()

        # A raw caller Registry transaction has no release-depth marker.
        # Refuse it before publishing an intent; native BEGIN cleanup must
        # never roll back caller-owned work. Another thread's writer lease
        # remains nonblocking here so control cancellation can reach it.
        if self._registry.lock.acquire(blocking=False):
            try:
                if self._registry.db.in_transaction:
                    raise ContainmentResponseUnavailable() from None
            finally:
                self._registry.lock.release()

    def _check_operator(self, identity):
        if (type(identity) is not SessionIdentity
                or identity.actor not in self._registry.administrators
                or identity.role != 'operator' or identity.step_up is not True):
            raise ContainmentResponseDenied() from None

    def _freshness_record(self):
        return ({} if self._freshness_limit is None else
                {'operator_max_age_seconds': self._freshness_limit})

    def _check_freshness(self, identity, *, current=False):
        if self._freshness_limit is None:
            return
        try:
            # Resolve itself calls the host clock outside its lock. Acquire
            # this lock only afterwards: a newer validated floor is safe and
            # can only make the configured age check more conservative.
            with self._preflight._lock:
                if self._preflight._closed:
                    raise ContainmentResponseUnavailable()
                floors = [self._preflight._clock_floor]
            if current:
                registry = self._registry
                if (not registry.lock._is_owned()
                        or getattr(registry._local, 'transaction_depth', 0) < 1
                        or getattr(registry._local, 'read_depth', 0)
                        or registry.db.in_transaction is not True):
                    raise ContainmentResponseUnavailable()
                # authorize_operation has already sampled the trusted clock
                # and advanced this writer's floor. Do not call a host clock
                # again or substitute a client-provided timestamp.
                with closing(registry.db.execute(
                        "SELECT value FROM authority_meta WHERE key='clock_floor' LIMIT 2")) as cursor:
                    rows = cursor.fetchall()
                if len(rows) != 1:
                    raise ContainmentResponseUnavailable()
                floors.append(rows[0][0])
            if any(type(value) not in (int, float) or value < 0
                   or not math.isfinite(value) for value in floors):
                raise ContainmentResponseUnavailable()
            # A native writer can observe a later valid server time and then
            # roll back on denial. Keep that observation in this controller
            # even when neither the writer floor nor its RO reader advances.
            # This is a RAM floor, not a cross-worker or restart anchor.
            with self._lock:
                previous = self._freshness_floor
                if (self._closed or type(previous) not in (int, float)
                        or previous < 0 or not math.isfinite(previous)):
                    raise ContainmentResponseUnavailable()
                effective = max(*floors, previous)
                self._freshness_floor = effective
            self._freshness_policy.check(identity, effective)
        except OperatorFreshnessDenied:
            raise ContainmentResponseDenied() from None
        except Exception:
            raise ContainmentResponseUnavailable() from None

    def _check_current_operator(self, identity):
        self._check_operator(identity)
        self._check_freshness(identity, current=True)

    def _authorize(self, credential):
        try:
            self._caller_check()
            if type(credential) is not str or not 0 < len(credential) <= 2048:
                raise ContainmentResponseDenied()
            identity = self._preflight.resolve(credential)
            self._check_operator(identity)
            self._check_freshness(identity)
            return identity
        except (ContainmentResponseDenied, ContainmentResponseUnavailable):
            raise
        except Exception:
            raise ContainmentResponseUnavailable() from None
        finally:
            del credential

    def _record(self, status, operator_ref, target_ref, kind, receipt, applied):
        self._check()
        body = {'phase': PHASE, 'status': status, 'operator_ref': operator_ref,
                'target_ref': target_ref, 'kind': kind,
                **self._freshness_record(),
                'intent_revision': receipt.get('intent_revision'),
                'cancellation_matched': receipt.get('cancellation_matched'),
                'cancellation_signalled': receipt.get('cancellation_signalled'),
                'local_applied': applied}
        with self._audit.lock:
            if self._audit.db.in_transaction:
                raise ContainmentResponseUnavailable() from None
            with self._audit.atomic():
                self._audit.verify()
                event_id = self._audit.append(body)
        if type(event_id) is not int or event_id < 1:
            raise ContainmentResponseUnavailable() from None
        return event_id

    def _respond(self, credential, kind, session, actor, tenant, reason):
        # No bearer or unsanitized review text remains in a retained outcome
        # frame. Only the resolved identity and redacted reason reach hooks.
        try:
            identity = self._authorize(credential)
            if type(reason) is not str:
                raise ValueError('Invalid containment response target.') from None
            redacted = reason.replace(credential, '[redacted-operator-credential]')
            clean = sanitize_review_note(redacted)
            del redacted
        finally:
            del credential, reason
        try:
            target, clean = self._authority._target(kind, session, actor, tenant, clean)
        except Exception:
            raise ValueError('Invalid containment response target.') from None
        operator_ref = 'copa_' + _digest([self._plane_ref, identity.tenant,
                                         identity.actor, identity.session])
        target_ref = 'cotg_' + _digest([self._plane_ref, target])
        operation = Operation(identity.actor, identity.session, identity.role,
            identity.tenant, 'authenticated-containment-response', identity.tenant,
            'internal', action='read', destination='operator-control',
            step_up=identity.step_up, process='authenticated-containment-response')
        receipt = {}

        def accepted(current):
            if (type(current) is not dict or set(current) != _RECEIPT
                    or any(type(current[name]) is not int or current[name] < 0
                           for name in _RECEIPT)
                    or current['intent_revision'] < 1):
                raise ContainmentResponseUnavailable() from None
            receipt.update(current)
            self._record('accepted', operator_ref, target_ref, kind, receipt, None)
            return True

        def current_operator():
            self._check()
            try:
                live = self._registry.authorize_operation(operation)
                self._check_current_operator(live)
            except (SessionDenied, ContainmentResponseDenied):
                return False
            return True

        try:
            result = self._authority._mutate(target, clean,
                on_intent=accepted, admission_check=current_operator)
        except ContainmentResponseAdmissionDenied:
            try:
                self._record('denied', operator_ref, target_ref, kind, receipt, False)
            except Exception:
                raise ContainmentResponseUnavailable() from None
            raise ContainmentResponseDenied() from None
        except SessionDenied as error:
            code = error.code
            if code not in _TARGET_REASONS:
                raise ContainmentResponseUnavailable() from None
            try:
                self._record('rejected', operator_ref, target_ref, kind, receipt, False)
            except Exception:
                raise ContainmentResponseUnavailable() from None
            raise SessionDenied(code, _TARGET_REASONS[code]) from None
        except Exception:
            # Failure may follow a native/control commit. Never claim unapplied.
            try:
                self._record('unavailable', operator_ref, target_ref, kind, receipt, None)
            except Exception:
                pass
            raise ContainmentResponseUnavailable() from None
        try:
            event_id = self._record('completed', operator_ref, target_ref, kind,
                                    receipt, True)
        except Exception:
            raise ContainmentResponseUnavailable() from None
        return {**result, 'operator_authorized': True, 'operator_ref': operator_ref,
                'management_event_id': event_id}

    def revoke_session(self, credential, session, reason, *, actor=None, tenant=None):
        try:
            return self._respond(credential, 'session', session, actor, tenant, reason)
        finally:
            del credential, reason

    def quarantine_actor(self, credential, actor, reason, *, tenant='team-a'):
        try:
            return self._respond(credential, 'actor', None, actor, tenant, reason)
        finally:
            del credential, reason

    def _review(self, credential, kind, session, actor, tenant, review_note):
        # Resolving an old control intent is not restoration. The native
        # authority must already deny or reject this exact target, and remains
        # so after the control rows are resolved.
        try:
            identity = self._authorize(credential)
            if type(review_note) is not str:
                raise ValueError('Invalid containment review target.') from None
            redacted = review_note.replace(credential, '[redacted-operator-credential]')
            clean = sanitize_review_note(redacted)
            del redacted
        finally:
            del credential, review_note
        try:
            target, clean = self._authority._target(kind, session, actor, tenant, clean)
        except Exception:
            raise ValueError('Invalid containment review target.') from None
        operator_ref = 'copa_' + _digest([self._plane_ref, identity.tenant,
                                         identity.actor, identity.session])
        target_ref = 'cotg_' + _digest([self._plane_ref, target])
        operation = Operation(identity.actor, identity.session, identity.role,
            identity.tenant, 'authenticated-containment-review', identity.tenant,
            'internal', action='read', destination='operator-control',
            step_up=identity.step_up, process='authenticated-containment-review')

        def current_operator():
            self._check()
            try:
                live = self._registry.authorize_operation(operation)
                self._check_current_operator(live)
            except (SessionDenied, ContainmentResponseDenied):
                return False
            return True

        try:
            # Follow the data plane's Audit -> Registry order. The short
            # control reconciliation commits inside the native confirmation
            # lease; its cutoff cannot clear a newer accepted intent. No
            # intent, cancellation, permission or quota is created here.
            with self._audit.lock:
                self._check()
                if self._audit.db.in_transaction:
                    raise ContainmentResponseUnavailable() from None
                with self._audit.atomic():
                    self._audit.verify()
                    result = self._authority._reconcile(target, identity.actor,
                        clean, admission_check=current_operator)
                    if (type(result) is not dict
                            or set(result) != {'resolved', 'up_to_revision'}
                            or any(type(value) is not int or value < 0
                                   for value in result.values())):
                        raise ContainmentResponseUnavailable() from None
                    self._check()
                    event_id = self._audit.append({'phase': REVIEW_PHASE,
                        'status': 'reviewed', 'operator_ref': operator_ref,
                        'target_ref': target_ref, 'kind': kind, **result,
                        **self._freshness_record(),
                        'review_note_sha256': hashlib.sha256(clean.encode('utf-8')).hexdigest(),
                        'native_authority_restored': False})
                    if type(event_id) is not int or event_id < 1:
                        raise ContainmentResponseUnavailable() from None
            self._check()
        except ContainmentResponseAdmissionDenied:
            raise ContainmentResponseDenied() from None
        except Exception:
            # Control clearing may have committed before the Registry or
            # management Audit COMMIT fails. Inspect current state; never
            # describe this uncertain result as an unapplied review.
            raise ContainmentResponseUnavailable() from None
        return {**result, 'operator_authorized': True, 'operator_ref': operator_ref,
                'management_event_id': event_id, 'native_authority_restored': False}

    def reconcile_session(self, credential, session, review_note, *, actor=None, tenant=None):
        try:
            return self._review(credential, 'session', session, actor, tenant, review_note)
        finally:
            del credential, review_note

    def reconcile_actor(self, credential, actor, review_note, *, tenant='team-a'):
        try:
            return self._review(credential, 'actor', None, actor, tenant, review_note)
        finally:
            del credential, review_note

    def close(self):
        with self._lock:
            self._closed = True
        self._preflight.close()
        return True
