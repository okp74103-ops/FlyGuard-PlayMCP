"""Durable containment intent for explicitly registered local authorities.

The control database is separate from the Registry's delivery lease. Intent is
committed before management waits for that lease; registered HTTP(S) observers
can therefore withhold a response across workers and restarts. This does not
recall received bytes, stop arbitrary host code, or control an external IdP.
Only trusted host code may publish intent or independently review its clearing.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import math
import threading

from .cancellable_authority import CancellableAuthority
from .cancellation import CancellationToken
from .containment_store import ContainmentBlocked, ContainmentStore
from .models import Operation
from .sessions import (AuthorityUnavailable, SessionDenied, SessionRegistry,
                       _RESTORATION_TICKET, _identifier, sanitize_review_note)


_UNAVAILABLE = "Durable containment authority did not authorize this operation"
_CHANGE_FAILED = "Durable containment response could not be confirmed"
_RESTORATION_FAILED = "Durable containment restoration could not be confirmed"
_REASONS = {"unknown_session": "Session is not registered",
            "identity_mismatch": "Response target does not match the registered session",
            "unknown_actor": "Actor is not registered in this tenant"}


class ContainmentResponseAdmissionDenied(PermissionError):
    """A current operator explicitly refused before native target mutation."""

    def __init__(self):
        super().__init__("Containment response admission was denied.")


@dataclass(repr=False)
class _Observer:
    scope: dict
    revision: int
    token: CancellationToken
    cancelled: bool = False


@dataclass(frozen=True, repr=False)
class _RestorationAdmission:
    actor: str
    administrator: str
    tenant: str
    admission_check: object
    phase: str = "ready"
    ticket_sha256: str | None = None
    expected_generation: int | None = None
    begin_attempted: bool = False
    begin_committed: bool = False
    complete_attempted: bool = False
    complete_committed: bool = False
    closed: bool = False

    def status(self):
        return {name: getattr(self, name) for name in ("begin_attempted", "begin_committed",
            "complete_attempted", "complete_committed", "closed")}

    def __repr__(self):
        return "_RestorationAdmission(<scoped-local-authority>)"

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError("Restoration admission scopes cannot be serialized") from None

    def __copy__(self):
        raise TypeError("Restoration admission scopes cannot be copied") from None

    def __deepcopy__(self, _memo):
        raise TypeError("Restoration admission scopes cannot be copied") from None


class DurableCancellableAuthority:
    """Pinned persistent Registry + separate persistent containment plane.

    Polling checks only the control plane, never the Registry's network lease.
    A failed or unresolved accepted intent is cleared only after a trusted
    reviewer confirms a current durable denial or bounded target rejection.
    Closing this facade leaves both caller-owned databases open.
    """

    def __init__(self, registry, store, *, enroll=False, max_active=256,
                 poll_interval_seconds=.05):
        if (type(registry) is not SessionRegistry or not registry.persistent
                or type(store) is not ContainmentStore or not store.persistent):
            raise TypeError("Exact persistent authority and containment stores are required") from None
        valid_interval = False
        try:
            valid_interval = (type(poll_interval_seconds) in (int, float)
                and math.isfinite(poll_interval_seconds) and 0 < poll_interval_seconds <= 1)
        except (TypeError, ValueError, OverflowError):
            pass
        if (type(enroll) is not bool or type(max_active) is not int or max_active < 1
                or not valid_interval):
            raise ValueError("Use bounded durable authority capacities and polling interval") from None
        self._registry, self._store = registry, store
        self._lock = threading.Lock()
        self._restoration_local = threading.local()
        self._observers = {}
        self._closed = False
        self._store_unavailable = False
        self._max_active = max_active
        self._poll_interval = float(poll_interval_seconds)
        self._stop, self._wake = threading.Event(), threading.Event()
        binding, ready = None, False
        try:
            binding = store.binding()
            if (binding["authority_binding"] != registry.containment_binding
                    or binding["path_sha256"] == registry.containment_binding["path_sha256"]):
                raise ValueError
            if enroll:
                registry.enroll_containment(binding["plane_id"], binding["path_sha256"], enroll=True)
            else:
                registry._bootstrap_containment_pin(binding["plane_id"], binding["path_sha256"])
            ready = True
        except Exception:
            pass
        if not ready:
            raise AuthorityUnavailable("Durable containment binding was refused") from None
        self._binding = binding
        self._inner = CancellableAuthority(registry, max_active=max_active)
        self._monitor = threading.Thread(target=self._watch, name="FlyGuard containment observer", daemon=True)
        self._monitor.start()

    def __repr__(self):
        return "DurableCancellableAuthority(<registered-control-plane>)"

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError("Durable authority cannot be serialized") from None

    def __copy__(self):
        raise TypeError("Durable authority cannot be copied") from None

    def __deepcopy__(self, _memo):
        raise TypeError("Durable authority cannot be copied") from None

    def _open(self):
        with self._lock:
            if self._closed:
                raise AuthorityUnavailable(_UNAVAILABLE) from None

    def _cancel(self, registrations=None, *, unavailable=False):
        with self._lock:
            if unavailable:
                self._store_unavailable = True
            tokens = []
            for key, observer in self._observers.items():
                if registrations is None or key in registrations:
                    observer.cancelled = True
                    tokens.append(observer.token)
        signalled = 0
        for token in tokens:
            try:
                signalled += token.cancel() is True
            except BaseException:
                pass
        return len(tokens), signalled

    def _call(self, callback, *args, **kwargs):
        result, failure = None, None
        try:
            result = callback(*args, **kwargs)
        except ContainmentBlocked:
            failure = "blocked"
        except BaseException:
            failure = "unavailable"
        if failure == "unavailable":
            self._cancel(unavailable=True)
        if failure:
            raise AuthorityUnavailable(_UNAVAILABLE) from None
        return result

    def _bound(self):
        self._open()
        current = self._call(self._store.binding)
        if (current != self._binding
                or current["authority_binding"] != self._registry.containment_binding):
            self._cancel(unavailable=True)
            raise AuthorityUnavailable(_UNAVAILABLE) from None
        with self._lock:
            self._store_unavailable = False

    def _pin(self):
        self._registry.assert_containment_pin(self._binding["plane_id"], self._binding["path_sha256"])

    @staticmethod
    def _scope(operation):
        scope = CancellableAuthority._scope(operation)
        return {"session": scope.session, "actor": scope.actor, "tenant": scope.tenant}

    @staticmethod
    def _matches(target, scope):
        return all(target.get(name) is None or target[name] == scope[name]
                   for name in ("session", "actor", "tenant"))

    def _signal(self, target):
        with self._lock:
            registrations = {key for key, observer in self._observers.items()
                             if self._matches(target, observer.scope)}
        matched, signalled = self._cancel(registrations)
        self._wake.set()
        return matched, signalled

    def _watch(self):
        while not self._stop.is_set():
            self._wake.wait(self._poll_interval)
            self._wake.clear()
            if self._stop.is_set():
                break
            self._watch_once()

    def _watch_once(self):
        """Check bounded observer batches without retaining a database lease.

        One current Store snapshot validates each group of at most 256 scopes.
        A stale result can only cancel a registration still present under its
        unique local key. Store failure instead claims all currently active
        registrations, including ones added after the original snapshot.
        """
        with self._lock:
            if self._closed:
                return
            observers = tuple((key, observer) for key, observer in self._observers.items()
                              if not observer.cancelled)
        if not observers:
            return
        for offset in range(0, len(observers), 256):
            with self._lock:
                if self._closed:
                    return
            batch = observers[offset:offset + 256]
            try:
                entries = tuple({"scope": dict(observer.scope), "revision": observer.revision}
                                for _key, observer in batch)
                allowed = self._store.check_observations(entries, expected_binding=self._binding)
                if (type(allowed) is not tuple or len(allowed) != len(batch)
                        or any(type(value) is not bool for value in allowed)):
                    raise ValueError
            except BaseException:
                self._cancel(unavailable=True)
                # A cancellation callback may reenter a healthy binding read.
                # This cycle still failed to validate its complete batch.
                with self._lock:
                    self._store_unavailable = True
                return
            refused = {key for (key, _observer), admitted in zip(batch, allowed) if not admitted}
            if refused:
                self._cancel(refused)
        with self._lock:
            if not self._closed:
                self._store_unavailable = False

    def authorize_operation(self, operation):
        self._bound()
        revision = self._call(self._store.observe, operation)
        identity = self._inner.authorize_operation(operation)
        self._call(self._store.check_observation, identity, revision)
        return identity

    @contextmanager
    def release_guard(self, operation):
        self._bound()
        revision = self._call(self._store.observe, operation)
        with self._inner.release_guard(operation) as identity:
            self._pin()
            # This short control transaction serializes logical admission with
            # intent publication without holding control DB across network I/O.
            self._call(self._store.seal, identity, revision)
            yield identity

    @contextmanager
    def transport_guard(self, operation: Operation, *, cancellation=None):
        if type(operation) is not Operation:
            raise AuthorityUnavailable(_UNAVAILABLE) from None
        self._bound()
        revision = self._call(self._store.observe, operation)
        registration = object()
        with self._inner.transport_guard(operation, cancellation=cancellation) as token:
            observer = _Observer(self._scope(operation), revision, token)
            try:
                with self._lock:
                    if self._closed or len(self._observers) >= self._max_active:
                        raise AuthorityUnavailable(_UNAVAILABLE) from None
                    self._observers[registration] = observer
                self._call(self._store.check_observation, observer.scope, revision)
                self._wake.set()
                yield token
                # A watcher must claim cancellation under this same lock. If
                # removal wins, a stale observation cannot cancel a sealed call.
                with self._lock:
                    self._observers.pop(registration, None)
                    refused = self._closed or observer.cancelled or token.is_cancelled
                if refused:
                    raise AuthorityUnavailable(_UNAVAILABLE) from None
                self._call(self._store.seal, observer.scope, revision)
            finally:
                with self._lock:
                    self._observers.pop(registration, None)

    @staticmethod
    def _target(kind, session, actor, tenant, reason):
        target, clean = CancellableAuthority._target(kind, session, actor, tenant, reason)
        result = {"kind": kind, "actor": target.actor, "tenant": target.tenant}
        if kind == "session":
            result["session"] = target.session
        return result, clean

    def _mutate(self, target, clean, *, on_intent=None, admission_check=None):
        authenticated = on_intent is not None or admission_check is not None
        if authenticated and (not callable(on_intent) or not callable(admission_check)):
            raise ValueError("Both trusted containment response callbacks are required") from None
        self._inner._changing()
        self._bound()
        intent = self._call(self._store.begin, target)
        ticket, revision = intent["ticket"], intent["revision"]
        matched, signalled = self._signal(target)
        operator_denied = False
        def admitted():
            nonlocal operator_denied
            self._bound()
            self._pin()
            self._call(self._store.assert_executable, ticket)
            if authenticated:
                allowed = admission_check()
                if allowed is False:
                    operator_denied = True
                    return False
                if allowed is not True:
                    raise AuthorityUnavailable(_CHANGE_FAILED) from None
            return True
        result, failure, code = None, None, None
        if authenticated:
            try:
                accepted = on_intent({"intent_revision": revision,
                    "cancellation_matched": matched, "cancellation_signalled": signalled})
                if accepted is not True:
                    failure = "failed"
            except BaseException:
                failure = "failed"
        if failure is None:
            try:
                if target["kind"] == "session":
                    result = self._registry.revoke_session(target["session"], clean,
                        actor=target["actor"], tenant=target["tenant"], admission_check=admitted)
                else:
                    result = self._registry.quarantine_actor(target["actor"], clean,
                        tenant=target["tenant"], admission_check=admitted)
            except SessionDenied as error:
                allowed = {"unknown_session", "identity_mismatch"} if target["kind"] == "session" else {"unknown_actor"}
                if type(error) is SessionDenied and type(error.code) is str and error.code in allowed:
                    failure, code = "rejected", error.code
                else:
                    failure = "failed"
            except AuthorityUnavailable as error:
                # _admit_response deliberately hides callback exceptions. Only
                # its clean, explicit False path proves that native DML never
                # began. Storage/rollback uncertainty must retain the fence.
                confirmed = (authenticated and operator_denied and result is None
                    and type(error) is AuthorityUnavailable
                    and str(error) == "Session authority response admission was refused"
                    and error.__cause__ is None and error.__context__ is None)
                if confirmed:
                    try:
                        with self._registry.lock:
                            confirmed = (not self._registry.db.in_transaction
                                and not any(getattr(self._registry._local, name, 0) for name in
                                    ("transaction_depth", "release_depth", "read_depth")))
                    except BaseException:
                        confirmed = False
                failure = "operator_denied" if confirmed else "failed"
            except BaseException:
                failure = "failed"
        if failure is None and (type(result) is not dict or result.get("local_applied") is not True):
            failure = "failed"
        outcome = "completed" if failure is None else "rejected" if failure == "operator_denied" else failure
        self._call(self._store.finish, ticket, outcome)
        if failure == "operator_denied":
            raise ContainmentResponseAdmissionDenied() from None
        if failure == "rejected":
            raise SessionDenied(code, _REASONS[code]) from None
        if failure:
            raise AuthorityUnavailable(_CHANGE_FAILED) from None
        return {**result, "intent_revision": revision, "cancellation_matched": matched,
                "cancellation_signalled": signalled}

    def revoke_session(self, session, reason, *, actor=None, tenant=None):
        target, clean = self._target("session", session, actor, tenant, reason)
        return self._mutate(target, clean)

    def quarantine_actor(self, actor, reason, *, tenant="team-a"):
        target, clean = self._target("actor", None, actor, tenant, reason)
        return self._mutate(target, clean)

    def _reconcile(self, target, administrator, review_note, *, admission_check=None):
        if admission_check is not None and not callable(admission_check):
            raise ValueError("A trusted containment review callback is required") from None
        self._inner._changing()
        valid, allowed, note_hash = False, False, None
        try:
            if type(administrator) is not str or type(review_note) is not str:
                raise ValueError
            _identifier(administrator, "administrator")
            if admission_check is None:
                allowed = administrator in self._registry.administrators
            clean = sanitize_review_note(review_note)
            note_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
            valid = True
        except BaseException:
            pass
        if admission_check is None and not allowed:
            raise PermissionError("An independently authenticated administrator is required") from None
        if not valid:
            raise ValueError("A bounded containment review is required") from None
        self._bound()
        snapshot = self._call(self._store.snapshot, target)
        result, confirmed, operator_denied, clean_denial = None, False, False, False
        try:
            with self._registry.confirmation_guard(target) as proof:
                self._pin()
                if admission_check is not None:
                    admitted = admission_check()
                    if admitted is False:
                        operator_denied = True
                        raise ContainmentResponseAdmissionDenied() from None
                    if admitted is not True:
                        raise AuthorityUnavailable("Durable containment review could not be confirmed") from None
                result = self._call(self._store.reconcile, target, snapshot["up_to_revision"],
                    confirmation=proof["confirmation"], reviewer=administrator, review_note_sha256=note_hash)
            confirmed = True
        except BaseException as error:
            # A False callback is a known refusal only after the Registry's
            # outer rollback has completed cleanly. Its failed storage exit,
            # or a callback-raised exception, must remain an unknown review.
            clean_denial = (operator_denied
                and type(error) is ContainmentResponseAdmissionDenied
                and error.__cause__ is None and error.__context__ is None)
            if clean_denial:
                try:
                    with self._registry.lock:
                        clean_denial = (not self._registry.db.in_transaction
                            and not any(getattr(self._registry._local, name, 0) for name in
                                ("transaction_depth", "release_depth", "read_depth")))
                except BaseException:
                    clean_denial = False
        if clean_denial:
            raise ContainmentResponseAdmissionDenied() from None
        if not confirmed:
            raise AuthorityUnavailable("Durable containment review could not be confirmed") from None
        return result

    def reconcile_session(self, session, administrator, review_note, *, actor=None, tenant=None):
        target, _clean = self._target("session", session, actor, tenant, review_note)
        return self._reconcile(target, administrator, review_note)

    def reconcile_actor(self, actor, administrator, review_note, *, tenant="team-a"):
        target, _clean = self._target("actor", None, actor, tenant, review_note)
        return self._reconcile(target, administrator, review_note)

    @staticmethod
    def sanitize_review_note(value):
        return sanitize_review_note(value)

    def _restoration_ready(self):
        self._inner._changing()
        self._bound()
        registry = self._registry
        if (registry.lock._is_owned() or any(getattr(registry._local, name, 0) for name in
                ("transaction_depth", "release_depth", "read_depth"))):
            raise AuthorityUnavailable(_RESTORATION_FAILED) from None
        with registry.lock:
            if (registry._closed or registry.db.in_transaction
                    or registry.response_hook is not None):
                raise AuthorityUnavailable(_RESTORATION_FAILED) from None

    @contextmanager
    def _restoration_admission(self, actor, administrator, *, tenant="team-a", admission_check):
        """Bind one host Engine's two phases to current local admission.

        The caller must retain its Engine lock and its existing two-phase audit
        ordering. This scope holds no Registry transaction between those phases.
        It retains only a hash of the returned one-use restoration ticket.
        """
        if (not callable(admission_check) or any(type(value) is not str for value in
                (actor, administrator, tenant))):
            raise ValueError("A bounded restoration admission scope is required") from None
        for value, label in ((actor, "actor"), (administrator, "administrator"), (tenant, "tenant")):
            _identifier(value, label)
        if getattr(self._restoration_local, "current", None) is not None:
            raise ValueError("Restoration admission scopes cannot be reentered") from None
        self._restoration_ready()
        scope = _RestorationAdmission(actor, administrator, tenant, admission_check)
        self._restoration_local.current = scope
        try:
            yield scope
        finally:
            self._restoration_local.current = None
            object.__setattr__(scope, "admission_check", None)
            object.__setattr__(scope, "ticket_sha256", None)
            object.__setattr__(scope, "expected_generation", None)
            object.__setattr__(scope, "phase", "closed")
            object.__setattr__(scope, "closed", True)

    def _scoped_restoration(self, scope, phase, *, review_note=None, ticket=None):
        result, failure, code, ticket_hash, generation = None, None, None, None, None
        native_started, operator_denied = False, False
        reasons = {"unknown_actor": "Actor is not registered in this tenant",
            "invalid_restoration": "Restoration ticket is invalid or no longer current",
            "stale_restoration": "Actor state changed after the independent review"}
        try:
            self._restoration_ready()
            # Retain the same Registry writer throughout authorization and the
            # original nested mutation, but commit each phase independently.
            with self._registry.lock:
                if self._registry.db.in_transaction or self._registry.response_hook is not None:
                    raise AuthorityUnavailable(_RESTORATION_FAILED) from None
                with self._registry._transaction():
                    self._pin()
                    if self._registry.response_hook is not None:
                        raise AuthorityUnavailable(_RESTORATION_FAILED) from None
                    admitted = scope.admission_check()
                    if admitted is False:
                        operator_denied = True
                        raise ContainmentResponseAdmissionDenied() from None
                    if admitted is not True or self._registry.response_hook is not None:
                        raise AuthorityUnavailable(_RESTORATION_FAILED) from None
                    native_started = True
                    if phase == "begin":
                        result = self._inner.begin_restoration(scope.actor, scope.administrator,
                            review_note, tenant=scope.tenant)
                        if (type(result) is not dict or type(result.get("ticket")) is not str
                                or _RESTORATION_TICKET.fullmatch(result["ticket"]) is None
                                or result.get("actor") != scope.actor or result.get("tenant") != scope.tenant
                                or result.get("administrator") != scope.administrator
                                or result.get("restoration_pending") is not True
                                or result.get("local_applied") is not False
                                or type(result.get("expected_generation")) is not int
                                or result["expected_generation"] < 0):
                            raise AuthorityUnavailable(_RESTORATION_FAILED) from None
                        ticket_hash = hashlib.sha256(result["ticket"].encode("ascii")).hexdigest()
                        if result.get("restoration_id") != ticket_hash:
                            raise AuthorityUnavailable(_RESTORATION_FAILED) from None
                        generation = result["expected_generation"]
                    else:
                        result = self._inner.complete_restoration(ticket)
                        if (type(result) is not dict or result.get("kind") != "actor_restored"
                                or result.get("actor") != scope.actor or result.get("tenant") != scope.tenant
                                or result.get("administrator") != scope.administrator
                                or result.get("restoration_id") != scope.ticket_sha256
                                or type(result.get("generation")) is not int
                                or result["generation"] != scope.expected_generation + 1
                                or result.get("local_applied") is not True
                                or result.get("new_authentication_required") is not True
                                or result.get("external_applied") is not None
                                or result.get("external_error") is not None):
                            raise AuthorityUnavailable(_RESTORATION_FAILED) from None
                    if self._registry.response_hook is not None:
                        raise AuthorityUnavailable(_RESTORATION_FAILED) from None
        except BaseException as error:
            clean = error.__cause__ is None and error.__context__ is None
            if clean:
                try:
                    with self._registry.lock:
                        clean = (not self._registry.db.in_transaction and not any(
                            getattr(self._registry._local, name, 0) for name in
                            ("transaction_depth", "release_depth", "read_depth")))
                except BaseException:
                    clean = False
            if clean and operator_denied and type(error) is ContainmentResponseAdmissionDenied:
                failure = "operator_denied"
            elif clean and native_started and type(error) is SessionDenied and error.code in reasons:
                failure, code = "native_denied", error.code
            elif clean and native_started and type(error) is ValueError:
                failure = "native_invalid"
            elif clean and native_started and type(error) is PermissionError:
                failure = "native_permission"
            else:
                failure = "unavailable"
            result = None
        finally:
            # Never retain a plaintext restoration capability in the scope or
            # the new public error's frame after a failed phase.
            del ticket
        if failure:
            object.__setattr__(scope, "phase", "failed")
            if failure == "operator_denied":
                raise ContainmentResponseAdmissionDenied() from None
            if failure == "native_denied":
                raise SessionDenied(code, reasons[code]) from None
            if failure == "native_invalid":
                raise ValueError("Session authority restoration was refused") from None
            if failure == "native_permission":
                raise PermissionError("An independently authenticated administrator is required") from None
            raise AuthorityUnavailable(_RESTORATION_FAILED) from None
        if phase == "begin":
            object.__setattr__(scope, "ticket_sha256", ticket_hash)
            object.__setattr__(scope, "expected_generation", generation)
        object.__setattr__(scope, phase + "_committed", True)
        object.__setattr__(scope, "phase", phase + "_committed")
        return result

    def begin_restoration(self, actor, administrator, review_note, *, tenant="team-a"):
        scope = getattr(self._restoration_local, "current", None)
        if scope is not None:
            if (scope.closed or scope.phase != "ready" or actor != scope.actor
                    or administrator != scope.administrator or tenant != scope.tenant
                    or any(type(value) is not str for value in (actor, administrator, tenant))):
                raise ValueError("Restoration call does not match its admission scope") from None
            object.__setattr__(scope, "begin_attempted", True)
            object.__setattr__(scope, "phase", "begin_running")
            return self._scoped_restoration(scope, "begin", review_note=review_note)
        self._bound()
        return self._inner.begin_restoration(actor, administrator, review_note, tenant=tenant)

    def complete_restoration(self, ticket):
        scope = getattr(self._restoration_local, "current", None)
        if scope is not None:
            try:
                if (scope.closed or scope.phase != "begin_committed" or type(ticket) is not str
                        or _RESTORATION_TICKET.fullmatch(ticket) is None
                        or hashlib.sha256(ticket.encode("ascii")).hexdigest() != scope.ticket_sha256):
                    raise ValueError("Restoration ticket does not match its admission scope") from None
                object.__setattr__(scope, "complete_attempted", True)
                object.__setattr__(scope, "phase", "complete_running")
                return self._scoped_restoration(scope, "complete", ticket=ticket)
            finally:
                del ticket
        self._bound()
        return self._inner.complete_restoration(ticket)

    def restore_actor(self, actor, administrator, review_note, *, tenant="team-a"):
        pending = self.begin_restoration(actor, administrator, review_note, tenant=tenant)
        return self.complete_restoration(pending["ticket"])

    def summary(self):
        with self._lock:
            return {"active_transports": len(self._observers), "closed": self._closed,
                    "store_unavailable": self._store_unavailable}

    def close(self):
        with self._lock:
            self._closed = True
        self._stop.set()
        self._wake.set()
        self._cancel()
        self._inner.close()
        if threading.current_thread() is not self._monitor:
            self._monitor.join(timeout=2)
