"""Process-local cancellation tied to an explicitly shared session authority.

Only trusted host code may call the response/administration methods. This wrapper
adds a bounded, in-memory intent fence before waiting for SessionRegistry's
durable write lease. Matching transports receive cooperative cancellation; its
return values count signals, never proof that a peer received no bytes.

The bridge works only for callers sharing this exact wrapper in this process.
Other wrappers, processes and unwrapped operations retain the registry's ordinary
lease semantics. Failed fences are RAM state and disappear on restart; this is
not a durable revocation-intent plane. A successful registry mutation remains
durable independently. Restoring an actor does not clear a failed local fence.

No database wait, cancellation callback or token.cancel call holds the hub lock.
Transport completion and fence installation are sealed under the same hub lock.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import threading

from .cancellation import CancellationToken
from .models import Operation
from .sessions import (AuthorityConflict, AuthorityUnavailable, SessionDenied,
                       SessionRegistry, _SESSION, _identifier, _reason,
                       sanitize_review_note)


_UNAVAILABLE = "Cancellation authority did not authorize this operation"
_CHANGE_FAILED = "Session authority response could not be confirmed"
_INVALID_TARGET = "Invalid session authority response target or reason"
_CONFLICT = "Choose a response before entering the final release guard"
_REJECTION_REASONS = {
    "unknown_session": "Session is not registered",
    "identity_mismatch": "Response target does not match the registered session",
    "unknown_actor": "Actor is not registered in this tenant",
}


@dataclass(frozen=True, repr=False)
class _Scope:
    session: str
    actor: str
    tenant: str


@dataclass(frozen=True, repr=False)
class _Target:
    kind: str
    session: str | None
    actor: str | None
    tenant: str | None

    def matches(self, scope: _Scope) -> bool:
        return ((self.session is None or self.session == scope.session)
                and (self.actor is None or self.actor == scope.actor)
                and (self.tenant is None or self.tenant == scope.tenant))


@dataclass(repr=False)
class _Fence:
    pending: int = 0
    failed_sequence: int = 0


@dataclass(repr=False)
class _Active:
    scope: _Scope
    token: CancellationToken


class CancellableAuthority:
    """Optional same-object cancellation bridge over an exact local registry.

    Capacity exhaustion rejects only the new command or registration. Existing
    scopes are preserved. A failed response remains fenced until a successful
    response with the identical target/filter tuple, or this wrapper's lifetime
    ends. A concurrent older success cannot clear a newer failure; a failure
    observed after a success conservatively requires another trusted retry.
    """

    def __init__(self, registry: SessionRegistry, *, max_active=256, max_fences=256):
        if type(registry) is not SessionRegistry:
            raise TypeError("An exact local session registry is required") from None
        if (type(max_active) is not int or max_active < 1
                or type(max_fences) is not int or max_fences < 1):
            raise ValueError("Cancellation authority capacities must be positive integers") from None
        self._registry = registry
        self._max_active = max_active
        self._max_fences = max_fences
        self._lock = threading.Lock()
        self._active: dict[object, _Active] = {}
        self._fences: dict[_Target, _Fence] = {}
        self._sequence = 0
        self._closed = False

    def __repr__(self):
        return "CancellableAuthority(<host-local>)"

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError("Cancellation authority cannot be serialized")

    def __copy__(self):
        raise TypeError("Cancellation authority cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("Cancellation authority cannot be copied")

    @staticmethod
    def _scope(operation) -> _Scope:
        invalid = False
        values = None
        try:
            values = tuple(getattr(operation, name) for name in ("session", "actor", "tenant"))
            invalid = (any(type(value) is not str for value in values)
                       or not _SESSION.fullmatch(values[0]))
        except Exception:
            invalid = True
        if invalid:
            raise SessionDenied("invalid_identity", "Trusted operation identity is invalid") from None
        return _Scope(*values)

    def _check_locked(self, scope: _Scope | None = None):
        if self._closed or (scope is not None and any(
                target.matches(scope) for target in self._fences)):
            raise AuthorityUnavailable(_UNAVAILABLE) from None

    def _check(self, scope: _Scope | None = None):
        with self._lock:
            self._check_locked(scope)

    def authorize_operation(self, operation):
        scope = self._scope(operation)
        self._check(scope)
        identity = self._registry.authorize_operation(operation)
        self._check(self._scope(identity))
        return identity

    @contextmanager
    def release_guard(self, operation):
        """Keep the registry's live lease and recheck local intent after entry."""
        self._check(self._scope(operation))
        with self._registry.release_guard(operation) as identity:
            self._check(self._scope(identity))
            yield identity

    @contextmanager
    def transport_guard(self, operation: Operation, *, cancellation=None):
        """Yield a fresh internal token; seal successful completion atomically.

        An optional caller token feeds the internal token only. Targeted response
        methods never cancel that caller token, which may be shared by unrelated
        work. Normal exit is denied if cancellation, a matching fence, or close
        wins the seal race. Exceptions from the guarded body are preserved.
        """
        if type(operation) is not Operation:
            raise SessionDenied("invalid_identity", "Trusted transport operation is invalid") from None
        if cancellation is not None and type(cancellation) is not CancellationToken:
            raise TypeError("A host cancellation token is required") from None
        identity = self.authorize_operation(operation)
        scope = self._scope(identity)
        internal = CancellationToken()
        registration = object()
        with self._lock:
            self._check_locked(scope)
            if len(self._active) >= self._max_active:
                raise AuthorityUnavailable("Cancellation authority transport capacity is exhausted") from None
            self._active[registration] = _Active(scope, internal)
        unsubscribe = None
        try:
            if cancellation is not None:
                unsubscribe = cancellation._subscribe(internal.cancel)
            with self._lock:
                self._check_locked(scope)
                if internal.is_cancelled or (cancellation is not None and cancellation.is_cancelled):
                    raise AuthorityUnavailable(_UNAVAILABLE) from None
            yield internal
            # Installing an administrative fence and completing a transport
            # compete for this lock. Once removed here, completion won.
            with self._lock:
                self._check_locked(scope)
                if internal.is_cancelled or (cancellation is not None and cancellation.is_cancelled):
                    raise AuthorityUnavailable(_UNAVAILABLE) from None
                self._active.pop(registration, None)
        finally:
            with self._lock:
                self._active.pop(registration, None)
            if unsubscribe is not None:
                # The exact token's unsubscribe is local and idempotent. Keep
                # even an unexpected cleanup error from replacing the body.
                try:
                    unsubscribe()
                except BaseException:
                    pass

    def _changing(self):
        failure = None
        try:
            self._registry._changing()
        except AuthorityConflict:
            failure = "conflict"
        except BaseException:
            failure = "unavailable"
        if failure == "conflict":
            raise AuthorityConflict(_CONFLICT) from None
        if failure:
            raise AuthorityUnavailable(_CHANGE_FAILED) from None

    @staticmethod
    def _target(kind, session, actor, tenant, reason):
        invalid = False
        clean = None
        try:
            if type(reason) is not str:
                raise ValueError
            clean = _reason(reason)
            clean.encode("utf-8")
            if kind == "session":
                if type(session) is not str or not _SESSION.fullmatch(session):
                    raise ValueError
            if actor is not None:
                if type(actor) is not str:
                    raise ValueError
                _identifier(actor, "actor")
            if tenant is not None:
                if type(tenant) is not str:
                    raise ValueError
                _identifier(tenant, "tenant")
            if kind == "actor" and (actor is None or tenant is None):
                raise ValueError
        except BaseException:
            invalid = True
        if invalid:
            raise ValueError(_INVALID_TARGET) from None
        return _Target(kind, session, actor, tenant), clean

    def _begin(self, target: _Target):
        with self._lock:
            self._check_locked()
            if target not in self._fences:
                if len(self._fences) >= self._max_fences:
                    raise AuthorityUnavailable("Cancellation authority response capacity is exhausted") from None
                self._fences[target] = _Fence()
            fence = self._fences[target]
            fence.pending += 1
            self._sequence += 1
            sequence = self._sequence
            tokens = tuple(active.token for active in self._active.values()
                           if target.matches(active.scope))
        return sequence, tokens

    def _finish(self, target: _Target, sequence: int, outcome: str):
        with self._lock:
            fence = self._fences[target]
            fence.pending -= 1
            if outcome == "failed":
                fence.failed_sequence = max(fence.failed_sequence, sequence)
            elif outcome == "success" and sequence > fence.failed_sequence:
                fence.failed_sequence = 0
            if not fence.pending and not fence.failed_sequence:
                del self._fences[target]

    def _mutate(self, target: _Target, mutation):
        sequence, tokens = self._begin(target)
        signalled = 0
        for token in tokens:
            # No token/callback runs under the hub lock. Callback errors are
            # isolated by the exact token implementation; durable response must
            # still be attempted if an unexpected cancellation error occurs.
            try:
                signalled += token.cancel() is True
            except BaseException:
                pass
        result, failure, code = None, None, None
        try:
            result = mutation()
        except SessionDenied as error:
            allowed = ({"unknown_session", "identity_mismatch"} if target.kind == "session"
                       else {"unknown_actor"})
            if (type(error) is SessionDenied and type(error.code) is str
                    and error.code in allowed):
                failure, code = "rejected", error.code
            else:
                failure = "failed"
        except AuthorityConflict:
            failure = "conflict"
        except BaseException:
            failure = "failed"
        if failure is None and (type(result) is not dict or result.get("local_applied") is not True):
            failure = "failed"
        self._finish(target, sequence,
                     "success" if failure is None else "rejected" if failure in {"rejected", "conflict"} else "failed")
        # Raise outside the backend's except block: even a standard traceback
        # must contain neither its arbitrary message nor its exception cause.
        if failure == "rejected":
            raise SessionDenied(code, _REJECTION_REASONS[code]) from None
        if failure == "conflict":
            raise AuthorityConflict(_CONFLICT) from None
        if failure:
            raise AuthorityUnavailable(_CHANGE_FAILED) from None
        return {**result, "cancellation_matched": len(tokens),
                "cancellation_signalled": signalled}

    def revoke_session(self, session: str, reason: str, *,
                       actor: str | None = None, tenant: str | None = None) -> dict:
        self._changing()
        target, clean = self._target("session", session, actor, tenant, reason)
        return self._mutate(target, lambda: self._registry.revoke_session(
            session, clean, actor=actor, tenant=tenant))

    def quarantine_actor(self, actor: str, reason: str, *, tenant: str = "team-a") -> dict:
        self._changing()
        target, clean = self._target("actor", None, actor, tenant, reason)
        return self._mutate(target, lambda: self._registry.quarantine_actor(actor, clean, tenant=tenant))

    @staticmethod
    def sanitize_review_note(value: str) -> str:
        return sanitize_review_note(value)

    def _restoration(self, callback):
        # Keep the engine's existing two-phase recovery API without allowing a
        # backend diagnostic (potentially containing its ticket) into errors.
        self._check()
        result, failure, code = None, None, None
        reasons = {
            "unknown_actor": "Actor is not registered in this tenant",
            "invalid_restoration": "Restoration ticket is invalid or no longer current",
            "stale_restoration": "Actor state changed after the independent review",
        }
        try:
            result = callback()
        except SessionDenied as error:
            if (type(error) is SessionDenied and type(error.code) is str
                    and error.code in reasons):
                failure, code = "denied", error.code
            else:
                failure = "unavailable"
        except AuthorityConflict:
            failure = "conflict"
        except PermissionError:
            failure = "permission"
        except ValueError:
            failure = "invalid"
        except BaseException:
            failure = "unavailable"
        if failure == "denied":
            raise SessionDenied(code, reasons[code]) from None
        if failure == "conflict":
            raise AuthorityConflict(_CONFLICT) from None
        if failure == "permission":
            raise PermissionError("An independently authenticated administrator is required") from None
        if failure == "invalid":
            raise ValueError("Session authority restoration was refused") from None
        if failure:
            raise AuthorityUnavailable(_CHANGE_FAILED) from None
        self._check()
        return result

    def begin_restoration(self, actor, administrator, review_note, *, tenant="team-a"):
        return self._restoration(lambda: self._registry.begin_restoration(
            actor, administrator, review_note, tenant=tenant))

    def complete_restoration(self, ticket):
        return self._restoration(lambda: self._registry.complete_restoration(ticket))

    def restore_actor(self, actor, administrator, review_note, *, tenant="team-a"):
        pending = self.begin_restoration(actor, administrator, review_note, tenant=tenant)
        return self.complete_restoration(pending["ticket"])

    def summary(self) -> dict:
        with self._lock:
            return {"active_transports": len(self._active),
                    "fenced_targets": len(self._fences), "closed": self._closed}

    def close(self):
        """Close only this wrapper and signal its active internal tokens."""
        with self._lock:
            self._closed = True
            tokens = tuple(active.token for active in self._active.values())
        for token in tokens:
            try:
                token.cancel()
            except BaseException:
                pass
