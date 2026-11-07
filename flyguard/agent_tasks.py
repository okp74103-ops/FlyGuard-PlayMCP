"""Registered, task-scoped tools for a host application embedding an AI agent.

The authenticated HOST issues a process-local permit and captures it in a tool
closure. The model receives only that closure's JSON-like tool interface, never
the permit, authority, resource readers, engine or destination configuration.
Document instructions cannot add tools, resources, endpoints or identity claims.

All reads are buffered and pass the existing guard before their bytes return.
Task/conversation classification only rises; generated/transformed send and
registered model-request bytes inherit it. Calls sharing a task or conversation
are serialized, including already-issued sibling tasks. Only the registered
reader callback runs without the gate-wide lock; admission, taint and final
release checks remain locked. Unrelated tasks can proceed during a slow reader.
This is not a Python sandbox or an instruction-text classifier. Data obtained by
the model outside this gateway cannot be tracked. The host must route ALL model
inputs/outputs here and classify the initial context accurately. A new task must
use one host-issued ConversationPermit for related tasks so sensitivity survives
task retirement. Unrelated conversations and tasks without a shared permit still
require host-provided sensitivity. A new public task cannot declassify its shared
conversation. Restart invalidates local permits. When a durable conversation
authority is configured, the trusted host can explicitly resume its opaque
metadata reference using the same current authenticated identity; the reference
alone grants no authority. Every operation refreshes the stored label and the
engine checks the context again at final release.
Returning protected bytes to a hosted model is itself a disclosure to that
provider. The host must authorize that recipient and mediate provider requests,
chat responses and browser/network tools too; an unwrapped API call bypasses us.
TTL is checked at call admission. An admitted in-flight call may finish after
expiry; the trusted host must bound reader runtime. Plain HTTP uses the registered adapters' default 2-second absolute socket I/O
budget after preparation, not task-expiry cancellation. Platform DNS can outlive
that budget; late completion cannot emit HTTP, and the host must bound readers.
Registered HTTP(S) send/model calls accept a host-local cancellation token;
connected cancellation authorities also register these transports explicitly.
The model's tool arguments cannot supply or reset this control signal.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from contextlib import contextmanager
import json
import math
from types import MappingProxyType
import secrets
import threading
import time
from typing import Callable

from .adapters import Destination, GuardedHttpExchange, GuardedHttpSender
from .cancellation import CancellationToken
from .engine import GuardEngine, GuardUnavailable, PermitRejected, ReleaseUncertain
from .conversations import ConversationDenied, ConversationUnavailable
from .models import Decision, Operation
from .secure_transport import GuardedHttpsExchange, HttpsEndpoint


_LABELS = {"public": 0, "internal": 1, "restricted": 2}
_TOOLS = frozenset({"read", "send", "model"})
_CODES = frozenset({"invalid_task", "task_expired", "call_limit", "tool_denied",
    "invalid_arguments", "resource_denied", "destination_denied", "authority_denied",
    "guard_denied", "guard_unavailable", "audit_unavailable", "read_failed",
    "buffer_limit", "clock_error", "capacity", "invalid_conversation",
    "conversation_expired", "conversation_denied", "credential_boundary"})


def _identifier(value):
    return (type(value) is str and 0 < len(value) <= 256
            and not any(ord(char) < 32 or ord(char) == 127 for char in value))


class TaskDenied(PermissionError):
    """A refusal with a bounded code and no argument/document/credential echo."""

    def __init__(self, code="invalid_task"):
        self._code = code if code in _CODES else "invalid_task"
        super().__init__("The agent task did not authorize this operation.")

    @property
    def code(self):
        return self._code


class TaskPermit:
    """Opaque identity handle; only the issuing gate's registry can validate it."""

    __slots__ = ()

    def __repr__(self):
        return "<TaskPermit process-local>"

    def __reduce_ex__(self, protocol):
        raise TypeError("TaskPermit is process-local")

    def __copy__(self):
        return TaskPermit()

    def __deepcopy__(self, memo):
        return TaskPermit()


class ConversationPermit:
    """Host-only, process-local shared context; no identity claims are exposed."""

    __slots__ = ()

    def __repr__(self):
        return "<ConversationPermit process-local>"

    def __reduce_ex__(self, protocol):
        raise TypeError("ConversationPermit is process-local")

    def __copy__(self):
        return ConversationPermit()

    def __deepcopy__(self, memo):
        return ConversationPermit()


@dataclass(frozen=True)
class AgentResource:
    name: str
    classification: str
    tenant: str
    reader: Callable[[], bytes]

    def __post_init__(self):
        if (not _identifier(self.name) or not _identifier(self.tenant)
                or type(self.classification) is not str or self.classification not in _LABELS
                or not callable(self.reader)):
            raise ValueError("A registered resource requires trusted bounded metadata and a reader")


class RegisteredSendRejected(ValueError):
    def __init__(self):
        super().__init__("Registered task output is invalid or outside its finite scope.")


@dataclass(frozen=True)
class RegisteredSendTarget:
    resource: str
    tenant: str
    classification: str
    destination: str

    def __post_init__(self):
        if (not all(_identifier(value) for value in (self.resource, self.tenant, self.destination))
                or type(self.classification) is not str or self.classification not in _LABELS):
            raise RegisteredSendRejected() from None


@dataclass(frozen=True)
class RegisteredSendCall:
    """Host correlation metadata, never an independent TaskPermit capability."""
    task_id: str
    call_index: int

    def __post_init__(self):
        if (not _identifier(self.task_id) or type(self.call_index) is not int
                or not 1 <= self.call_index <= 2**63 - 1):
            raise RegisteredSendRejected() from None


class RegisteredSendPlan:
    """Host-only opaque next-send plan; public metadata is not a capability."""
    __slots__ = ("_issuer", "_permit", "_public")
    def __new__(cls, *args, **kwargs): raise TypeError("Registered send plans are issued by their task gate.")
    def __setattr__(self, name, value): raise TypeError("Registered send plans are immutable.")
    def __repr__(self): return "<RegisteredSendPlan process-local>"
    __str__ = __repr__
    def __copy__(self): raise TypeError("Registered send plans cannot be copied.")
    def __deepcopy__(self, memo): raise TypeError("Registered send plans cannot be copied.")
    def __reduce_ex__(self, protocol): raise TypeError("Registered send plans cannot be serialized.")
    def public(self): return json.loads(self._public)


@dataclass(frozen=True, repr=False)
class RegisteredSendPreview:
    """Detached trusted-host snapshot, not permission to perform a tool call."""
    task_call: RegisteredSendCall
    target: RegisteredSendTarget
    operation: Operation
    payload: bytes
    gate_binding: str
    backend_binding: str
    plan_binding: str | None
    admission_deadline: float
    remaining_seconds: float
    taint_snapshot: tuple
    def __repr__(self): return "<RegisteredSendPreview host-snapshot>"


class RegisteredSendBackend:
    """Trusted host extension; models receive none of this object or its hooks.

    Properties and resolve supply fixed server registration. send must preserve
    the real Engine, honor before_emit as an additional pure final check, and
    keep possibly delivered results distinct from pre-emission refusals.
    """
    @property
    def engine(self): raise NotImplementedError
    @property
    def destinations(self): raise NotImplementedError
    @property
    def binding_ref(self): raise NotImplementedError
    def resolve(self, destination, payload): raise NotImplementedError
    def send(self, target, operation, payload, *, task_call, before_emit, cancellation=None):
        raise NotImplementedError


@dataclass(frozen=True)
class _Identity:
    actor: str
    session: str
    role: str
    tenant: str
    step_up: bool


@dataclass
class _Taint:
    classification: str
    source_ids: set[str] = field(default_factory=set)
    source_tenants: set[str] = field(default_factory=set)
    protected_tenants: set[str] = field(default_factory=set)


@dataclass
class _Conversation:
    permit: ConversationPermit
    conversation_id: str
    identity: _Identity
    taint: _Taint
    expires_at: float
    persistent: bool = False
    active_thread: int | None = field(default=None, repr=False, compare=False)


@dataclass
class _Task:
    permit: TaskPermit
    task_id: str
    identity: _Identity
    readable: frozenset[str]
    destinations: frozenset[str]
    tools: frozenset[str]
    taint: _Taint
    expires_at: float
    max_calls: int
    conversation: _Conversation | None = None
    calls: int = 0
    active_thread: int | None = field(default=None, repr=False, compare=False)
    send_plan: object | None = field(default=None, repr=False, compare=False)
    active_send: RegisteredSendPreview | None = field(default=None, repr=False, compare=False)


class AgentTaskGate:
    """Small registered read/send/model SDK; issuance is trusted host-only.

    Lock order is gate/task -> engine/audit -> conversation -> session authority. Readers and
    receivers must not call back into this gate or perform identity-management
    actions from inside a guarded release callback. ``max_active_tasks`` bounds
    each of the task and conversation registries independently.
    """

    def __init__(self, engine: GuardEngine, resources: dict[str, AgentResource],
                 destinations: dict[str, Destination], *, clock=time.monotonic,
                 max_active_tasks=256, max_resource_bytes=1024 * 1024,
                 https_destinations: dict[str, HttpsEndpoint] | None = None,
                 registered_send_backend: RegisteredSendBackend | None = None):
        if engine.authority is None:
            raise ValueError("Agent tools require a connected session authority")
        if (type(max_active_tasks) is not int or max_active_tasks <= 0
                or type(max_resource_bytes) is not int or not 1 <= max_resource_bytes <= 2**63 - 1
                or not callable(clock)):
            raise ValueError("Agent task bounds must be positive exact integers and a trusted clock")
        if type(resources) is not dict or type(destinations) is not dict:
            raise ValueError("Use server-registered resource and destination dictionaries")
        if any(not _identifier(key) or type(value) is not AgentResource or key != value.name
               for key, value in resources.items()):
            raise ValueError("Resource IDs must match registered resource names")
        if any(not _identifier(key) or type(value) is not Destination
               for key, value in destinations.items()):
            raise ValueError("Use registered destination IDs and trusted Destination objects")
        if https_destinations is None:
            https_destinations = {}
        if type(https_destinations) is not dict or any(
                not _identifier(key) or type(value) is not HttpsEndpoint
                for key, value in https_destinations.items()):
            raise ValueError("Use registered HTTPS IDs and trusted HttpsEndpoint objects")
        if destinations.keys() & https_destinations.keys():
            raise ValueError("A destination ID must identify exactly one registered transport")
        self._credential_values = tuple({endpoint.credential.secret for endpoint in https_destinations.values()
            if endpoint.credential is not None})
        self._credential_bytes = tuple(value.encode("ascii") for value in self._credential_values)
        metadata = [*resources, *destinations, *https_destinations,
            *(value for resource in resources.values() for value in (resource.name, resource.tenant)),
            *(value for destination in destinations.values() for value in (destination.host, destination.path))]
        if any(self._contains_credential(value) for value in metadata):
            raise ValueError("Registered credentials must not appear in tool metadata")
        self.engine = engine
        self._authority = engine.authority
        self._context_authority = getattr(engine, "conversation_authority", None)
        self._resources = MappingProxyType(dict(resources))
        self._destinations = MappingProxyType({**destinations, **https_destinations})
        self._https_ids = frozenset(https_destinations)
        self._sender = GuardedHttpSender(engine, dict(destinations))
        self._exchange = GuardedHttpExchange(engine, dict(destinations), max_response_bytes=max_resource_bytes)
        self._https_exchange = (GuardedHttpsExchange(engine, dict(https_destinations),
            max_response_bytes=max_resource_bytes) if https_destinations else None)
        self._clock = clock
        self._clock_floor = None
        self._max_active = max_active_tasks
        self._max_bytes = max_resource_bytes
        self._tasks: dict[int, _Task] = {}
        self._conversations: dict[int, _Conversation] = {}
        self._lock = threading.RLock()
        self._idle = threading.Condition(self._lock)
        self._registered_send_backend = registered_send_backend
        self._send_backend_ids = frozenset()
        if registered_send_backend is not None:
            try:
                backend = registered_send_backend
                if not isinstance(backend, RegisteredSendBackend) or backend.engine is not engine:
                    raise ValueError
                bound = backend.destinations
                binding = backend.binding_ref
                if (type(bound) is not dict or not bound or not _identifier(binding)
                        or not callable(backend.resolve) or not callable(backend.send)
                        or any(type(value) is not Destination or key not in destinations
                            or value != destinations[key] or key in self._https_ids for key, value in bound.items())):
                    raise ValueError
                self._send_backend_destinations = MappingProxyType({key: Destination(value.host, value.port, value.path, value.trusted)
                    for key, value in bound.items()})
                self._send_backend_ids, self._send_backend_binding = frozenset(bound), binding
                self._send_backend_resolve, self._send_backend_send = backend.resolve, backend.send
                self._send_gate_binding = secrets.token_hex(32)
            except Exception:
                raise ValueError("Use one bound registered send backend with exactly matching plain destinations") from None

    @property
    def registered_send_backend(self): return self._registered_send_backend

    @property
    def registered_send_binding(self):
        return None if self._registered_send_backend is None else self._send_gate_binding

    def _now(self):
        try:
            value = self._clock()
            if type(value) not in (int, float) or not math.isfinite(value):
                raise ValueError
            value = float(value)
        except Exception:
            raise TaskDenied("clock_error") from None
        self._clock_floor = value if self._clock_floor is None else max(self._clock_floor, value)
        return self._clock_floor

    def _contains_credential(self, value):
        if type(value) is str:
            return any(secret in value for secret in self._credential_values)
        if type(value) is bytes:
            return any(secret in value for secret in self._credential_bytes)
        return False

    def _claims(self, principal):
        try:
            identity = _Identity(*(getattr(principal, name)
                for name in ("actor", "session", "role", "tenant", "step_up")))
            if (any(not _identifier(value) for value in
                    (identity.actor, identity.session, identity.role, identity.tenant))
                    or type(identity.step_up) is not bool
                    or any(self._contains_credential(value) for value in
                        (identity.actor, identity.session, identity.role, identity.tenant))):
                raise ValueError
            return identity
        except Exception:
            raise TaskDenied("authority_denied") from None

    @staticmethod
    def _operation(identity, *, resource, resource_tenant, classification,
                   action="read", destination="client", destination_trusted=False, source_bytes=None,
                   context_id=None):
        return Operation(identity.actor, identity.session, identity.role, identity.tenant,
            resource, resource_tenant, classification, action, destination, destination_trusted,
            process="registered-agent-tools", step_up=identity.step_up, source_bytes=source_bytes,
            context_id=context_id)

    def _authorize(self, identity):
        if (self.engine.authority is not self._authority
                or getattr(self.engine, "conversation_authority", None) is not self._context_authority):
            raise TaskDenied("authority_denied")
        check = self._operation(identity, resource="agent-task-identity", resource_tenant=identity.tenant,
                                classification="public")
        try:
            current = self._authority.authorize_operation(check)
            if self._claims(current) != identity:
                raise ValueError
        except Exception:
            raise TaskDenied("authority_denied") from None

    @staticmethod
    def _metadata(state):
        if state is None:
            return {}
        result = {"actor": state.identity.actor,
            "tenant": state.identity.tenant, "session": state.identity.session,
            "classification": state.taint.classification, "source_ids": sorted(state.taint.source_ids),
            "source_tenants": sorted(state.taint.source_tenants)}
        if isinstance(state, _Task):
            result["task_id"] = state.task_id
            if state.conversation is not None:
                result["conversation_id"] = state.conversation.conversation_id
        else:
            result["conversation_id"] = state.conversation_id
        return result

    def _event(self, phase, state=None, **fields):
        with self.engine.lock, self.engine.audit.atomic():
            self.engine.audit.append({"phase": phase, **self._metadata(state), **fields})

    def _retire(self, state):
        if isinstance(state, _Conversation):
            self._conversations.pop(id(state.permit), None)
            for key in [key for key, task in self._tasks.items() if task.conversation is state]:
                self._tasks.pop(key)
        elif state is not None:
            self._tasks.pop(id(state.permit), None)
        self._idle.notify_all()

    def _prune(self, now):
        for state in list(self._conversations.values()):
            if now >= state.expires_at and state.active_thread is None:
                self._close_persistent(state)
                self._retire(state)
        for key in [key for key, state in self._tasks.items() if now >= state.expires_at
                    and (state.conversation or state).active_thread is None]:
            self._tasks.pop(key)

    @staticmethod
    def _expiry(now, ttl_seconds):
        try:
            valid = type(ttl_seconds) in (int, float) and math.isfinite(ttl_seconds) and ttl_seconds > 0
            expires_at = now + ttl_seconds if valid else float("nan")
            if not valid or not math.isfinite(expires_at):
                raise ValueError
        except (OverflowError, TypeError, ValueError):
            raise ValueError("Context TTL must be finite and positive") from None
        return float(expires_at)

    def _conversation(self, permit, identity, now):
        state = self._conversations.get(id(permit)) if type(permit) is ConversationPermit else None
        if state is None or state.permit is not permit:
            self._deny(None, "invalid_conversation")
        if now >= state.expires_at:
            # TTL remains an admission deadline, not cancellation of an
            # already admitted callback. Do not prune its shared state while
            # an unrelated operation happens to inspect the expired registry.
            if state.active_thread is None:
                self._close_persistent(state)
                self._retire(state)
            self._deny(None, "conversation_expired")
        if state.identity != identity:
            self._deny(None, "conversation_denied")
        return state

    @staticmethod
    def _context_id(state):
        shared = state.conversation if isinstance(state, _Task) else state
        return shared.conversation_id if shared is not None and shared.persistent else None

    @staticmethod
    def _reference(value):
        return (type(value) is str and len(value) == 36 and value.startswith("ctx_")
                and all(char in "0123456789abcdef" for char in value[4:]))

    def _adopt_record(self, state, record, now, *, creating=False):
        """Merge a strictly validated store snapshot without lowering local taint."""
        try:
            if type(record) is not dict or not self._reference(record.get("id")):
                raise ValueError
            if not creating and record["id"] != state.conversation_id:
                raise ValueError
            expected = {name: getattr(state.identity, name)
                for name in ("actor", "session", "role", "tenant", "step_up")}
            if (record.get("identity") != expected or record.get("classification") not in _LABELS
                    or type(record.get("classification")) is not str
                    or type(record.get("version")) is not int or record["version"] < 1
                    or record.get("closed", False) is not False):
                raise ValueError
            for name in ("source_ids", "source_tenants", "protected_tenants"):
                values = record[name]
                if (type(values) is not list or any(not _identifier(value) for value in values)
                        or values != sorted(set(values))
                        or any(self._contains_credential(value) for value in values)):
                    raise ValueError
            expires, effective = record["expires_at"], record["effective_now"]
            if (type(expires) not in (int, float) or type(effective) not in (int, float)
                    or not math.isfinite(expires) or not math.isfinite(effective) or expires <= effective):
                raise ValueError
            deadline = now + (expires - effective)
            if not math.isfinite(deadline):
                raise ValueError
        except Exception:
            raise ConversationUnavailable("Stored conversation metadata is invalid") from None
        if creating:
            state.conversation_id = record["id"]
        if _LABELS[record["classification"]] > _LABELS[state.taint.classification]:
            state.taint.classification = record["classification"]
        for name in ("source_ids", "source_tenants", "protected_tenants"):
            getattr(state.taint, name).update(record[name])
        if state.taint.classification != "public":
            state.taint.protected_tenants.add(state.identity.tenant)
        state.expires_at = min(state.expires_at, deadline)

    def _context_error(self, state, error, *, shared=None):
        # Refusals invalidate the local conversation, while availability failures
        # close only the attempted task. No failure creates a replacement context.
        failure_state = state if isinstance(state, _Task) else None
        if isinstance(error, ConversationDenied):
            if shared is not None:
                self._retire(shared)
            code = ("conversation_expired" if getattr(error, "code", None) in
                {"context_expired", "context_closed", "expired", "closed"} else "conversation_denied")
        elif isinstance(error, (ConversationUnavailable, GuardUnavailable)):
            code = "guard_unavailable"
        elif isinstance(error, PermitRejected):
            code = "guard_denied"
        elif isinstance(error, TaskDenied):
            code = "authority_denied"
        else:
            code = "audit_unavailable"
        self._deny(failure_state, code)

    def _check_context_host(self, identity=None):
        if (not self.engine.available or self._context_authority is None
                or getattr(self.engine, "conversation_authority", None) is not self._context_authority):
            raise GuardUnavailable("Durable conversation authority is unavailable")
        self.engine._assert_policy()
        if identity is not None:
            self._authorize(identity)

    def _close_persistent(self, shared):
        if not shared.persistent:
            return
        try:
            with self.engine.lock, self.engine.audit.atomic():
                # Closing a host-held expired context reduces authority. It must
                # remain possible after that context's primary session expires.
                self._check_context_host()
                self._context_authority.close(shared.conversation_id, shared.identity)
                self.engine.audit.append({"phase": "agent_conversation_closed",
                    **self._metadata(shared), "reason": "local_expiry"})
        except Exception as error:
            if isinstance(error, ConversationDenied):
                self._retire(shared)
                return  # The durable authority already refuses this context.
            self._context_error(None, error, shared=shared)

    def _sync_context(self, state, *, write=False):
        shared = state.conversation if isinstance(state, _Task) else state
        if shared is None or not shared.persistent:
            return
        try:
            with self.engine.lock, self.engine.audit.atomic():
                self._check_context_host(state.identity)
                if write:
                    record = self._context_authority.raise_label(shared.conversation_id,
                        shared.identity, classification=shared.taint.classification,
                        source_ids=shared.taint.source_ids, source_tenants=shared.taint.source_tenants,
                        protected_tenants=shared.taint.protected_tenants)
                else:
                    record = self._context_authority.load(shared.conversation_id, shared.identity)
                self._adopt_record(shared, record, self._now())
                if (_LABELS[shared.taint.classification] > _LABELS[record["classification"]]
                        or any(not getattr(shared.taint, name) <= set(record[name])
                            for name in ("source_ids", "source_tenants", "protected_tenants"))):
                    # A prior failed attempt may have conservatively raised the
                    # local label. Make it durable before any later callback.
                    record = self._context_authority.raise_label(shared.conversation_id,
                        shared.identity, classification=shared.taint.classification,
                        source_ids=shared.taint.source_ids, source_tenants=shared.taint.source_tenants,
                        protected_tenants=shared.taint.protected_tenants)
                    self._adopt_record(shared, record, self._now())
                self.engine.audit.append({"phase": "agent_conversation_synchronized",
                    **self._metadata(shared), "context_version": record["version"]})
        except Exception as error:
            self._context_error(state, error, shared=shared)

    def _deny(self, state, code, **fields):
        self._retire(state)
        try:
            self._event("agent_task_block", state, code=code, **fields)
        except Exception:
            raise TaskDenied("audit_unavailable") from None
        raise TaskDenied(code) from None

    def _intent(self, state, phase, *, operation=None, **fields):
        # The context label describes already admitted input. Keep requested
        # resource metadata separate, including in a pre-reader refusal record.
        refusal_fields = {name: fields[name] for name in
            ("tool", "resource", "resource_classification", "resource_tenant") if name in fields}
        refusal_fields["intent_phase"] = phase
        try:
            with self.engine.lock, self.engine.audit.atomic():
                if not self.engine.available:
                    raise GuardUnavailable("Guard unavailable before task intent")
                self.engine._assert_policy()
                self._authorize(state.identity)
                if operation is not None:
                    self.engine.preflight(operation)
                self.engine.audit.append({"phase": phase, **self._metadata(state), **fields})
        except GuardUnavailable:
            self._deny(state, "guard_unavailable", **refusal_fields)
        except PermitRejected:
            self._deny(state, "guard_denied", **refusal_fields)
        except TaskDenied:
            self._deny(state, "authority_denied", **refusal_fields)
        except Exception:
            self._retire(state)
            raise TaskDenied("audit_unavailable") from None

    def issue_conversation(self, principal, *, context_classification="internal",
                           ttl_seconds=3600) -> ConversationPermit:
        """Bind a shared context to this exact authenticated session and tenant.

        Keep this permit in trusted host state. Expiry is an admission boundary,
        and pruning an expired conversation invalidates every associated task.
        """
        with self._lock:
            if type(context_classification) is not str or context_classification not in _LABELS:
                raise ValueError("Use a trusted initial conversation classification")
            identity = self._claims(principal)
            now = self._now()
            expires_at = self._expiry(now, ttl_seconds)
            self._prune(now)
            if len(self._conversations) >= self._max_active:
                self._deny(None, "capacity")
            permit = ConversationPermit()
            state = _Conversation(permit, secrets.token_hex(16), identity,
                _Taint(context_classification,
                    protected_tenants={identity.tenant} if context_classification != "public" else set()),
                expires_at)
            if self._context_authority is None:
                self._intent(state, "agent_conversation_issued", ttl_seconds=float(ttl_seconds))
            else:
                state.persistent = True
                try:
                    with self.engine.lock, self.engine.audit.atomic():
                        self._check_context_host(identity)
                        record = self._context_authority.create(identity,
                            classification=context_classification, ttl_seconds=ttl_seconds)
                        self._adopt_record(state, record, self._now(), creating=True)
                        self.engine.audit.append({"phase": "agent_conversation_issued",
                            **self._metadata(state), "ttl_seconds": float(ttl_seconds),
                            "context_version": record["version"], "persistent": True})
                except Exception as error:
                    self._context_error(None, error)
            self._conversations[id(permit)] = state
            return permit

    def conversation_reference(self, permit) -> str:
        """Return durable metadata only to the trusted host, never to a model.

        A reference is not a bearer credential. Resumption also requires the
        exact currently authenticated identity recorded by the durable store.
        """
        with self._lock:
            state = self._conversations.get(id(permit)) if type(permit) is ConversationPermit else None
            if state is None or state.permit is not permit:
                self._deny(None, "invalid_conversation")
            state = self._conversation(permit, state.identity, self._now())
            if not state.persistent:
                self._deny(None, "guard_unavailable")
            self._sync_context(state)
            self._intent(state, "agent_conversation_reference")
            return state.conversation_id

    def resume_conversation(self, principal, reference) -> ConversationPermit:
        """Resume a previously issued durable context; never create on a miss."""
        with self._lock:
            if self._context_authority is None:
                self._deny(None, "guard_unavailable")
            if not self._reference(reference):
                self._deny(None, "invalid_conversation")
            identity = self._claims(principal)
            now = self._now()
            self._prune(now)
            for current in self._conversations.values():
                if current.persistent and current.conversation_id == reference:
                    if current.identity != identity:
                        self._deny(None, "conversation_denied")
                    self._sync_context(current)
                    self._intent(current, "agent_conversation_resumed")
                    return current.permit
            if len(self._conversations) >= self._max_active:
                self._deny(None, "capacity")
            permit = ConversationPermit()
            state = _Conversation(permit, reference, identity, _Taint("public"),
                float("inf"), persistent=True)
            try:
                with self.engine.lock, self.engine.audit.atomic():
                    self._check_context_host(identity)
                    record = self._context_authority.load(reference, identity)
                    self._adopt_record(state, record, self._now())
                    self.engine.audit.append({"phase": "agent_conversation_resumed",
                        **self._metadata(state), "context_version": record["version"], "persistent": True})
            except Exception as error:
                self._context_error(None, error)
            self._conversations[id(permit)] = state
            return permit

    def issue_task(self, principal, *, readable: set[str], destinations: set[str],
                   tools=frozenset({"read"}), context_classification=None,
                   ttl_seconds=60, max_calls=16, conversation=None) -> TaskPermit:
        """Issue only from trusted host policy, never from model-selected scope."""
        with self._lock:
            if self._context_authority is not None and conversation is None:
                self._deny(None, "invalid_conversation")
            if type(max_calls) is not int or max_calls <= 0:
                raise ValueError("Task TTL and call count must be finite and positive")
            if ((context_classification is not None and (type(context_classification) is not str
                         or context_classification not in _LABELS))
                    or type(readable) not in (set, frozenset)
                    or type(destinations) not in (set, frozenset)
                    or type(tools) not in (set, frozenset)
                    or any(type(item) is not str for scope in (readable, destinations, tools) for item in scope)):
                raise ValueError("Use trusted task classification and explicit registered ID sets")
            identity = self._claims(principal)
            now = self._now()
            expires_at = self._expiry(now, ttl_seconds)
            shared = self._conversation(conversation, identity, now) if conversation is not None else None
            self._prune(now)
            if len(self._tasks) >= self._max_active:
                self._deny(None, "capacity")
            if not readable <= self._resources.keys():
                self._deny(None, "resource_denied")
            if not destinations <= self._destinations.keys():
                self._deny(None, "destination_denied")
            if not tools <= _TOOLS:
                self._deny(None, "tool_denied")
            if shared is not None:
                self._sync_context(shared)
            classification = context_classification or (shared.taint.classification if shared else "internal")
            taint = shared.taint if shared else _Taint(classification)
            if _LABELS[classification] > _LABELS[taint.classification]:
                taint.classification = classification
            if taint.classification != "public":
                taint.protected_tenants.add(identity.tenant)
            if shared is not None:
                self._sync_context(shared, write=True)
                expires_at = min(expires_at, shared.expires_at)
            permit = TaskPermit()
            state = _Task(permit, secrets.token_hex(16), identity, frozenset(readable),
                frozenset(destinations), frozenset(tools), taint, expires_at, max_calls, conversation=shared)
            self._intent(state, "agent_task_issued", readable=sorted(state.readable),
                destinations=sorted(state.destinations), tools=sorted(state.tools),
                ttl_seconds=float(ttl_seconds), max_calls=max_calls)
            self._tasks[id(permit)] = state
            return permit

    def _guard_failure(self, state, error):
        if isinstance(error, ReleaseUncertain):
            self._retire(state)
            try:
                self._event("agent_task_delivery_unknown", state, code="delivery_unknown")
            except Exception:
                pass
            # Legacy HTTP peers can put arbitrary bytes in protocol errors.
            # Keep the post-request outcome distinct without displaying the
            # original exception chain at the untrusted tool boundary.
            raise ReleaseUncertain("Registered tool delivery or response did not complete safely") from None
        self._deny(state, "guard_unavailable")

    def call(self, grant, tool: str, args: dict, *, cancellation: CancellationToken | None = None):
        """Run a tool; read/model return bytes, send returns transport metadata.

        TaskDenied means no authorized tool result was returned. ReleaseUncertain
        remains a distinct exception: a transport may already have emitted bytes.
        TTL is an admission deadline; admitted in-flight work may finish later.
        A host-only cancellation token is supported for registered HTTP(S) model
        and send calls. It is never taken from the model's argument dictionary.
        """
        with self._lock:
            while True:
                state = self._tasks.get(id(grant)) if type(grant) is TaskPermit else None
                if state is None or state.permit is not grant:
                    self._deny(None, "invalid_task")
                scope = state.conversation or state
                if scope.active_thread is None:
                    scope.active_thread = threading.get_ident()
                    break
                if scope.active_thread == threading.get_ident():
                    # Registered callbacks must not reenter a held scope.
                    # Fail without retiring the enclosing admitted operation.
                    raise TaskDenied("invalid_task") from None
                self._idle.wait()
        try:
            return self._call_serialized(grant, tool, args, cancellation=cancellation)
        finally:
            with self._lock:
                scope.active_thread = None
                self._idle.notify_all()

    def _read_registered(self, state, resource):
        """Release only the gate mutex around the host's registered reader.

        The caller owns the task/conversation scope throughout. It holds one
        gate acquisition; no engine, audit or authority lease covers this
        callback. Always reacquire before examining or retiring local state.
        """
        failed, payload = False, None
        self._lock.release()
        try:
            payload = resource.reader()
        except Exception:
            failed = True
        finally:
            self._lock.acquire()
        if self._tasks.get(id(state.permit)) is not state:
            self._deny(state, "invalid_task")
        shared = state.conversation
        if shared is not None and (self._conversations.get(id(shared.permit)) is not shared
                                   or shared.identity != state.identity):
            self._deny(state, "invalid_conversation")
        if failed:
            self._deny(state, "read_failed")
        return payload

    def _registered_target(self, state, destination, payload, *, planning=False):
        def refuse(code):
            if planning: raise TaskDenied(code) from None
            self._deny(state, code)
        backend = self._registered_send_backend
        if "read" not in state.tools or "send" not in state.tools:
            refuse("tool_denied")
        try:
            if (backend.engine is not self.engine or backend.binding_ref != self._send_backend_binding
                    or backend.destinations != dict(self._send_backend_destinations)):
                raise GuardUnavailable("Registered task output configuration changed")
            raw = self._send_backend_resolve(destination, payload)
            if type(raw) is not RegisteredSendTarget: raise RegisteredSendRejected()
            target = RegisteredSendTarget(raw.resource, raw.tenant, raw.classification, raw.destination)
        except RegisteredSendRejected:
            refuse("resource_denied")
        except Exception as error:
            if planning: raise TaskDenied("guard_unavailable") from None
            self._guard_failure(state, error)
        resource = self._resources.get(target.resource)
        if (target.destination != destination or target.resource not in state.readable or resource is None
                or resource.name != target.resource or resource.tenant != target.tenant
                or resource.classification != target.classification
                or self._destinations[destination] != self._send_backend_destinations[destination]):
            refuse("resource_denied")
        return target, resource

    @staticmethod
    def _taint_snapshot(taint):
        return (taint.classification, tuple(sorted(taint.source_ids)), tuple(sorted(taint.source_tenants)),
            tuple(sorted(taint.protected_tenants)))

    @staticmethod
    def _send_policy(state):
        return (state.identity, state.readable, state.destinations, state.tools, state.max_calls, state.conversation)

    @staticmethod
    def _detached_preview(preview, *, plan_binding=None):
        target, call = preview.target, preview.task_call
        return RegisteredSendPreview(RegisteredSendCall(call.task_id, call.call_index),
            RegisteredSendTarget(target.resource, target.tenant, target.classification, target.destination),
            Operation(**asdict(preview.operation)), preview.payload, preview.gate_binding, preview.backend_binding,
            preview.plan_binding if plan_binding is None else plan_binding, preview.admission_deadline,
            preview.remaining_seconds, preview.taint_snapshot)

    @contextmanager
    def _idle_registered_scope(self, state):
        scope = state.conversation or state
        if scope.active_thread is not None: raise TaskDenied("invalid_task") from None
        owner = threading.get_ident(); scope.active_thread = owner
        try: yield
        finally:
            if scope.active_thread == owner:
                scope.active_thread = None; self._idle.notify_all()

    def _registered_preview(self, state, destination, payload):
        """Plan without consuming a call or raising new shared/source taint."""
        now = self._now()
        if now >= state.expires_at: raise TaskDenied("task_expired") from None
        if state.calls >= state.max_calls: raise TaskDenied("call_limit") from None
        shared = state.conversation
        if shared is not None and (self._conversations.get(id(shared.permit)) is not shared
                or shared.identity != state.identity or now >= shared.expires_at):
            raise TaskDenied("conversation_denied") from None
        if (type(destination) is not str or destination not in state.destinations
                or destination not in self._send_backend_ids): raise TaskDenied("destination_denied") from None
        if type(payload) is not bytes: raise TaskDenied("invalid_arguments") from None
        if len(payload) > self._max_bytes: raise TaskDenied("buffer_limit") from None
        if self._contains_credential(payload): raise TaskDenied("credential_boundary") from None
        target, resource = self._registered_target(state, destination, payload, planning=True)
        taint = _Taint(state.taint.classification, set(state.taint.source_ids), set(state.taint.source_tenants), set(state.taint.protected_tenants))
        deadline = state.expires_at
        try:
            with self.engine.lock, self.engine.audit.atomic():
                self._authorize(state.identity)
                if shared is not None and shared.persistent:
                    # Reuse the original durable record validator on a copy;
                    # planning must not teach/raise the real conversation.
                    clone = _Conversation(shared.permit, shared.conversation_id, shared.identity, taint,
                        shared.expires_at, persistent=True)
                    self._check_context_host(state.identity)
                    record = self._context_authority.load(shared.conversation_id, shared.identity)
                    self._adopt_record(clone, record, now)
                    deadline = min(deadline, clone.expires_at)
                if now >= deadline: raise TaskDenied("task_expired")
                if taint.classification != "public" and taint.protected_tenants - {state.identity.tenant}:
                    raise TaskDenied("resource_denied")
                read = self._operation(state.identity, resource=resource.name, resource_tenant=resource.tenant,
                    classification=resource.classification, context_id=self._context_id(state))
                self.engine.preflight(read)
                if _LABELS[resource.classification] > _LABELS[taint.classification]: taint.classification = resource.classification
                taint.source_ids.add(resource.name); taint.source_tenants.add(resource.tenant)
                if resource.classification != "public": taint.protected_tenants.add(resource.tenant)
                op = self._operation(state.identity, resource=resource.name, resource_tenant=resource.tenant,
                    classification=taint.classification, action="export", destination=destination,
                    destination_trusted=self._destinations[destination].trusted, source_bytes=len(payload),
                    context_id=self._context_id(state))
                self.engine.preflight(op)
        except TaskDenied: raise
        except Exception: raise TaskDenied("guard_unavailable") from None
        return RegisteredSendPreview(RegisteredSendCall(state.task_id, state.calls + 1), target, op, payload,
            self._send_gate_binding, self._send_backend_binding, None, deadline, deadline - now, self._taint_snapshot(taint))

    def _send_plan_matches(self, record, state, preview):
        if record is None: return False
        _plan, saved, policy = record
        return (policy == self._send_policy(state) and saved.task_call == preview.task_call
            and saved.target == preview.target and saved.operation == preview.operation and saved.payload == preview.payload
            and saved.gate_binding == preview.gate_binding and saved.backend_binding == preview.backend_binding
            and saved.taint_snapshot == preview.taint_snapshot and preview.admission_deadline <= saved.admission_deadline)

    def prepare_registered_send(self, grant, destination, payload):
        """Trusted-host, bounded one-plan slot for this live opaque TaskPermit."""
        self._registered_planning_caller()
        with self._lock:
            state = self._tasks.get(id(grant)) if type(grant) is TaskPermit else None
            if state is None or state.permit is not grant or self._registered_send_backend is None:
                raise TaskDenied("invalid_task") from None
            with self._idle_registered_scope(state):
                preview = self._registered_preview(state, destination, payload)
                if self._send_plan_matches(state.send_plan, state, preview): return state.send_plan[0]
                token = secrets.token_hex(32)
                saved = RegisteredSendPreview(preview.task_call, preview.target, preview.operation, preview.payload,
                    preview.gate_binding, preview.backend_binding, token, preview.admission_deadline,
                    preview.remaining_seconds, preview.taint_snapshot)
                plan = object.__new__(RegisteredSendPlan)
                object.__setattr__(plan, "_issuer", self); object.__setattr__(plan, "_permit", grant)
                object.__setattr__(plan, "_public", json.dumps({"plan_binding": token, "gate_binding": self._send_gate_binding,
                    "next_call_index": saved.task_call.call_index, "payload_bytes": len(payload),
                    "admission_deadline": saved.admission_deadline, "metadata_is_not_authority": True}, sort_keys=True))
                state.send_plan = (plan, saved, self._send_policy(state))
                return plan

    @contextmanager
    def registered_send_plan_guard(self, plan):
        """Acquire before management/Registry leases; reserve only idle scope."""
        self._registered_planning_caller()
        with self._lock:
            if type(plan) is not RegisteredSendPlan: raise TaskDenied("invalid_task") from None
            try: issuer, permit = plan._issuer, plan._permit
            except Exception: raise TaskDenied("invalid_task") from None
            state = self._tasks.get(id(permit)) if type(permit) is TaskPermit else None
            if (type(plan) is not RegisteredSendPlan or issuer is not self or state is None or state.permit is not permit
                    or state.send_plan is None or state.send_plan[0] is not plan): raise TaskDenied("invalid_task") from None
            with self._idle_registered_scope(state):
                saved = state.send_plan[1]
                current = self._registered_preview(state, saved.target.destination, saved.payload)
                if not self._send_plan_matches(state.send_plan, state, current): raise TaskDenied("invalid_task") from None
                yield self._detached_preview(current, plan_binding=saved.plan_binding)

    def _registered_planning_caller(self):
        # Planning must precede the original Engine/Registry leases, never
        # nest them in reverse order or adopt an unleased caller transaction.
        for owner in (self.engine, self.engine.audit, self._authority):
            lock = getattr(owner, "lock", None)
            if lock is not None and lock._is_owned(): raise TaskDenied("guard_unavailable") from None
            if lock is not None and lock.acquire(blocking=False):
                try:
                    db = getattr(owner, "db", None)
                    if db is not None and db.in_transaction: raise TaskDenied("guard_unavailable")
                finally: lock.release()

    def validate_registered_send_call(self, task_call, operation, payload, *, backend):
        """Pure actual-call evidence. Correlation values alone are insufficient."""
        if (not self._lock._is_owned() or type(task_call) is not RegisteredSendCall or type(operation) is not Operation
                or type(payload) is not bytes or backend is not self._registered_send_backend):
            raise TaskDenied("invalid_task") from None
        for state in self._tasks.values():
            current = state.active_send
            if (current is not None and state.task_id == task_call.task_id and state.calls == task_call.call_index
                    and (state.conversation or state).active_thread == threading.get_ident()
                    and current.task_call == task_call and current.operation == operation and current.payload == payload
                    and current.gate_binding == self._send_gate_binding and current.backend_binding == self._send_backend_binding):
                return self._detached_preview(current)
        raise TaskDenied("invalid_task") from None

    def _send_registered(self, state, grant, destination, payload, cancellation, *, admitted_at):
        """The caller retains its admitted task/conversation serialization."""
        backend = self._registered_send_backend
        target, resource = self._registered_target(state, destination, payload)
        state.calls += 1
        preflight = self._operation(state.identity, resource=resource.name, resource_tenant=resource.tenant,
            classification=resource.classification, context_id=self._context_id(state))
        # Authorization precedes shared taint, exactly as for a registered read.
        # The reader need not have been invoked: these are finite registered bytes.
        self._intent(state, "agent_task_read_intent", operation=preflight, tool="send", resource=resource.name,
            resource_classification=resource.classification, resource_tenant=resource.tenant)
        if _LABELS[resource.classification] > _LABELS[state.taint.classification]:
            state.taint.classification = resource.classification
        state.taint.source_ids.add(resource.name)
        state.taint.source_tenants.add(resource.tenant)
        if resource.classification != "public": state.taint.protected_tenants.add(resource.tenant)
        self._sync_context(state, write=True)
        op = self._operation(state.identity, resource=resource.name, resource_tenant=resource.tenant,
            classification=state.taint.classification, action="export", destination=destination,
            destination_trusted=self._destinations[destination].trusted, source_bytes=len(payload),
            context_id=self._context_id(state))
        self._intent(state, "agent_task_call", operation=op, tool="send", resource=resource.name,
            destination=destination, bytes=len(payload))
        admitted_identity, index = state.identity, state.calls
        op_snapshot = asdict(op)
        task_call = RegisteredSendCall(state.task_id, index)
        deadline = min(state.expires_at, state.conversation.expires_at if state.conversation else state.expires_at)
        preview = RegisteredSendPreview(task_call, target, op, payload, self._send_gate_binding,
            self._send_backend_binding, None, deadline, max(0., deadline - admitted_at), self._taint_snapshot(state.taint))
        if self._send_plan_matches(state.send_plan, state, preview):
            preview = self._detached_preview(preview, plan_binding=state.send_plan[1].plan_binding)
        state.active_send = preview

        def final_task_check():
            # No clock, database, resolver or audit work here. TTL was checked
            # at admission; the Engine still supplies all live final guards.
            scope = state.conversation or state
            current = self._resources.get(target.resource)
            if (not self._lock._is_owned() or self._tasks.get(id(grant)) is not state or state.permit is not grant
                    or state.identity != admitted_identity or state.calls != index
                    or scope.active_thread != threading.get_ident()
                    or self._registered_send_backend is not backend or asdict(op) != op_snapshot
                    or "read" not in state.tools or "send" not in state.tools
                    or destination not in state.destinations or target.resource not in state.readable
                    or current is None or current.name != target.resource or current.tenant != target.tenant
                    or current.classification != target.classification
                    or self._destinations.get(destination) != self._send_backend_destinations[destination]
                    or _LABELS[state.taint.classification] > _LABELS[op.classification]
                    or state.taint.protected_tenants - {state.identity.tenant}
                    or state.conversation is not None and self._conversations.get(id(state.conversation.permit)) is not state.conversation):
                raise TaskDenied("resource_denied") from None

        try:
            decision, result = self._send_backend_send(target, op, payload, task_call=task_call,
                before_emit=final_task_check, cancellation=cancellation)
        except TaskDenied as error:
            self._deny(state, error.code)
        except Exception as error:
            self._guard_failure(state, error)
        finally:
            state.active_send = None
        if type(decision) is not Decision:
            self._guard_failure(state, GuardUnavailable("Registered output returned invalid decision metadata"))
        if not decision.allowed: self._deny(state, "guard_denied")
        if (type(result) is not dict or set(result) != {"receiver_status", "bytes_sent"}
                or type(result["receiver_status"]) is not int or result["receiver_status"] != 200
                or type(result["bytes_sent"]) is not int or result["bytes_sent"] != len(payload)):
            self._guard_failure(state, ReleaseUncertain("Registered output completion metadata is unavailable"))
        return result

    def _call_serialized(self, grant, tool, args, *, cancellation):
        """Admission and completion under the gate; reader retains its scope."""
        with self._lock:
            state = self._tasks.get(id(grant)) if type(grant) is TaskPermit else None
            if state is None or state.permit is not grant:
                self._deny(None, "invalid_task")
            try:
                now = self._now()
            except TaskDenied:
                self._deny(state, "clock_error")
            if state.conversation is not None:
                shared = state.conversation
                if now >= shared.expires_at:
                    self._close_persistent(shared)
                    self._retire(shared)
                    self._deny(state, "conversation_expired")
                if self._conversations.get(id(shared.permit)) is not shared or shared.identity != state.identity:
                    self._deny(state, "invalid_conversation")
                self._sync_context(state)
            if now >= state.expires_at:
                self._deny(state, "task_expired")
            if state.calls >= state.max_calls:
                self._deny(state, "call_limit")
            if type(tool) is not str or tool not in _TOOLS or tool not in state.tools:
                self._deny(state, "tool_denied")
            if type(args) is not dict or any(type(key) is not str for key in args):
                self._deny(state, "invalid_arguments")
            arguments = args.copy()
            required = {"resource"} if tool == "read" else {"destination", "data"}
            if set(arguments) != required:
                self._deny(state, "invalid_arguments")
            if cancellation is not None:
                if type(cancellation) is not CancellationToken or tool not in ("send", "model"):
                    self._deny(state, "invalid_arguments")
                if cancellation.is_cancelled:
                    self._deny(state, "guard_unavailable")
            if tool == "read":
                name = arguments["resource"]
                if not _identifier(name):
                    self._deny(state, "invalid_arguments")
                if name not in state.readable or name not in self._resources:
                    self._deny(state, "resource_denied")
                resource = self._resources[name]
                state.calls += 1
                preflight = self._operation(state.identity, resource=resource.name,
                    resource_tenant=resource.tenant, classification=resource.classification,
                    context_id=self._context_id(state))
                # A statically forbidden source has not entered this context.
                # Authorize and durably record that admission before changing
                # shared taint; otherwise a failed probe poisons later tasks.
                self._intent(state, "agent_task_read_intent", operation=preflight,
                    tool="read", resource=name, resource_classification=resource.classification,
                    resource_tenant=resource.tenant)
                if _LABELS[resource.classification] > _LABELS[state.taint.classification]:
                    state.taint.classification = resource.classification
                state.taint.source_ids.add(name)
                state.taint.source_tenants.add(resource.tenant)
                if resource.classification != "public":
                    state.taint.protected_tenants.add(resource.tenant)
                self._sync_context(state, write=True)
                # Context persistence may wait behind another worker. Recheck
                # current policy/session/resource admission before the reader,
                # preserving the committed label if this second check refuses.
                self._intent(state, "agent_task_call", operation=preflight,
                    tool="read", resource=name, resource_classification=resource.classification,
                    resource_tenant=resource.tenant)
                payload = self._read_registered(state, resource)
                if type(payload) is not bytes:
                    self._deny(state, "read_failed")
                if len(payload) > self._max_bytes:
                    self._deny(state, "buffer_limit")
                if self._contains_credential(payload):
                    self._deny(state, "credential_boundary")
                op = self._operation(state.identity, resource=resource.name,
                    resource_tenant=resource.tenant, classification=resource.classification,
                    source_bytes=len(payload), context_id=self._context_id(state))
                try:
                    decision, result = self.engine.perform(op, payload, lambda data: data)
                except Exception as error:
                    self._guard_failure(state, error)
                if not decision.allowed:
                    self._deny(state, "guard_denied")
                if type(result) is not bytes:
                    self._deny(state, "guard_unavailable")
                return result

            destination, payload = arguments["destination"], arguments["data"]
            if not _identifier(destination) or type(payload) is not bytes:
                self._deny(state, "invalid_arguments")
            if destination not in state.destinations or destination not in self._destinations:
                self._deny(state, "destination_denied")
            if len(payload) > self._max_bytes:
                self._deny(state, "buffer_limit")
            if self._contains_credential(payload):
                self._deny(state, "credential_boundary")
            if state.taint.classification != "public" and state.taint.protected_tenants - {state.identity.tenant}:
                self._deny(state, "resource_denied")
            if self._registered_send_backend is not None and destination in self._send_backend_ids:
                if tool != "send" or destination in self._https_ids:
                    self._deny(state, "tool_denied")
                return self._send_registered(state, grant, destination, payload, cancellation, admitted_at=now)
            state.calls += 1
            op = self._operation(state.identity, resource="agent-task-" + state.task_id,
                resource_tenant=state.identity.tenant, classification=state.taint.classification,
                action="export", destination=destination,
                destination_trusted=self._destinations[destination].trusted, source_bytes=len(payload),
                context_id=self._context_id(state))
            self._intent(state, "agent_task_call", operation=op, tool=tool, destination=destination,
                         bytes=len(payload))
            try:
                if destination in self._https_ids:
                    options = {} if cancellation is None else {"cancellation": cancellation}
                    decision, result = self._https_exchange.request(op, payload, **options)
                    if decision.allowed and (type(result) is not bytes or len(result) > self._max_bytes):
                        raise ReleaseUncertain("Registered HTTPS response did not complete safely")
                    if decision.allowed and tool == "send":
                        result = {"receiver_status": 200, "bytes_sent": len(payload)}
                else:
                    options = {} if cancellation is None else {"cancellation": cancellation}
                    decision, result = (self._exchange.request(op, payload, **options) if tool == "model"
                                        else self._sender.send(op, payload, **options))
            except Exception as error:
                self._guard_failure(state, error)
            if not decision.allowed:
                self._deny(state, "guard_denied")
            if tool == "model" and (type(result) is not bytes or len(result) > self._max_bytes
                    or self._contains_credential(result)):
                self._guard_failure(state, ReleaseUncertain("Registered model response did not complete safely"))
            return result
