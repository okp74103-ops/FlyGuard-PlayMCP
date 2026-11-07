"""Explicit loopback entry point for a preassembled experimental collection plane.

This source-checkout adapter borrows the real TaskGate and capture sampler. It
does not provision identities, learn normal traffic or close borrowed databases.
Management HTTP requires a separate explicit pre-start bind. The experimental ``attacklab`` components are lazy
imports; they are not part of the existing installed-package/ZIP contract.

The caller exclusively lends the sampler lifecycle while this host is running.
Its start counter is an observation, not an unforgeable ownership capability.
Task/conversation permits retain the Core's existing TTL and capacity lifecycle:
there is no public retirement API and this adapter never edits its task maps.
An optional borrowed IPControl/HTTPIPObservation pair supplies process-local
manual IP/session holds and advisory observation. It does not join automatic
shared IPAdmission/peer recovery. An explicit pre-start bind may expose the
existing authenticated operator library on this loopback listener. Forwarded
addresses follow only the observer's explicit trusted-proxy policy. None of
these observations are authenticated people or gateway-wide/OS-wide coverage.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import math
import os
import re
import socket
import threading
import time
from types import MappingProxyType
import weakref

from .agent_tasks import AgentTaskGate, AgentResource, TaskDenied
from .cancellation import CancellationToken
from .client_ip import ClientIP, ClientIPResolver
from .conversations import ConversationRegistry
from .engine import GuardEngine, ReleaseUncertain
from .ip_control import IPControl, IPControlConfig, IPControlDenied, IPControlUnavailable
from .ip_http import HTTPIPObservation
from .ip_watch import IPWatcher, IPWatchConfig
from .sessions import SessionIdentity, SessionRegistry


_ROUTE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_PATH = re.compile(r"/send/([A-Za-z0-9][A-Za-z0-9_-]{0,127})\Z")
_BEARER = re.compile(r"Bearer ([A-Za-z0-9._~-]{1,4096})\Z")
_CONTROL_PATH = "/manage/ip-control"
_CONTROL_BODY_LIMIT = 4096
_LABELS = frozenset({"public", "internal", "restricted"})
_OWNERS_LOCK = threading.Lock()
_OWNERS = {}
_MAX_HOSTS = 256
_SOCKET_SECONDS = 2.0


class CollectionHostRejected(ValueError):
    def __init__(self):
        super().__init__("Collection host configuration or lifecycle request is invalid.")


class CollectionHostUnavailable(RuntimeError):
    def __init__(self):
        super().__init__("Collection host is unavailable; no successful delivery is asserted.")


def _positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _timeout(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 30:
        raise CollectionHostRejected() from None
    return float(value)


def _identifier(value):
    return (type(value) is str and 0 < len(value) <= 256
            and not any(ord(char) < 32 or ord(char) == 127 for char in value))


@dataclass(frozen=True, repr=False)
class CollectionSendRoute:
    """Server-owned finite output, never a client approval or task capability."""
    resource: str
    destination: str
    payload: bytes

    def __post_init__(self):
        if (not _identifier(self.resource) or not _identifier(self.destination)
                or type(self.payload) is not bytes or len(self.payload) > 1024 * 1024):
            raise CollectionHostRejected() from None

    def __repr__(self):
        return "CollectionSendRoute(<registered-finite-output>)"


@dataclass(repr=False)
class _IPRequest:
    """Bounded request-local diagnostics; never a principal/cancellation cap."""
    started: bool = False
    client: object = None
    observation_ticket: object = None
    principal: object = None
    operation: str = "other"
    requested: int = 0
    released: int | None = 0
    status: int = 503
    code: str | None = None
    management: bool = False


def _control_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result: raise ValueError
            result[key] = value
        return result
    def finite(value):
        result = float(value)
        if not math.isfinite(result): raise ValueError
        return result
    def constant(_value): raise ValueError
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
            parse_float=finite, parse_constant=constant)
        if type(result) is not dict: raise ValueError
        return result
    finally:
        del raw


def _management_outcome(status, *, result=None, unknown=False):
    return {"status": status, "control_outcome_unknown": unknown, "result": result}


class _InputBudget(io.RawIOBase):
    """Bound input reads without taking ownership of the borrowed socket."""

    def __init__(self, connection, deadline):
        super().__init__()
        self._connection = connection
        self._deadline = deadline

    def readable(self):
        return True

    def check(self):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP input read deadline exceeded") from None
        return remaining

    def readinto(self, buffer):
        if self.closed:
            raise ValueError("read of closed input")
        if not len(buffer):
            return 0
        remaining = self.check()
        try:
            self._connection.settimeout(remaining)
            count = self._connection.recv_into(buffer)
        finally:
            # Responses and native transport keep their original timeouts.
            self._connection.settimeout(_SOCKET_SECONDS)
        self.check()
        return count


class _Server(HTTPServer):
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, owner, port):
        self.owner = owner
        # Construction of CollectionSendHost never constructs this socket.
        super().__init__(("127.0.0.1", port), _Handler, bind_and_activate=False)
        self.timeout = .05

    def process_request(self, request, client_address):
        # Reserve a finite worker slot before creating a handler thread, so
        # even slow header readers count against the dispatch bound.
        self.owner._dispatch(self, request, client_address)

    def handle_error(self, request, client_address):
        self.owner._failure("http_worker_failed")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def handle_one_request(self):
        self._host_ip_request = _IPRequest() if self.server.owner._ip_control is not None else None
        try:
            return super().handle_one_request()
        finally:
            request = self._host_ip_request
            if request is not None and self._is_management():
                # A parsed exact management path may time out in its headers.
                request.management = True
            if request is not None and not request.management and getattr(self, "raw_requestline", b""):
                if not request.started:
                    self.server.owner._observe_begin(request, self.client_address[0], {}, None, "OTHER")
                self.server.owner._observe_finish(request)
            self._host_ip_request = None

    def parse_request(self):
        parsed = super().parse_request()
        if parsed:
            self._input_budget.check()
        request = self._host_ip_request
        if parsed and request is not None:
            if self._is_management():
                request.management = True
            else:
                self.server.owner._observe_begin(request, self.client_address[0], self.headers, self.path, self.command)
        return parsed

    def _is_management(self):
        return (getattr(self, "path", None) == _CONTROL_PATH
                and self.server.owner._operator_control is not None)

    def setup(self):
        deadline = time.monotonic() + _SOCKET_SECONDS
        self.request.settimeout(_SOCKET_SECONDS)
        super().setup()
        self.rfile.close()
        self._input_budget = _InputBudget(self.connection, deadline)
        self.rfile = io.BufferedReader(self._input_budget)

    def version_string(self):
        return "FlyGuard"

    def log_message(self, *_args):
        pass

    def _reply(self, status, body):
        self.close_connection = True
        request = getattr(self, "_host_ip_request", None)
        if request is not None:
            # These bytes describe the registered data sink, not this JSON
            # response. A failed frontend write cannot undo its known receipt.
            request.status, request.released = status, body["released_bytes"]
            request.code = body["status"]
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def send_error(self, code, message=None, explain=None):
        # The base parser may include untrusted request text in its message.
        # Never echo it, or the default HTML error page, to callers or logs.
        if self._is_management():
            self._reply_management(code, _management_outcome("invalid_management_request"))
        else:
            self._reply(code, _outcome("invalid_request", 0))

    def _reply_management(self, status, body):
        # Administrative metadata is not a registered data-sink receipt. Do
        # not feed its bytes, effect uncertainty or identity into IPWatcher.
        self.close_connection = True
        request = getattr(self, "_host_ip_request", None)
        if request is not None: request.management = True
        raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(raw)

    def _management_post(self):
        owner = self.server.owner
        with owner._lock: owner._management_counts["routed_requests"] += 1
        raw = body = bearer = values = credential = None
        try:
            hosts = self.headers.get_all("Host", [])
            origins = self.headers.get_all("Origin", [])
            lengths = self.headers.get_all("Content-Length", [])
            types = self.headers.get_all("Content-Type", [])
            if (hosts != ["127.0.0.1:" + str(self.server.server_port)]
                    or len(origins) > 1 or origins and origins != ["http://" + hosts[0]]
                    or self.headers.get_all("Transfer-Encoding", []) or self.headers.get_all("Expect", [])
                    or len(lengths) != 1 or re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0]) is None
                    or int(lengths[0]) > _CONTROL_BODY_LIMIT or len(types) != 1
                    or types[0] not in ("application/json", "application/json; charset=utf-8")):
                raise ValueError
            raw = self.rfile.read(int(lengths[0]))
            self._input_budget.check()
            if len(raw) != int(lengths[0]): raise ValueError
            body = _control_json(raw)
            values = self.headers.get_all("Authorization", [])
            credential = _BEARER.fullmatch(values[0]) if len(values) == 1 else None
            if credential is None or len(credential.group(1)) > 2048:
                self._reply_management(401, _management_outcome("unauthorized")); return
            bearer = credential.group(1)
            status, result = owner._manage(bearer, body)
            self._reply_management(status, result)
        except (ValueError, UnicodeError, RecursionError):
            self._reply_management(400, _management_outcome("invalid_management_request"))
        finally:
            raw = body = bearer = values = credential = None

    def do_POST(self):
        owner = self.server.owner
        if self._is_management():
            self._management_post(); return
        match = _PATH.fullmatch(self.path)
        if match is None:
            # A finite rejected-route body can otherwise arrive after close
            # and reset the connection before the peer reads the legacy400.
            # Discard only unambiguous bounded framing, under the same input
            # deadline; never parse it or enter authentication/application I/O.
            lengths = self.headers.get_all("Content-Length", [])
            if (not self.headers.get_all("Transfer-Encoding", []) and len(lengths) == 1
                    and re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0]) is not None
                    and int(lengths[0]) <= _CONTROL_BODY_LIMIT):
                self.rfile.read(int(lengths[0]))
                self._input_budget.check()
            self._reply(400, _outcome("invalid_request", 0)); return
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        lengths = self.headers.get_all("Content-Length", [])
        if (hosts != ["127.0.0.1:" + str(self.server.server_port)]
                or self.headers.get_all("Transfer-Encoding", [])
                or len(lengths) > 1 or lengths and lengths != ["0"]
                or len(origins) > 1 or origins and origins != ["http://" + hosts[0]]
                or self.headers.get_all("Expect", [])):
            self._reply(400, _outcome("invalid_request", 0)); return
        route_name = match.group(1)
        if route_name not in owner._routes:
            self._reply(404, _outcome("not_found", 0)); return
        values = self.headers.get_all("Authorization", [])
        credential = _BEARER.fullmatch(values[0]) if len(values) == 1 else None
        if credential is None:
            self._reply(401, _outcome("unauthorized", 0)); return
        bearer = credential.group(1)
        try:
            status, result = owner._send(route_name, bearer, self._host_ip_request)
        finally:
            bearer = credential = values = None
        self._reply(status, result)

    def _method(self):
        if self._is_management():
            self._reply_management(405, _management_outcome("method_not_allowed"))
        else:
            self._reply(405, _outcome("method_not_allowed", 0))

    do_GET = do_HEAD = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _method


def _outcome(status, released_bytes, *, unknown=False):
    return {"status": status, "delivery_unknown": unknown, "released_bytes": released_bytes}


class CollectionSendHost:
    """Borrow an exact, fully bound collection plane for loopback POST sends.

    ``enabled=True`` and ``start()`` are both required. The caller owns all
    borrowed services and databases, and must not independently start/stop the
    borrowed sampler during this host's run. Each request receives a fresh
    max_calls=1 task; old exact-task bulk approvals are never inherited.

    Default 60-second task/conversation lifetimes retain Core's bounded registry
    occupancy (normally 256 each). ``close_safe`` covers this host's foreground,
    HTTP threads and owned sampler run only; it is not global permit retirement,
    current coverage, automatic flush or permission to close other users' DBs.

    An optional exact IPControl/HTTPIPObservation pair is also borrowed. Its
    control must belong to this actual Registry lifetime by trusted host policy:
    IPControl's session reference itself has no cryptographic issuer binding.
    Holds are IP-wide or IP+exact-session, not account-all-sessions. The command
    API remains trusted in-process management. The optional pre-start
    bind_operator_control() exposes only the existing authenticated wrapper;
    it does not authenticate other raw host APIs or add external MFA.
    """
    def __init__(self, task_gate, sampler, routes, *, enabled=False, port=0,
                 task_ttl_seconds=60, conversation_ttl_seconds=60, max_active_requests=32,
                 ip_control=None, ip_observation=None):
        if (type(enabled) is not bool or type(port) is not int or not 0 <= port <= 65535
                or not _positive(task_ttl_seconds) or not _positive(conversation_ttl_seconds)
                or type(max_active_requests) is not int or not 1 <= max_active_requests <= 256
                or type(routes) is not dict or not 1 <= len(routes) <= 256
                or any(type(name) is not str or _ROUTE.fullmatch(name) is None
                       or type(route) is not CollectionSendRoute for name, route in routes.items())
                or (ip_control is None) != (ip_observation is None)):
            raise CollectionHostRejected() from None
        try:
            # Keep the existing CLI/package importable without the optional
            # experimental source-checkout components installed.
            from attacklab.exposure_shadow.authenticated_http import AuthenticatedExposureHttpSender
            from attacklab.exposure_shadow.capture_sampler import CaptureSampler
            from attacklab.exposure_shadow.collection_control import CollectionControl
            from attacklab.exposure_shadow.collection_memory import CollectionMemory
            from attacklab.exposure_shadow.manifest import ExposureCatalog
            from attacklab.exposure_shadow.reservations import ExposureReservations
            from attacklab.exposure_shadow.task_http import TaskExposureHttpBackend
            if type(task_gate) is not AgentTaskGate or type(sampler) is not CaptureSampler:
                raise ValueError
            engine = task_gate.engine
            if type(engine) is not GuardEngine or type(engine.authority) is not SessionRegistry:
                raise ValueError
            registry, backend = engine.authority, task_gate.registered_send_backend
            if not registry._persistent or registry._closed or type(backend) is not TaskExposureHttpBackend:
                raise ValueError
            bridge = backend._bridge
            if type(bridge) is not AuthenticatedExposureHttpSender:
                raise ValueError
            control, memory = bridge._collection_control, sampler.memory
            if (type(control) is not CollectionControl or type(memory) is not CollectionMemory
                    or control._memory is not memory or type(memory._gate) is not ExposureReservations
                    or type(memory._catalog) is not ExposureCatalog
                    or bridge._engine is not engine or bridge._registry is not registry
                    or bridge._reservations is not memory._gate or bridge._catalog is not memory._catalog
                    or backend.engine is not engine or control.reservations is not memory._gate
                    or control.catalog is not memory._catalog or memory._source_http != bridge._binding_ref
                    or memory._source_plane != memory._gate._ledger._reservation_plane_ref):
                raise ValueError
            context = task_gate._context_authority
            if context is not None and (type(context) is not ConversationRegistry or context.path == ":memory:" or context._closed):
                raise ValueError
            if getattr(engine, "conversation_authority", None) is not context:
                raise ValueError
            self._gate, self._sampler, self._engine, self._registry = task_gate, sampler, engine, registry
            self._backend, self._bridge, self._control, self._memory = backend, bridge, control, memory
            self._reservations, self._catalog, self._context = memory._gate, memory._catalog, context
            self._objects = [(task_gate._lock, None), (engine.lock, None), (engine.audit.lock, engine.audit.db),
                (registry.lock, registry.db), (memory._lock, memory.db),
                (memory._ledger._lock, memory._ledger.db)]
            if context is not None:
                self._objects.append((context.lock, context.db))
            self._caller_check()
            backend._check(); control._check(); sampler._check_pins()
            self._routes = MappingProxyType({name: CollectionSendRoute(route.resource, route.destination, route.payload)
                                             for name, route in routes.items()})
            targets = {}
            for name, route in self._routes.items():
                target = backend.resolve(route.destination, route.payload)
                resource = task_gate._resources.get(route.resource)
                if (target.resource != route.resource or target.destination != route.destination
                        or type(resource) is not AgentResource or resource.name != target.resource
                        or resource.tenant != target.tenant or resource.classification != target.classification
                        or target.classification not in _LABELS
                        or route.destination not in task_gate._send_backend_ids
                        or len(route.payload) > task_gate._max_bytes):
                    raise ValueError
                targets[name] = target
            self._targets = MappingProxyType(targets)
            self._pin = (engine.audit, engine.lock, registry.db, registry.lock, registry.containment_binding,
                task_gate._lock, task_gate.registered_send_binding, backend.binding_ref, bridge._binding_ref,
                control.binding_ref, memory._binding, memory.db, memory._lock,
                memory._gate._ledger, memory._ledger.db, memory._ledger._lock,
                memory._catalog.binding_ref, sampler.binding_ref, sampler.coverage,
                None if context is None else (context.db, context.lock))
            self._ip_control = self._ip_control_pin = ip_control
            self._ip_observation = self._ip_observation_pin = ip_observation
            if ip_control is not None:
                if (type(ip_control) is not IPControl or type(ip_observation) is not HTTPIPObservation
                        or ip_observation.engine is not engine or type(ip_control.config) is not IPControlConfig
                        or type(ip_observation.resolver) is not ClientIPResolver
                        or type(ip_observation.watchers) is not IPWatcher
                        or type(ip_observation.watchers.config) is not IPWatchConfig
                        or not callable(ip_observation.path_mapper)):
                    raise ValueError
                self._ip_config, self._ip_watch_config = ip_control.config, ip_observation.watchers.config
                # Revalidate fixed config without invoking a clock, resolver,
                # control operation, observer encoding or borrowed DB write.
                IPControlConfig(**asdict(self._ip_config))
                IPWatchConfig(**asdict(self._ip_watch_config))
                self._ip_config_json = self._config_json(self._ip_config)
                self._ip_watch_json = self._config_json(self._ip_watch_config)
                self._ip_resolver, self._ip_watchers = ip_observation.resolver, ip_observation.watchers
                self._ip_mapper, self._ip_clock = ip_observation.path_mapper, ip_control._clock
                self._ip_lock, self._ip_watch_lock = ip_control._lock, self._ip_watchers._lock
                self._ip_observation_lock = ip_observation._lock
                self._ip_watch_clock, self._ip_encoder = self._ip_watchers._clock, self._ip_watchers._encoder
                self._ip_networks = self._ip_resolver._networks
                self._ip_proxy_policy = (tuple(str(network) for network in self._ip_networks), self._ip_resolver._max_hops,
                                         self._ip_resolver._max_header_bytes)
            self._owner_key = os.path.normcase(os.path.realpath(memory.path))
        except CollectionHostUnavailable:
            raise
        except Exception:
            raise CollectionHostRejected() from None
        self._enabled, self._configured_port = enabled, port
        self._task_ttl, self._conversation_ttl = float(task_ttl_seconds), float(conversation_ttl_seconds)
        self._limit = max_active_requests
        self._lock = threading.Lock()
        self._wake, self._server_stop = threading.Event(), threading.Event()
        self._starting = self._started = self._accepting = self._close_requested = False
        self._server = self._server_thread = None
        self._server_launching, self._socket_closed = False, True
        self._workers, self._foreground = {}, 0
        self._owns_sampler, self._sampler_run, self._sampler_ownership_uncertain = False, None, False
        self._bound_port = None
        self._last_failure = None
        self._counts = dict(requests=0, allowed=0, denied=0, unavailable=0, uncertain=0)
        self._ip_finish_failed = False
        self._operator_control = self._operator_control_pin = None
        self._operator_attributes = None
        self._management_foreground = 0
        self._management_counts = dict(routed_requests=0, service_calls=0,
            completed=0, denied=0, rejected=0, unavailable=0, uncertain=0)

    def __repr__(self):
        return "CollectionSendHost(<explicit-loopback-borrowed-plane>)"

    __str__ = __repr__

    def __copy__(self):
        raise TypeError("Collection hosts cannot be copied.")

    def __deepcopy__(self, _memo):
        raise TypeError("Collection hosts cannot be copied.")

    def __reduce_ex__(self, _protocol):
        raise TypeError("Collection hosts cannot be serialized.")

    def _caller_owns_lease(self):
        return (any(lock._is_owned() for lock, _db in self._objects)
                or any(getattr(self._registry._local, field, 0)
                       for field in ("transaction_depth", "read_depth", "release_depth")))

    def _caller_check(self):
        if self._caller_owns_lease():
            raise CollectionHostUnavailable() from None
        # Preserve unleased caller transactions; another thread's properly
        # locked transaction is allowed to finish normally.
        for lock, db in self._objects:
            if db is not None and lock.acquire(blocking=False):
                try:
                    if db.in_transaction:
                        raise CollectionHostUnavailable() from None
                finally:
                    lock.release()

    def _check(self):
        try:
            engine, memory, context = self._engine, self._memory, self._context
            current = (engine.audit, engine.lock, self._registry.db, self._registry.lock,
                self._registry.containment_binding, self._gate._lock, self._gate.registered_send_binding,
                self._backend.binding_ref, self._bridge._binding_ref, self._control.binding_ref,
                memory._binding, memory.db, memory._lock, memory._gate._ledger,
                memory._ledger.db, memory._ledger._lock, memory._catalog.binding_ref,
                self._sampler.binding_ref, self._sampler.coverage,
                None if context is None else (context.db, context.lock))
            if (current != self._pin or self._gate.engine is not engine or engine.authority is not self._registry
                    or self._gate.registered_send_backend is not self._backend
                    or self._gate._context_authority is not context
                    or getattr(engine, "conversation_authority", None) is not context
                    or self._bridge._collection_control is not self._control
                    or self._control._memory is not memory or self._sampler.memory is not memory
                    or memory._gate is not self._reservations or memory._catalog is not self._catalog
                    or context is not None and context._closed):
                raise ValueError
            self._backend._check(); self._control._check(); self._sampler._check_pins()
            self._check_ip()
            self._check_operator()
            for name, route in self._routes.items():
                resource, target = self._gate._resources.get(route.resource), self._targets[name]
                if (resource is None or resource.name != target.resource or resource.tenant != target.tenant
                        or resource.classification != target.classification):
                    raise ValueError
        except Exception:
            raise CollectionHostUnavailable() from None

    @staticmethod
    def _config_json(config):
        return json.dumps(asdict(config), sort_keys=True, separators=(",", ":"), allow_nan=False)

    def _check_ip(self):
        if self._ip_control is not self._ip_control_pin or self._ip_observation is not self._ip_observation_pin:
            raise CollectionHostUnavailable() from None
        if self._ip_control is None:
            return
        control, observation = self._ip_control, self._ip_observation
        if (control.config is not self._ip_config or observation.engine is not self._engine
                or observation.resolver is not self._ip_resolver or observation.watchers is not self._ip_watchers
                or observation.path_mapper is not self._ip_mapper or control._clock is not self._ip_clock
                or control._lock is not self._ip_lock or self._ip_watchers._lock is not self._ip_watch_lock
                or observation._lock is not self._ip_observation_lock
                or self._ip_watchers.config is not self._ip_watch_config
                or self._ip_watchers._clock is not self._ip_watch_clock
                or self._ip_watchers._encoder is not self._ip_encoder
                or self._config_json(control.config) != self._ip_config_json
                or self._config_json(self._ip_watchers.config) != self._ip_watch_json
                or self._ip_resolver._networks is not self._ip_networks
                or (tuple(str(network) for network in self._ip_resolver._networks), self._ip_resolver._max_hops,
                    self._ip_resolver._max_header_bytes) != self._ip_proxy_policy):
            raise CollectionHostUnavailable() from None


    def _check_operator(self):
        # Snapshot only local attributes under the state mutex. In particular,
        # never call service._check(): that service calls this Host's _check.
        with self._lock:
            service, pin, attributes = self._operator_control, self._operator_control_pin, self._operator_attributes
        if service is not pin: raise CollectionHostUnavailable() from None
        if service is not None and (attributes != (type(service), service._binding_ref,
                service._host, service._control, service._registry)
                or service._host is not self or service._control is not self._ip_control
                or service._registry is not self._registry):
            raise CollectionHostUnavailable() from None

    def bind_operator_control(self, service):
        """Opt in once before start. Borrow the same already-authenticated plane."""
        self._caller_check(); self._check()
        try:
            from attacklab.exposure_shadow.authenticated_ip_control import AuthenticatedCollectionIPControl
            if (type(service) is not AuthenticatedCollectionIPControl or service._host is not self
                    or service._control is not self._ip_control or service._registry is not self._registry):
                raise ValueError
            service._caller_check()
            attributes = (type(service), service._binding_ref, service._host, service._control, service._registry)
        except Exception:
            raise CollectionHostRejected() from None
        with self._lock:
            if self._starting or self._started or self._close_requested or self._operator_control is not None:
                raise CollectionHostRejected() from None
            self._operator_control = self._operator_control_pin = service
            self._operator_attributes = attributes
        return {"operator_control_http_connected": True, "path": _CONTROL_PATH}

    def _manage(self, credential, body):
        try:
            kind = "unavailable"
            with self._lock:
                if not self._accepting or self._close_requested:
                    return 503, _management_outcome("stopping")
                self._foreground += 1
                self._management_foreground += 1
            try:
                from attacklab.exposure_shadow.authenticated_ip_control import (AuthenticatedIPControlDenied,
                    AuthenticatedIPControlRejected, AuthenticatedIPControlUnavailable, AuthenticatedIPControlUncertain)
                try:
                    self._caller_check(); self._check()
                    service = self._operator_control
                    if service is None: raise CollectionHostUnavailable()
                    if type(body) is not dict: raise CollectionHostRejected()
                    action = body.get("action")
                    if action in ("hold", "resume"):
                        required = {"action", "ip", "scope", "request_id", "review_reference",
                            "seconds" if action == "hold" else "expected_revision"}
                        if body.get("scope") == "ip_session": required.add("session_ref")
                        elif body.get("scope") != "ip": raise CollectionHostRejected()
                        if set(body) != required: raise CollectionHostRejected()
                        options = {k: v for k, v in body.items() if k not in {"action", "ip"}}
                        with self._lock: self._management_counts["service_calls"] += 1
                        result = (service.hold if action == "hold" else service.resume)(credential, body["ip"], **options)
                        code = "completed"
                    elif action == "inspect":
                        if set(body) != {"action", "request_id"}: raise CollectionHostRejected()
                        with self._lock: self._management_counts["service_calls"] += 1
                        result = service.inspect(credential, body["request_id"]); code = "inspected"
                    elif action == "snapshot":
                        if not {"action"} <= set(body) <= {"action", "limit"}: raise CollectionHostRejected()
                        with self._lock: self._management_counts["service_calls"] += 1
                        result = service.snapshot(credential, limit=body.get("limit", 100)); code = "snapshot"
                    else:
                        raise CollectionHostRejected()
                    kind = "completed"
                    return 200, _management_outcome(code, result=result)
                except AuthenticatedIPControlUncertain:
                    kind = "uncertain"
                    return 502, _management_outcome("management_uncertain", unknown=True)
                except AuthenticatedIPControlDenied:
                    kind = "denied"
                    return 403, _management_outcome("operator_denied")
                except (AuthenticatedIPControlRejected, CollectionHostRejected):
                    kind = "rejected"
                    return 400, _management_outcome("invalid_management_request")
                except AuthenticatedIPControlUnavailable:
                    return 503, _management_outcome("management_unavailable")
                except Exception:
                    # An unexpected failure around a public command is not proof
                    # of an unapplied intent. Do not retry it or claim zero effect.
                    kind = "uncertain"
                    return 502, _management_outcome("management_uncertain", unknown=True)
            finally:
                with self._lock:
                    self._foreground -= 1
                    self._management_foreground -= 1
                    self._management_counts[kind] += 1
                self._wake.set()
        finally:
            del credential

    def _observation_failed(self):
        try:
            self._ip_observation_pin.failed()
        except Exception:
            pass

    def _observe_begin(self, request, peer, headers, path, method):
        request.started = True
        try:
            self._check_ip()
            request.client = self._ip_resolver.resolve(peer, headers)
            canonical = self._ip_observation.path(path) if type(path) is str else "<unregistered>"
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
                method = "OTHER"
            request.observation_ticket = self._ip_watchers.begin(request.client, canonical, method)
        except Exception:
            # Observations do not authorize. If address resolution itself
            # failed, enabled control will separately reject a missing ClientIP.
            self._observation_failed()

    def _observe_finish(self, request):
        if request.observation_ticket is None:
            return
        try:
            self._ip_watchers.finish(request.observation_ticket, principal=request.principal,
                operation=request.operation, requested_bytes=request.requested, released_bytes=request.released,
                status=request.status, code=request.code)
            # No Decision crosses Gate.call: decision_id/model novelty are
            # intentionally not fabricated. Watcher's existing default 0.0 is
            # an unavailable-score placeholder, not a measured normal score.
        except Exception:
            self._observation_failed()

    def _failure(self, code):
        with self._lock:
            self._last_failure = code
        self._wake.set()

    def _reserve_owner(self):
        with _OWNERS_LOCK:
            for key, value in list(_OWNERS.items()):
                if value() is None:
                    _OWNERS.pop(key)
            value = _OWNERS.get(self._owner_key)
            if value is not None and value() is not self:
                raise CollectionHostUnavailable() from None
            if value is None and len(_OWNERS) >= _MAX_HOSTS:
                raise CollectionHostUnavailable() from None
            _OWNERS[self._owner_key] = weakref.ref(self)

    def _release_owner(self):
        with _OWNERS_LOCK:
            value = _OWNERS.get(self._owner_key)
            if value is not None and value() is self:
                _OWNERS.pop(self._owner_key)

    def start(self):
        if not self._enabled:
            raise CollectionHostRejected() from None
        self._caller_check(); self._check()
        with self._lock:
            if self._close_requested:
                raise CollectionHostRejected() from None
            if self._starting or self._started:
                duplicate = True
            else:
                duplicate = False
                self._starting = True
        if duplicate:
            return self.status()
        try:
            self._reserve_owner()
            before = self._sampler.status()
            if (before["state"] not in {"idle", "stopped"} or not before["drained"]
                    or before["close_requested"] or before["running"] or before["launching"]):
                raise CollectionHostUnavailable()
            with self._lock:
                if self._close_requested:
                    raise CollectionHostUnavailable()
                self._owns_sampler, self._sampler_run = True, before["starts"] + 1
            try:
                self._sampler.start()
            finally:
                after = self._sampler.status()
                with self._lock:
                    if after["starts"] == before["starts"] and after["drained"]:
                        self._owns_sampler = False
                    elif after["starts"] != self._sampler_run:
                        self._sampler_ownership_uncertain = True
            if after["starts"] != self._sampler_run or after["stop_requested"]:
                raise CollectionHostUnavailable()
            with self._lock:
                if self._close_requested:
                    raise CollectionHostUnavailable()
            # Socket construction/bind and Thread.start may wait. They are
            # outside the host mutex and every borrowed DB/application lease.
            server = _Server(self, self._configured_port)
            with self._lock:
                self._server, self._socket_closed = server, False
            server.server_bind(); server.server_activate()
            thread = threading.Thread(target=self._serve, args=(server,), name="collection-http", daemon=True)
            with self._lock:
                self._bound_port = server.server_port
                self._server_thread, self._server_launching = thread, True
                self._accepting = not self._close_requested
            try:
                thread.start()
                if not thread._started.is_set():
                    raise CollectionHostUnavailable()
            finally:
                with self._lock:
                    if thread._started.is_set():
                        self._server_launching = False
            with self._lock:
                self._started = True
                self._starting = False
            self._wake.set()
            return self.status()
        except BaseException:
            with self._lock:
                self._starting = False
                self._accepting, self._close_requested = False, True
                self._last_failure = "startup_unavailable"
            self._server_stop.set(); self._wake.set()
            # Signal/drain only resources started by this host; keep uncertain
            # launches visible and never close any borrowed database.
            self.close(timeout_seconds=0)
            raise CollectionHostUnavailable() from None

    def _serve(self, server):
        with self._lock:
            self._server_launching = False
        self._wake.set()
        try:
            while not self._server_stop.is_set():
                server.handle_request()
        except BaseException:
            self._failure("http_loop_unavailable")
        finally:
            with self._lock:
                self._accepting = False
            self._wake.set()

    def _dispatch(self, server, request, address):
        request.settimeout(_SOCKET_SECONDS)
        with self._lock:
            self._sweep_workers()
            allowed = self._accepting and not self._close_requested and len(self._workers) < self._limit
            if allowed:
                thread = threading.Thread(target=self._worker, args=(server, request, address),
                                          name="collection-http-request", daemon=True)
                self._workers[thread] = True
        if not allowed:
            # A finite overload response is written by the accept loop. Its
            # socket deadline bounds that work and no application call runs.
            try:
                deadline = time.monotonic() + _SOCKET_SECONDS
                body = json.dumps(_outcome("busy", 0), separators=(",", ":")).encode("utf-8")
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    raise TimeoutError
                request.settimeout(remaining_time)
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\n"
                    + b"Connection: close\r\nContent-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body)
                # Let the response/FIN reach an ordinary HTTP client before
                # closing with unread request headers. Draining is bounded by
                # both the original socket budget and a finite discard limit;
                # arbitrary input or network faults still need not yield 503.
                request.shutdown(socket.SHUT_WR)
                remaining_bytes = 65536
                while remaining_bytes:
                    remaining_time = deadline - time.monotonic()
                    if remaining_time <= 0:
                        break
                    request.settimeout(remaining_time)
                    chunk = request.recv(min(4096, remaining_bytes))
                    if not chunk:
                        break
                    remaining_bytes -= len(chunk)
            except Exception:
                pass
            finally:
                server.shutdown_request(request)
            return
        try:
            thread.start()
            if not thread._started.is_set():
                raise RuntimeError
        except BaseException:
            self._failure("http_worker_start_unavailable")
        finally:
            with self._lock:
                # A start interrupted before acknowledgement may still launch
                # later. Keep its slot and request socket until it is observed.
                if thread._started.is_set():
                    self._workers[thread] = False
            self._wake.set()

    def _worker(self, server, request, address):
        with self._lock:
            self._workers[threading.current_thread()] = False
        try:
            server.finish_request(request, address)
        except BaseException:
            self._failure("http_request_incomplete")
        finally:
            try:
                server.shutdown_request(request)
            except Exception:
                pass
            self._wake.set()

    def _sweep_workers(self):
        # Called only under the host mutex. Worker finally never releases a
        # slot before a later observer confirms the Thread is actually dead.
        for thread, launching in list(self._workers.items()):
            if not launching and not thread.is_alive():
                self._workers.pop(thread)

    def _send(self, route_name, bearer, ip_request=None):
        with self._lock:
            if not self._accepting or self._close_requested:
                return 503, _outcome("stopping", 0)
            self._foreground += 1
            self._counts["requests"] += 1
        kind, response = "unavailable", (503, _outcome("unavailable", None))
        control_ticket = None
        try:
            self._caller_check(); self._check()
            identity = self._registry.resolve(bearer)
            bearer = None
            if ip_request is not None:
                ip_request.principal = identity if type(identity) is SessionIdentity else None
            if type(identity) is not SessionIdentity:
                kind, response = "denied", (401, _outcome("unauthorized", 0))
            else:
                route, target = self._routes[route_name], self._targets[route_name]
                if identity.tenant != target.tenant:
                    kind, response = "denied", (403, _outcome("forbidden", 0))
                else:
                    cancellation = None
                    if self._ip_control is not None:
                        if type(ip_request) is not _IPRequest:
                            raise IPControlUnavailable() from None
                        ip_request.operation, ip_request.requested = "export", len(route.payload)
                        if self._ip_config.enabled and (self._ip_finish_failed or type(ip_request.client) is not ClientIP):
                            raise IPControlUnavailable() from None
                        control_ticket = self._ip_control.begin(ip_request.client, identity, path="/send/" + route_name)
                        if self._ip_config.enabled:
                            if control_ticket is None:
                                raise IPControlUnavailable() from None
                            cancellation = self._ip_control.token(control_ticket)
                            if type(cancellation) is not CancellationToken:
                                raise IPControlUnavailable() from None
                            self._ip_control.advance(control_ticket, "inspecting")
                            self._ip_control.check(control_ticket)
                    conversation = None
                    if self._context is not None:
                        conversation = self._gate.issue_conversation(identity,
                            context_classification=target.classification, ttl_seconds=self._conversation_ttl)
                    options = {} if conversation is None else {"conversation": conversation}
                    task = self._gate.issue_task(identity, readable={target.resource},
                        destinations={target.destination}, tools={"read", "send"},
                        context_classification=target.classification, ttl_seconds=self._task_ttl,
                        max_calls=1, **options)
                    call_options = {}
                    if control_ticket is not None:
                        # All control clocks/locks stay outside Gate/Engine
                        # release leases. The token's original transport final
                        # checks and abort subscription perform the native AND.
                        self._ip_control.advance(control_ticket, "authorizing")
                        self._ip_control.advance(control_ticket, "releasing")
                        self._ip_control.check(control_ticket)
                        call_options["cancellation"] = cancellation
                    result = self._gate.call(task, "send", {"destination": route.destination, "data": route.payload},
                                             **call_options)
                    if (type(result) is not dict or set(result) != {"receiver_status", "bytes_sent"}
                            or type(result["receiver_status"]) is not int or result["receiver_status"] != 200
                            or type(result["bytes_sent"]) is not int or result["bytes_sent"] != len(route.payload)):
                        raise ReleaseUncertain("Collection host output did not complete safely")
                    kind = "allowed"
                    response = (200, _outcome("allowed", len(route.payload)) | result)
        except ReleaseUncertain:
            kind, response = "uncertain", (502, _outcome("delivery_unknown", None, unknown=True))
        except IPControlDenied:
            kind, response = "denied", (423, _outcome("ip_control_denied", 0))
        except TaskDenied as error:
            code = error.code
            if code == "guard_denied":
                kind, response = "denied", (423, _outcome("guard_denied", 0))
            elif code in {"resource_denied", "destination_denied", "authority_denied", "tool_denied", "credential_boundary"}:
                kind, response = "denied", (403, _outcome("forbidden", 0))
            elif code == "guard_unavailable" and control_ticket is not None:
                # The registered transport distinguishes post-native unknown
                # with ReleaseUncertain above. Reclassify a confirmed control
                # refusal only after the original call has left every lease.
                try:
                    self._ip_control.check(control_ticket)
                except IPControlDenied:
                    kind, response = "denied", (423, _outcome("ip_control_denied", 0))
                except Exception:
                    pass
        except BaseException:
            pass
        finally:
            bearer = None
            if ip_request is not None:
                ip_request.status, ip_request.released = response[0], response[1]["released_bytes"]
                ip_request.code = response[1]["status"]
            if control_ticket is not None:
                try:
                    finished = self._ip_control_pin.finish(control_ticket,
                        released_bytes=response[1]["released_bytes"], code=response[1]["status"])
                    if type(finished) is not dict:
                        raise IPControlUnavailable() from None
                except Exception:
                    # Cleanup cannot rewrite actual I/O. Fence only subsequent
                    # controlled work; trusted management remains separate.
                    with self._lock:
                        self._ip_finish_failed = True
            with self._lock:
                self._foreground -= 1
                self._counts[kind] += 1
            self._wake.set()
        return response

    def _sampler_snapshot(self):
        with self._lock:
            owns, run, uncertain = self._owns_sampler, self._sampler_run, self._sampler_ownership_uncertain
        if not owns:
            return True, None
        try:
            snapshot = self._sampler.status()
            if snapshot["starts"] != run or uncertain:
                with self._lock:
                    self._sampler_ownership_uncertain = True
                    self._last_failure = "sampler_ownership_changed"
                return False, snapshot
            return snapshot["drained"] is True, snapshot
        except Exception:
            return False, None

    def status(self):
        sampler_drained, sampler_status = self._sampler_snapshot()
        with self._lock:
            self._sweep_workers()
            running = self._server_thread is not None and self._server_thread.is_alive()
            server_drained = not running and not self._server_launching and not self._starting
            drained = (server_drained and not self._workers and self._foreground == 0
                       and sampler_drained and (self._socket_closed or self._server is None))
            closed = self._close_requested and drained
            if self._close_requested:
                state = "closed" if closed else "stopping"
            elif self._starting:
                state = "starting"
            elif running and self._accepting:
                state = "running"
            elif self._last_failure is not None:
                state = "failed"
            else:
                state = "idle" if self._enabled else "disabled"
            result = {"schema": "collection-send-host-v1", "enabled": self._enabled, "state": state,
                "started": self._started, "starting": self._starting, "accepting": self._accepting,
                "close_requested": self._close_requested, "closed": closed, "drained": drained,
                "close_safe": closed, "foreground_active": self._foreground, "worker_count": len(self._workers),
                "server_running": running, "server_launching": self._server_launching,
                "owned_sampler": self._owns_sampler, "owned_sampler_drained": sampler_drained,
                "sampler_ownership_uncertain": self._sampler_ownership_uncertain,
                "sampler_status": sampler_status, "resources_open": True, "borrowed_resources_closed": False,
                "port": self._bound_port,
                "url": None if self._bound_port is None else "http://127.0.0.1:" + str(self._bound_port),
                "max_active_requests": self._limit, "task_ttl_seconds": self._task_ttl,
                "conversation_ttl_seconds": self._conversation_ttl, "last_failure_code": self._last_failure,
                "counts": dict(self._counts), "coverage_guaranteed": False,
                "operator_control_http_connected": self._operator_control is not None,
                "operator_control_http_path": _CONTROL_PATH if self._operator_control is not None else None,
                "management_foreground_active": self._management_foreground,
                "management_counts": dict(self._management_counts),
                "all_gate_permits_retired": False, "source_checkout_experimental": True,
                "existing_ip_control_connected": False, "forwarded_ip_trusted": False,
                "close_safe_scope": "this_host_foreground_http_and_owned_sampler_run_only"}
            if self._ip_control is not None:
                result.update(existing_ip_control_connected=True, ip_control_connected=True,
                    ip_observation_connected=True, ip_control_enabled=self._ip_config.enabled,
                    ip_control_process_local=True, ip_control_durable=False,
                    ip_control_scope="ip_or_ip_exact_session", ip_control_finish_failed=self._ip_finish_failed,
                    shared_ip_admission_connected=False, ip_peer_recovery_connected=False,
                    ip_observation_decision_id_collected=False, ip_observation_model_novelty_collected=False,
                    forwarded_ip_trusted=bool(self._ip_proxy_policy[0]), forwarded_ip_trust_is_authentication=False)
            return result

    def close(self, *, timeout_seconds=2.0):
        timeout = _timeout(timeout_seconds)
        deadline = time.monotonic() + timeout
        with self._lock:
            self._close_requested, self._accepting = True, False
        self._server_stop.set(); self._wake.set()
        # Own leases and self-join signal only, preserving the caller's current
        # transaction. A later lease-free close can finish the bounded drain.
        can_wait = not self._caller_owns_lease()
        with self._lock:
            server_thread = self._server_thread
            own_worker = threading.current_thread() in self._workers
        if (server_thread is threading.current_thread() or own_worker
                or self._sampler._thread is threading.current_thread()):
            can_wait = False
        while True:
            with self._lock:
                owns, run = self._owns_sampler, self._sampler_run
            if owns:
                try:
                    snapshot = self._sampler.status()
                    if snapshot["starts"] != run:
                        with self._lock:
                            self._sampler_ownership_uncertain = True
                            self._last_failure = "sampler_ownership_changed"
                    elif not self._sampler_ownership_uncertain:
                        self._sampler.stop(timeout_seconds=0)
                except Exception:
                    self._failure("sampler_stop_unavailable")
            with self._lock:
                thread, launching, starting = self._server_thread, self._server_launching, self._starting
                server, socket_closed = self._server, self._socket_closed
                server_dead = not starting and not launching and (thread is None or not thread.is_alive())
            if server is not None and not socket_closed and server_dead:
                try:
                    server.server_close()
                    with self._lock:
                        self._socket_closed = True
                except Exception:
                    self._failure("listener_close_unavailable")
            result = self.status()
            if result["closed"]:
                self._release_owner()
                return result
            remaining = deadline - time.monotonic()
            if not can_wait or remaining <= 0:
                return result
            # No source, authority, journal, state or owner lock is held here.
            self._wake.wait(min(.02, remaining))
            self._wake.clear()


__all__ = ["CollectionSendRoute", "CollectionSendHost", "CollectionHostRejected", "CollectionHostUnavailable"]
