"""Registered HTTPS POSTs with verified TLS and origin-bound host credentials.

The trusted host registers endpoints and keeps credentials outside model inputs.
An endpoint's permission to receive a credential does not authorize protected
request data: its separate ``trusted`` flag and the existing engine still apply.
This module accepts no caller URL, headers, SSLContext, proxy or redirect target.

TLS verification completes before the engine's final commit/authority leases.
Connection refusal emits no HTTP request; errors after request admission remain
ReleaseUncertain because the peer may already have received data. Byte mode
rejects literal known credentials; opt-in JSON/SSE profiles also check decoded
JSON strings and keys. Finite SSE is buffered through its completion marker and
returned as a bounded JSON event array. These are not general secret detection
or arbitrary encoded-data inspection. JSON request bytes are not rewritten.
Only registered traffic is covered; this is not an OS-wide network guard.
An absolute transport deadline covers TLS and response I/O after preparation.
The standard-library DNS resolver itself may outlive that deadline; a late
resolution/connection never permits a later HTTP request. This is not a promise
to interrupt arbitrary DNS/platform code or post-response database completion.
"""
from __future__ import annotations

from dataclasses import dataclass, field, fields, replace
import http.client
import ipaddress
import math
import re
import socket
import ssl
import sys
import threading
import time
from types import MappingProxyType

from .engine import GuardEngine, GuardUnavailable, ReleaseUncertain
from .cancellation import CancellationToken
from .cancellable_authority import CancellableAuthority
from .durable_authority import DurableCancellableAuthority
from .json_boundary import JSON_MAX_BYTES, validate_json_bytes
from .models import Decision, Operation
from .sse_boundary import SSE_MAX_BYTES, parse_sse_bytes
from .transport_evidence import record_transport_intent, record_transport_ready


_HEADERS = frozenset({"Authorization", "X-API-Key", "Api-Key"})
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IP_ALIAS = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}\Z")
_CERTIFICATE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)
_HEX = frozenset("0123456789abcdefABCDEF")
_JSON_CONTENT_TYPE = re.compile(
    r'[ \t]*application/json[ \t]*(?:;[ \t]*charset[ \t]*=[ \t]*(?:"utf-8"|utf-8)[ \t]*)?',
    re.IGNORECASE | re.ASCII)
_SSE_CONTENT_TYPE = re.compile(
    r'[ \t]*text/event-stream[ \t]*(?:;[ \t]*charset[ \t]*=[ \t]*(?:"utf-8"|utf-8)[ \t]*)?',
    re.IGNORECASE | re.ASCII)


def _response_headers(response, media_type):
    """Require one unambiguous registered media type and no transformation."""
    content_types = response.headers.get_all("Content-Type", [])
    encodings = response.headers.get_all("Content-Encoding", [])
    if (len(content_types) != 1 or type(content_types[0]) is not str
            or media_type.fullmatch(content_types[0]) is None
            or len(encodings) > 1
            or (encodings and (type(encodings[0]) is not str
                or encodings[0].strip(" \t").lower() != "identity"))):
        raise OSError("Registered HTTPS response headers were refused") from None


def _check_cancellation(cancellation):
    if cancellation is not None and cancellation.is_cancelled:
        raise GuardUnavailable("Registered HTTPS request was cancelled") from None


def _valid_request_json(payload, forbidden_strings):
    # Return outside the exception context so peer/input diagnostics cannot
    # become a cause of the fixed pre-request refusal exposed by this adapter.
    valid = False
    try:
        validate_json_bytes(payload, forbidden_strings=forbidden_strings)
        valid = True
    except Exception:
        pass
    return valid


def _host(value):
    if (type(value) is not str or not 1 <= len(value) <= 253
            or any(not 33 <= ord(char) <= 126 for char in value)
            or any(char in value for char in "/\\@%[]?#")):
        raise ValueError("Use a canonical ASCII DNS name or IP address")
    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        pass
    canonical = value.lower()
    if (canonical.endswith(".") or ":" in canonical
            or all(char in "0123456789." for char in canonical) or _IP_ALIAS.fullmatch(canonical)
            or any(_DNS_LABEL.fullmatch(label) is None for label in canonical.split("."))):
        raise ValueError("Use a canonical ASCII DNS name or IP address")
    return canonical


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Use a registered integer HTTPS port")
    return value


def _path(value):
    if (type(value) is not str or not value.startswith("/") or value.startswith("//")
            or any(not 33 <= ord(char) <= 126 for char in value)
            or any(char in value for char in "\\#@") or "://" in value):
        raise ValueError("Use an ASCII origin-form HTTPS path without authority or controls")
    index = 0
    while index < len(value):
        if value[index] == "%":
            if index + 2 >= len(value) or any(char not in _HEX for char in value[index + 1:index + 3]):
                raise ValueError("Use a canonical registered HTTPS path")
            decoded = int(value[index + 1:index + 3], 16)
            if decoded <= 32 or decoded == 127 or decoded in (ord("\\"), ord("#"), ord("@")):
                raise ValueError("Use a registered HTTPS path without encoded controls or authority")
            index += 3
        else:
            index += 1
    return value


def _tls_context(ca_pem):
    # create_default_context reads SSLKEYLOGFILE. Construct a private context
    # directly instead, and never modify the process environment or OS trust.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    context.keylog_filename = None
    if ca_pem is None:
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    else:
        context.load_verify_locations(cadata=ca_pem)
    return context


def _ca(value):
    if value is None:
        return None
    if (type(value) is not str or not value.isascii() or not _CERTIFICATE.search(value)
            or _CERTIFICATE.sub("", value).strip()):
        raise ValueError("Use a public CA certificate PEM string")
    try:
        _tls_context(value)
    except Exception:
        raise ValueError("The registered CA certificate could not be validated") from None
    return value


class _TransportDeadline:
    """Abort active socket I/O; retain TLS socket after getresponse detaches it."""

    def __init__(self, seconds):
        self.deadline = time.monotonic() + seconds
        self.expired = threading.Event()
        self._lock = threading.Lock()
        self._connection = None
        self._socket = None
        self._finished = False
        self._timer = None

    def start(self):
        self._timer = threading.Timer(max(0.0, self.deadline - time.monotonic()), self._expire)
        self._timer.daemon = True
        self._timer.start()

    def watch(self, connection):
        with self._lock:
            self._connection = connection
            if connection.sock is not None:
                self._socket = connection.sock
        self.check()

    def _expire(self):
        with self._lock:
            if self._finished or self.expired.is_set():
                return
            self.expired.set()
            candidates = [self._socket]
            if self._connection is not None:
                candidates.append(self._connection.sock)
        seen = set()
        for active in candidates:
            if active is None or id(active) in seen:
                continue
            seen.add(id(active))
            try:
                # Calling SSLSocket.shutdown would first clear its SSL object.
                # Shut down the underlying TCP socket directly so no concurrent
                # writer can observe an SSL-to-plain-socket fallback window.
                socket.socket.shutdown(active, socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                active.close()
            except Exception:
                pass

    def check(self):
        if self.expired.is_set() or time.monotonic() >= self.deadline:
            self._expire()
            raise GuardUnavailable("Registered HTTPS deadline expired") from None

    def remaining(self):
        self.check()
        return max(.000001, self.deadline - time.monotonic())

    def cancel(self):
        with self._lock:
            self._finished = True
        if self._timer is not None:
            self._timer.cancel()


class _DeadlineSslSocket(ssl.SSLSocket):
    """Keep intermediate read timeouts inside TLS, outside BufferedReader.

    On Windows a TCP shutdown need not wake a pending SSL read when an HTTP
    response still owns the socket's makefile. Short TLS waits let cancellation
    and the absolute deadline interrupt that case without force-closing a file
    descriptor still owned by OpenSSL or poisoning the HTTP buffered reader.
    """

    _transport_deadline = None

    def read(self, length=1024, buffer=None):
        deadline = self._transport_deadline
        if deadline is None:
            return super().read(length, buffer)
        original_timeout = self.gettimeout()
        try:
            while True:
                self.settimeout(min(.05, deadline.remaining()))
                try:
                    return super().read(length, buffer)
                except TimeoutError:
                    # A timeout here must not reach SocketIO.readinto: that
                    # permanently marks its BufferedReader as timed out.
                    deadline.check()
        finally:
            try:
                self.settimeout(original_timeout)
            except Exception:
                pass


@dataclass(frozen=True, repr=False)
class OriginCredential:
    """A host-only credential bound to one exact canonical HTTPS route."""

    host: str
    port: int
    path: str
    secret: str = field(repr=False)
    header: str = field(default="Authorization", kw_only=True)

    def __post_init__(self):
        if (type(self.secret) is not str or not 16 <= len(self.secret) <= 4096
                or any(not 33 <= ord(char) <= 126 for char in self.secret)
                or type(self.header) is not str or self.header not in _HEADERS):
            raise ValueError("Use a bounded host credential and an allowed authentication header")
        host, port, path = _host(self.host), _port(self.port), _path(self.path)
        if self.secret in host or self.secret in path:
            raise ValueError("A credential must not appear in route metadata")
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "port", port)
        object.__setattr__(self, "path", path)

    def __repr__(self):
        return "OriginCredential(<redacted>)"

    __str__ = __repr__


def _credential(value):
    if value is None:
        return None
    if type(value) is not OriginCredential:
        raise ValueError("Use a server-registered origin credential")
    return OriginCredential(value.host, value.port, value.path, value.secret, header=value.header)


@dataclass(frozen=True, repr=False)
class HttpsEndpoint:
    """Immutable host registration; a credential never changes data trust."""

    host: str
    port: int
    path: str = "/"
    trusted: bool = False
    ca_pem: str | None = field(default=None, kw_only=True, repr=False)
    credential: OriginCredential | None = field(default=None, kw_only=True, repr=False)
    json_mode: bool = field(default=False, kw_only=True)
    sse_mode: bool = field(default=False, kw_only=True)

    def __post_init__(self):
        host, port, path = _host(self.host), _port(self.port), _path(self.path)
        if type(self.trusted) is not bool:
            raise ValueError("HTTPS data trust must be a server-owned boolean")
        if type(self.json_mode) is not bool:
            raise ValueError("HTTPS JSON mode must be a server-owned boolean")
        if type(self.sse_mode) is not bool or (self.json_mode and self.sse_mode):
            raise ValueError("HTTPS stream mode must be a separate server-owned boolean")
        credential = _credential(self.credential)
        if credential is not None and (credential.host, credential.port, credential.path) != (host, port, path):
            raise ValueError("Credential binding does not match the registered HTTPS route")
        if credential is not None and (credential.secret in host or credential.secret in path):
            raise ValueError("A credential must not appear in route metadata")
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "port", port)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "ca_pem", _ca(self.ca_pem))
        object.__setattr__(self, "credential", credential)

    def __repr__(self):
        return "HttpsEndpoint(<registered HTTPS route>)"

    __str__ = __repr__


class GuardedHttpsExchange:
    """Verify TLS before final release, then POST and return bounded 200 bytes.

    The existing engine owns policy/quota/permit/session/context enforcement.
    Failed pre-request TLS consumes the unused permit but preserves its quota
    reservation. Proxy environment variables, caller headers and redirects are
    not used. HTTP debugging and TLS key logging are disabled on private objects.
    ``timeout_seconds`` is an absolute TLS/HTTP I/O budget in (0, 30] seconds,
    not a timeout reset for each individual response fragment.
    Endpoint ``json_mode`` validates bounded UTF-8 JSON before preparation and
    after a bounded 200 reply, with strict JSON/UTF-8 response media metadata.
    Endpoint ``sse_mode`` sends the same JSON request and buffers a finite SSE
    reply into one validated JSON event array. Cancellation is a host control
    signal; post-admission failures withhold all output and remain uncertain.
    An exact ``CancellableAuthority`` additionally connects containment on that
    same process-local authority object to an independent transport signal.
    An exact ``DurableCancellableAuthority`` also observes its pinned shared
    containment plane across registered workers and process restarts.
    The existing database authority leases and final checks still apply.
    """

    def __init__(self, engine: GuardEngine, endpoints: dict[str, HttpsEndpoint], *,
                 max_response_bytes: int = 1024 * 1024, timeout_seconds: float = 2.0):
        if (type(max_response_bytes) is not int or not 1 <= max_response_bytes < sys.maxsize
                or type(endpoints) is not dict):
            raise ValueError("Use a bounded response limit and registered HTTPS endpoint dictionary")
        try:
            valid_timeout = (type(timeout_seconds) in (int, float) and math.isfinite(timeout_seconds)
                             and 0 < timeout_seconds <= 30)
        except (OverflowError, TypeError, ValueError):
            valid_timeout = False
        if not valid_timeout:
            raise ValueError("HTTPS deadline must be a finite number in (0, 30] seconds")
        registered = {}
        for name, endpoint in endpoints.items():
            if (type(name) is not str or not 1 <= len(name) <= 256
                    or any(ord(char) < 32 or ord(char) == 127 for char in name)
                    or type(endpoint) is not HttpsEndpoint):
                raise ValueError("Use registered HTTPS endpoint IDs and endpoint objects")
            registered[name] = HttpsEndpoint(endpoint.host, endpoint.port, endpoint.path, endpoint.trusted,
                ca_pem=endpoint.ca_pem, credential=endpoint.credential, json_mode=endpoint.json_mode,
                sse_mode=endpoint.sse_mode)
        secrets = frozenset(endpoint.credential.secret for endpoint in registered.values()
                            if endpoint.credential is not None)
        if any(secret in value for secret in secrets for name, endpoint in registered.items()
               for value in (name, endpoint.host, endpoint.path)):
            raise ValueError("A credential must not appear in endpoint metadata")
        self.engine = engine
        self._endpoints = MappingProxyType(registered)
        self._secrets = secrets
        self._secret_bytes = tuple(secret.encode("ascii") for secret in secrets)
        self._max_response_bytes = max_response_bytes
        self._timeout_seconds = float(timeout_seconds)

    def request(self, op: Operation, payload: bytes, *,
                cancellation: CancellationToken | None = None) -> tuple[Decision, bytes | None]:
        if (type(op) is not Operation or op.action != "export" or type(op.destination) is not str
                or op.destination not in self._endpoints or type(payload) is not bytes):
            raise ValueError("HTTPS exchange requires registered export metadata and exact bytes")
        if cancellation is not None and type(cancellation) is not CancellationToken:
            raise ValueError("Use a host-local cancellation token") from None
        _check_cancellation(cancellation)
        endpoint = self._endpoints[op.destination]
        if (endpoint.json_mode or endpoint.sse_mode) and not _valid_request_json(payload, self._secrets):
            raise GuardUnavailable("Registered HTTPS JSON request was refused") from None
        # Neither payloads nor operation metadata may turn a known server key
        # into a prompt, an audit label, or a credential for another peer.
        if (any(secret in payload for secret in self._secret_bytes)
                or any(secret in value for secret in self._secrets for item in fields(Operation)
                       if type(value := getattr(op, item.name)) is str)):
            raise GuardUnavailable("Registered HTTPS request was refused") from None
        op = replace(op, destination_trusted=endpoint.trusted)
        authority = getattr(self.engine, "authority", None)
        if type(authority) in (CancellableAuthority, DurableCancellableAuthority):
            return self._request_with_authority(authority, op, payload, endpoint, cancellation)
        return self._request_registered(op, payload, endpoint, cancellation)

    def _request_with_authority(self, authority, op, payload, endpoint, cancellation):
        # The opt-in authority registers before prepare. Its independent local
        # control token never becomes a caller token or a model argument; a
        # durable facade also connects that token to its pinned shared plane.
        entered = False
        try:
            guard = authority.transport_guard(op, cancellation=cancellation)
            effective = guard.__enter__()
            entered = True
        except Exception:
            pass
        if not entered:
            raise GuardUnavailable("Registered HTTPS authority refused transport") from None
        try:
            if type(effective) is not CancellationToken:
                raise GuardUnavailable("Registered HTTPS authority control was unavailable") from None
            outcome = self._request_registered(op, payload, endpoint, effective)
        except BaseException:
            # Cleanup must not replace an existing pre-request refusal or
            # post-request uncertainty. Honor the exception context while
            # refusing any attempt by cleanup to suppress the body failure.
            failure = sys.exc_info()
            try:
                guard.__exit__(*failure)
            except BaseException:
                pass
            raise
        sealed = False
        try:
            guard.__exit__(None, None, None)
            sealed = True
        except Exception:
            pass
        if not sealed:
            # The body may have successfully completed HTTP before the
            # process-local fence won this final seal. Withhold the result
            # without reclassifying that real request as zero delivery.
            if outcome[0].allowed:
                try:
                    self.engine.audit.append({"phase": "transport_result_withheld",
                        "decision_id": outcome[0].event_id, "transport": "https",
                        "code": "authority_seal_failed"})
                except Exception:
                    # Receipt may already be real even if this extra evidence
                    # cannot be persisted. Never release the unsealed result.
                    pass
                raise ReleaseUncertain("Registered HTTPS authority did not seal the response") from None
            raise GuardUnavailable("Registered HTTPS authority refused transport") from None
        return outcome

    def _request_registered(self, op, payload, endpoint, cancellation):
        _check_cancellation(cancellation)
        decision, permit = self.engine.prepare(op, payload)
        if permit is None:
            return decision, None
        connection = None
        deadline = None
        unsubscribe = None
        try:
            _check_cancellation(cancellation)
            intent_event_id = record_transport_intent(self.engine, decision, op, payload, 'https', endpoint.host, endpoint.port, endpoint.path)
            _check_cancellation(cancellation)
            verified = False
            try:
                deadline = _TransportDeadline(self._timeout_seconds)
                deadline.start()
                if cancellation is not None:
                    unsubscribe = cancellation._subscribe(deadline._expire)
                _check_cancellation(cancellation)
                context = _tls_context(endpoint.ca_pem)
                context.sslsocket_class = _DeadlineSslSocket
                connection = http.client.HTTPSConnection(endpoint.host, endpoint.port,
                    timeout=deadline.remaining(), context=context)
                connection.set_debuglevel(0)
                connection.auto_open = 0
                deadline.watch(connection)
                # The stdlib HTTPS connect publishes its SSLSocket only after
                # the blocking handshake. Publish it first so cancellation can
                # interrupt that handshake instead of closing a detached raw fd.
                http.client.HTTPConnection.connect(connection)
                deadline.watch(connection)
                connection.sock = context.wrap_socket(connection.sock,
                    server_hostname=endpoint.host, do_handshake_on_connect=False)
                connection.sock._transport_deadline = deadline
                deadline.watch(connection)
                connection.sock.settimeout(deadline.remaining())
                connection.sock.do_handshake()
                deadline.watch(connection)
                _check_cancellation(cancellation)
                if connection.sock is None or connection.sock.selected_alpn_protocol() not in (None, "http/1.1"):
                    raise OSError("Registered HTTPS protocol was not verified")
                connection.sock.settimeout(deadline.remaining())
                deadline.check()
                verified = True
            except Exception:
                pass
            if not verified:
                # Raise outside the caught exception so even its implicit
                # context does not retain a peer-supplied diagnostic string.
                _check_cancellation(cancellation)
                raise GuardUnavailable("Registered HTTPS peer could not be verified") from None

            _check_cancellation(cancellation)
            deadline.check()
            record_transport_ready(self.engine, decision, op, payload, 'https', endpoint.host, endpoint.port,
                                   endpoint.path, intent_event_id=intent_event_id)
            _check_cancellation(cancellation)
            deadline.check()

            def before_emit():
                # Synchronous, side-effect-free admission under live authority
                # leases. The timer owns interruption; no HTTP I/O occurs here.
                _check_cancellation(cancellation)
                if (deadline.expired.is_set() or time.monotonic() >= deadline.deadline
                        or connection.sock is None):
                    raise GuardUnavailable("Registered HTTPS deadline expired before release") from None

            def deliver(data):
                response = None
                failed = False
                body = None
                try:
                    headers = ({"Content-Type": "application/json", "Accept":
                        "text/event-stream" if endpoint.sse_mode else "application/json"}
                        if endpoint.json_mode or endpoint.sse_mode else {"Content-Type": "application/octet-stream"})
                    credential = endpoint.credential
                    if credential is not None:
                        headers[credential.header] = ("Bearer " + credential.secret
                            if credential.header == "Authorization" else credential.secret)
                    connection.request("POST", endpoint.path, body=data, headers=headers)
                    response = connection.getresponse()
                    if response.status != 200:
                        raise OSError("Registered HTTPS response was not accepted")
                    if endpoint.json_mode:
                        _response_headers(response, _JSON_CONTENT_TYPE)
                    elif endpoint.sse_mode:
                        _response_headers(response, _SSE_CONTENT_TYPE)
                    profile_limit = SSE_MAX_BYTES if endpoint.sse_mode else JSON_MAX_BYTES
                    response_limit = (min(self._max_response_bytes, profile_limit)
                        if endpoint.json_mode or endpoint.sse_mode else self._max_response_bytes)
                    body = response.read(response_limit + 1)
                    deadline.check()
                    _check_cancellation(cancellation)
                    if len(body) > response_limit or response.length not in (None, 0):
                        raise OSError("Registered HTTPS response was incomplete or exceeded its bound")
                    if any(secret in body for secret in self._secret_bytes):
                        raise OSError("Registered HTTPS response was refused")
                    if endpoint.json_mode:
                        validate_json_bytes(body, forbidden_strings=self._secrets)
                    elif endpoint.sse_mode:
                        body = parse_sse_bytes(body, forbidden_strings=self._secrets)
                        if len(body) > response_limit:
                            raise OSError("Registered HTTPS event output exceeded its bound")
                    _check_cancellation(cancellation)
                except Exception:
                    # The engine records only this fixed error's type, not a
                    # peer-supplied status text, TLS error, header or response.
                    failed = True
                finally:
                    # Close inside the emitter so a real transport-cleanup
                    # failure remains post-request uncertainty in the engine.
                    try:
                        try:
                            if response is not None:
                                response.close()
                        finally:
                            connection.close()
                    except Exception:
                        failed = True
                try:
                    deadline.check()
                    _check_cancellation(cancellation)
                except Exception:
                    failed = True
                if failed:
                    raise OSError("Registered HTTPS exchange did not complete safely") from None
                return body

            return decision, self.engine.commit(permit, op, payload, deliver, before_emit=before_emit)
        finally:
            if deadline is not None:
                try:
                    deadline.cancel()
                except Exception:
                    pass
            if unsubscribe is not None:
                try:
                    unsubscribe()
                except Exception:
                    pass
            try:
                self.engine.cancel(permit)
            except Exception:
                # cancel consumes an unused capability even when recording its
                # cancellation fails. Cleanup must not overwrite a committed
                # result, an authority refusal, or ReleaseUncertain.
                pass
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
