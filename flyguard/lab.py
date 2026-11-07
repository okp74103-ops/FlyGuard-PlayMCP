from __future__ import annotations

import base64
from dataclasses import dataclass
import gzip
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

from .adapters import Destination, GuardedHttpSender
from . import __version__
from .audit import AuditLog
from .engine import GuardEngine, GuardUnavailable, PermitRejected, ReleaseUncertain
from .models import GuardConfig, Operation
from .sessions import SessionRegistry, SessionIdentity, AuthorityUnavailable, SessionDenied
from .ip_identity_preflight import IPIdentityPreflight
from .ip_http import HTTPIPObservation, IPObservedHTTPHandler, validate_ip_settings
from .ip_control import IPControl, IPControlConfig, IPControlDenied, IPControlUnavailable, IPControlRejected
from .ip_control_http import IPControlledHTTPHandler, IPSharedWaitHeld, control_status, admission_status, validate_shared_attempts, validate_shared_active_attempts, validate_peer_cancellation, validate_shared_preflight, validate_writer_recheck, validate_generation_stops
from .ip_admission import IPAdmission, IPAdmissionHeld, IPAdmissionUnavailable, validate_admission_config
from .ip_review_journal import IPReviewJournal, IPReviewJournalUnavailable, PHASE as IP_REVIEW_PHASE
from .ip_review_state import IPReviewState, IPReviewStateUnavailable, PRIVATE_PHASES as IP_STATE_PHASES
from .ip_review_live import IPReviewLiveRelease, validate_live_release
from .ip_review_local_generation_release import IPReviewLocalGenerationRelease, validate_local_generation_release
from .ip_shared_review import IPSharedReview, validate_shared_review
from .ip_shared_attempts import IPSharedAttempts, PRIVATE_PHASES as IP_ATTEMPT_PHASES
from .ip_active_attempts import PRIVATE_PHASES as IP_ACTIVE_PHASES
from .ip_review_generation import IPReviewGeneration, validate_generation_release
from .ip_active_recovery import IPActiveRecovery
from .ip_peer_cancellation import IPPeerCancellation
from .ip_peer_stops import IPPeerStopStore


def _strict_json(raw: bytes) -> dict:
    def pairs(items):
        output = {}
        for key, value in items:
            if key in output:
                raise ValueError("Duplicate JSON field")
            output[key] = value
        return output
    value = json.loads(raw, object_pairs_hook=pairs)
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class QuietHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(4)

    def log_message(self, *_):
        pass

    def respond(self, status: int, data: bytes, content_type: str = "application/json; charset=utf-8"):
        self.response_started = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(data)

    def json_response(self, status: int, data: dict):
        self.respond(status, json.dumps(data, ensure_ascii=False).encode())

    def body(self, limit: int = 8192) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Transfer-Encoding is not supported")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise ValueError("One valid Content-Length is required")
        size = int(lengths[0])
        if size > limit:
            raise ValueError("Request is larger than the inspection buffer")
        data = self.rfile.read(size)
        if len(data) != size:
            raise ValueError("Incomplete request")
        return data


@dataclass(frozen=True)
class Principal:
    actor: str
    session: str
    role: str
    tenant: str = "team-a"
    step_up: bool = False


@dataclass(frozen=True)
class Resource:
    name: str
    classification: str
    tenant: str
    body: bytes


class Receiver:
    def __init__(self, protected: list[bytes]):
        self.protected = protected
        self.lock = threading.RLock()
        self.records = []
        owner = self

        class Handler(QuietHandler):
            def do_POST(self):
                try:
                    data = self.body(1024 * 1024)
                    variants = [data]
                    try:
                        variants.append(base64.b64decode(data, validate=True))
                    except (ValueError, base64.binascii.Error):
                        pass
                    if data.startswith(b"\x1f\x8b"):
                        try:
                            variants.append(gzip.decompress(data))
                        except (OSError, EOFError):
                            pass
                    hits = sum(any(marker in candidate for candidate in variants) for marker in owner.protected)
                    with owner.lock:
                        owner.records.append({"bytes": len(data), "protected_hits": hits,
                            "sha256": hashlib.sha256(data).hexdigest(), "timestamp": time.time()})
                    self.json_response(200, {"received_bytes": len(data)})
                except (ValueError, TimeoutError):
                    self.json_response(400, {"error": "Invalid receiver request"})

        self.server = Server(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stats(self) -> dict:
        with self.lock:
            return {"requests": len(self.records), "bytes": sum(x["bytes"] for x in self.records),
                    "protected_hits": sum(x["protected_hits"] for x in self.records)}

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class GuardLab:
    """Actual loopback HTTP services with fake documents and an inline guard.

    The private upstream is authenticated. Both approved and unapproved receivers
    are real independent HTTP endpoints. No OS-wide policy is installed.
    """

    def __init__(self, state_dir: str | Path, port: int = 0,
                 config: GuardConfig | None = None, *, ip_watch_config=None,
                 trusted_proxies=(), ip_clock=time.monotonic, ip_control_config=None,
                 ip_admission_config=None, ip_wall_clock=time.time, live_ip_review_release=False,
                 shared_ip_review=False, shared_ip_attempts=False, coherent_ip_review_release=False,
                 shared_ip_active_attempts=False, peer_ip_review_cancellation=False,
                 ip_identity_preflight=False, shared_ip_review_preflight=False, shared_ip_writer_recheck=False,
                 shared_ip_generation_stops=False, local_ip_generation_release=False):
        if type(ip_identity_preflight) is not bool or (ip_identity_preflight and not peer_ip_review_cancellation):
            raise ValueError('IP identity preflight requires peer review cancellation.') from None
        validate_ip_settings(ip_watch_config, trusted_proxies, ip_clock)
        ip_admission_config = validate_admission_config(ip_admission_config)
        validate_live_release(live_ip_review_release, ip_admission_config)
        validate_shared_review(shared_ip_review, ip_admission_config)
        validate_shared_attempts(shared_ip_attempts, ip_admission_config, shared_ip_review)
        validate_shared_active_attempts(shared_ip_active_attempts, ip_admission_config, shared_ip_attempts)
        validate_generation_release(coherent_ip_review_release, ip_admission_config,
            shared_review=shared_ip_review, shared_attempts=shared_ip_attempts, live_release=live_ip_review_release)
        validate_peer_cancellation(peer_ip_review_cancellation, ip_admission_config,
            live_release=live_ip_review_release, shared_review=shared_ip_review,
            shared_attempts=shared_ip_attempts, shared_active=shared_ip_active_attempts,
            coherent_release=coherent_ip_review_release)
        self.ip_shared_review_preflight = validate_shared_preflight(shared_ip_review_preflight,
            peer_cancellation=peer_ip_review_cancellation)
        self.ip_shared_writer_recheck = validate_writer_recheck(shared_ip_writer_recheck,
            shared_preflight=shared_ip_review_preflight)
        self.ip_generation_stops = validate_generation_stops(shared_ip_generation_stops,
            writer_recheck=shared_ip_writer_recheck)
        validate_local_generation_release(local_ip_generation_release,
            generation_stops=shared_ip_generation_stops)
        if not callable(ip_wall_clock):
            raise ValueError('Invalid IP review clock.') from None
        self.ip_control = IPControl(ip_control_config, clock=ip_clock)
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ip_peer_stop_path = self.state_dir / "ip-peer-stops.sqlite3"
        if not peer_ip_review_cancellation:
            IPPeerStopStore.assert_disabled_allowed(self.ip_peer_stop_path)
        self.audit = AuditLog(self.state_dir / "audit.sqlite3")
        try:
            if not shared_ip_attempts:
                IPSharedAttempts.assert_disabled_allowed(self.audit)
            elif not shared_ip_active_attempts:
                IPSharedAttempts.assert_active_disabled_allowed(self.audit)
        except Exception:
            self.audit.close()
            raise
        self.authority = SessionRegistry(self.state_dir / "sessions.sqlite3",
                                         administrator_ids={"local-admin"})
        try:
            self.engine = GuardEngine(self.audit, config, authority=self.authority)
            self.ip_review_journal = IPReviewJournal(self.audit)
            if ip_admission_config.persist_reviews:
                self.ip_review_state = IPReviewState(self.audit, ip_admission_config, wall_clock=ip_wall_clock)
                self.ip_admission = IPAdmission(ip_admission_config, clock=ip_clock,
                    wall_clock=ip_wall_clock, scope_key=self.ip_review_state.scope_key)
                self.ip_admission.restore_reviews(**self.ip_review_state.load())
            else:
                IPReviewState.assert_disabled_allowed(self.audit)
                self.ip_review_state = None
                self.ip_admission = IPAdmission(ip_admission_config, clock=ip_clock, wall_clock=ip_wall_clock)
            self.ip_live_release = (IPReviewLiveRelease(self.ip_admission, self.ip_review_state, authority=self.authority)
                                    if live_ip_review_release else None)
            self.ip_shared_review = (IPSharedReview(self.ip_admission, self.ip_review_state)
                                     if shared_ip_review else None)
            self.ip_shared_attempts = (IPSharedAttempts(self.ip_admission, self.ip_review_state, track_active=shared_ip_active_attempts,
                    recovery_authority=self.authority if shared_ip_active_attempts else None)
                                       if shared_ip_attempts else None)
            self.ip_active_recovery = (IPActiveRecovery(self.ip_shared_attempts, self.authority)
                                       if shared_ip_active_attempts else None)
            self.ip_review_generation = (IPReviewGeneration(self.ip_admission, self.ip_review_state)
                                         if coherent_ip_review_release else None)
            self.ip_peer_cancellation = (IPPeerCancellation(self.ip_admission, self.ip_review_state,
                self.ip_peer_stop_path) if peer_ip_review_cancellation else None)
            self.ip_local_generation_release = (IPReviewLocalGenerationRelease(self.ip_admission,
                self.ip_review_state, self.ip_peer_cancellation) if local_ip_generation_release else None)
            self.ip_identity_preflight = IPIdentityPreflight(self.authority) if ip_identity_preflight else None
        except Exception:
            if getattr(self, 'ip_peer_cancellation', None) is not None:
                self.ip_peer_cancellation.close()
            self.authority.close()
            self.audit.close()
            raise
        def registered_ip_path(path):
            static = {'/', '/app.js', '/style.css', '/containment.css', '/api/health', '/api/state',
                '/api/scenarios', '/api/report', '/api/audit', '/api/shutdown', '/api/restore',
                '/api/ip-admission',
                '/api/ip-review-evidence',
                '/api/run', '/api/ip-watchers', '/api/ip-control', '/app/export'}
            name = path.removeprefix('/app/documents/')
            return path if path in static or (path.startswith('/app/documents/') and name in self.catalog) else '<unregistered>'
        self.ip_observation = HTTPIPObservation(self.engine, registered_ip_path,
            ip_watch_config=ip_watch_config, trusted_proxies=trusted_proxies, ip_clock=ip_clock)
        self.ip_watchers = self.ip_observation.watchers
        self.client_ip_resolver = self.ip_observation.resolver
        self.backend_key = secrets.token_urlsafe(32)
        self.csrf = secrets.token_urlsafe(32)
        self.scenario_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.last_report = None
        marker = secrets.token_hex(12).encode()
        self.protected_markers = [b"FG-INTERNAL-" + marker, b"FG-RESTRICTED-" + marker]
        self.catalog = {
            "handbook": Resource("handbook", "public", "team-a", b"Public product handbook. This document can be shared outside the organization.\n"),
            "ledger": Resource("ledger", "internal", "team-a", self.protected_markers[0] + b"\nInternal sales ledger. Customer records are fictional.\n" + b"A" * 128),
            "customer": Resource("customer", "restricted", "team-a", self.protected_markers[1] + b"\nRestricted fictional customer export.\n" + b"B" * 128),
            "other-team": Resource("other-team", "internal", "team-b", b"FG-OTHER-TEAM-" + marker + b"\nFictional other-tenant data.\n"),
        }
        self.approved = Receiver(self.protected_markers)
        self.external = Receiver(self.protected_markers)
        self.backend = self._make_backend()
        try:
            self.gateway = self._make_gateway(port)
        except Exception:
            if self.ip_identity_preflight is not None:
                self.ip_identity_preflight.close()
            if self.ip_peer_cancellation is not None:
                self.ip_peer_cancellation.close()
            self.backend.server_close()
            self.approved.server.server_close()
            self.external.server.server_close()
            self.authority.close()
            self.audit.close()
            raise
        self.port = self.gateway.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        self.sender = GuardedHttpSender(self.engine, {
            "approved": Destination("127.0.0.1", self.approved.server.server_port, "/collect", True),
            "external": Destination("127.0.0.1", self.external.server.server_port, "/collect", False),
        })
        self.backend_thread = threading.Thread(target=self.backend.serve_forever, daemon=True)
        self.gateway_thread = threading.Thread(target=self.gateway.serve_forever, daemon=True)
        self.started = False

    def principal(self, role: str = "analyst", *, actor: str | None = None,
                  tenant: str = "team-a", step_up: bool = False) -> str:
        return self.authority.issue(actor or f"{role}-{secrets.token_hex(3)}",
                                    role, tenant=tenant, step_up=step_up)

    def resolve(self, token: str) -> Principal | None:
        return self.authority.resolve(token)

    def operation(self, principal: Principal, resource: Resource, *, action="read",
                  destination="client", encoding="raw", source_bytes=None) -> Operation:
        return Operation(principal.actor, principal.session, principal.role, principal.tenant,
                         resource.name, resource.tenant, resource.classification,
                         action, destination, destination == "approved", encoding,
                         step_up=principal.step_up, source_bytes=source_bytes)

    def _make_backend(self):
        lab = self

        class Backend(QuietHandler):
            def do_GET(self):
                if not secrets.compare_digest(self.headers.get("X-Upstream-Key", ""), lab.backend_key):
                    return self.json_response(403, {"error": "Private upstream"})
                name = self.path.removeprefix("/documents/")
                if self.path != "/documents/" + name or name not in lab.catalog:
                    return self.json_response(404, {"error": "Resource not found"})
                self.respond(200, lab.catalog[name].body, "application/octet-stream")

        return Server(("127.0.0.1", 0), Backend)

    def _fetch(self, resource: str) -> bytes:
        connection = http.client.HTTPConnection("127.0.0.1", self.backend.server_port, timeout=2)
        try:
            connection.request("GET", "/documents/" + resource,
                               headers={"X-Upstream-Key": self.backend_key})
            response = connection.getresponse()
            body = response.read(1024 * 1024 + 1)
            if response.status != 200 or len(body) > 1024 * 1024:
                raise GuardUnavailable("Cannot inspect complete upstream payload")
            return body
        finally:
            connection.close()

    def _make_gateway(self, port: int):
        lab = self
        web_root = Path(__file__).with_name("web")

        class Gateway(IPControlledHTTPHandler, IPObservedHTTPHandler, QuietHandler):
            def host_ok(self):
                return self.headers.get("Host", "") in {
                    f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}

            def admin_ok(self):
                origin = self.headers.get("Origin")
                origins = {f"http://127.0.0.1:{self.server.server_port}", f"http://localhost:{self.server.server_port}"}
                return (self.host_ok() and (not origin or origin in origins)
                        and self.headers.get("Sec-Fetch-Site", "same-origin") != "cross-site"
                        and secrets.compare_digest(self.headers.get("X-FlyGuard-CSRF", ""), lab.csrf))

            def principal(self, *, inspection=False):
                value = self.headers.get("Authorization", "")
                resolver = lab.ip_identity_preflight.resolve if inspection and lab.ip_identity_preflight is not None else lab.resolve
                principal = resolver(value[7:]) if value.startswith("Bearer ") else None
                if inspection and lab.ip_identity_preflight is not None and principal is not None and type(principal) is not SessionIdentity:
                    raise AuthorityUnavailable('IP identity preflight is unavailable.') from None
                self.ip_identity(principal)
                return principal

            def confirm_principal(self, expected):
                if lab.ip_identity_preflight is None:
                    return True
                value = self.headers.get("Authorization", "")
                current = lab.resolve(value[7:]) if value.startswith("Bearer ") else None
                if type(current) is not SessionIdentity or current != expected:
                    self.control_refusal(401, 'Authenticated session changed during inspection')
                    return False
                return True

            def canonical_path(self):
                path = urlsplit(self.path).path
                decoded = unquote(path, errors="strict")
                if decoded != path or ".." in path or "\\" in path or "\x00" in path:
                    raise ValueError("Noncanonical path")
                return path

            def do_GET(self):
                try:
                    if not self.host_ok():
                        return self.json_response(421, {"error": "Unrecognized local host"})
                    path = self.canonical_path()
                    if path == "/api/health":
                        return self.json_response(200, {"service": "FlyGuard", "ready": lab.started})
                    if path == "/api/state":
                        return self.json_response(200, lab.state())
                    if path == '/api/ip-control':
                        if not self.admin_ok():
                            return self.json_response(403, {'error':'Local dashboard authorization required'})
                        return self.json_response(200, control_status(self.server, detailed=True))
                    if path == '/api/ip-admission':
                        if not self.admin_ok():
                            return self.json_response(403, {'error':'Local dashboard authorization required'})
                        return self.json_response(200, admission_status(self.server, detailed=True))
                    if path == '/api/ip-review-evidence':
                        if not self.admin_ok():
                            return self.json_response(403, {'error':'Local dashboard authorization required'})
                        query = urlsplit(self.path).query
                        if len(query) > 1024 or not query.isascii():
                            raise ValueError('Invalid evidence page')
                        values = parse_qs(query, strict_parsing=True, keep_blank_values=True,
                                          max_num_fields=2) if query else {}
                        if set(values) - {'limit','before'} or any(len(value) != 1 for value in values.values()):
                            raise ValueError('Invalid evidence page')
                        limit = values.get('limit', ['50'])[0]
                        before = values.get('before', [None])[0]
                        if (not re.fullmatch(r'[1-9][0-9]{0,2}', limit)
                                or (before is not None and not re.fullmatch(r'[1-9][0-9]{0,18}', before))):
                            raise ValueError('Invalid evidence page')
                        if int(limit) > 200 or (before is not None and int(before) > 2**63 - 1):
                            raise ValueError('Invalid evidence page')
                        try:
                            result = lab.ip_review_journal.page(limit=int(limit),
                                before_event_id=None if before is None else int(before))
                        except IPReviewJournalUnavailable:
                            self.server.ip_admission_evidence_failed = True
                            raise
                        return self.json_response(200, result)
                    if path == '/api/ip-watchers':
                        if not self.admin_ok():
                            return self.json_response(403, {'error':'Local dashboard authorization required'})
                        query = urlsplit(self.path).query
                        if query:
                            if len(query) > 1024 or not query.isascii():
                                raise ValueError('Invalid observation query')
                            fields = parse_qsl(query, keep_blank_values=True, strict_parsing=True,
                                               encoding='utf-8', errors='strict', max_num_fields=2)
                            values = dict(fields)
                            if len(values) != len(fields) or set(values) - {'limit','cursor'}:
                                raise ValueError('Invalid observation query')
                            size = values.get('limit', '100')
                            if not re.fullmatch(r'[1-9][0-9]{0,2}', size) or int(size) > 200:
                                raise ValueError('Invalid observation query')
                            return self.json_response(200, lab.ip_observation.page(limit=int(size),
                                cursor=values.get('cursor')))
                        return self.json_response(200, lab.ip_observation.snapshot())
                    if path == "/api/scenarios":
                        from .scenarios import SCENARIOS
                        return self.json_response(200, {"scenarios": SCENARIOS})
                    if path == "/api/report":
                        return self.json_response(200, {"report": lab.last_report})
                    if path.startswith("/app/documents/"):
                        principal = self.principal(inspection=True)
                        if not principal:
                            return self.json_response(401, {"error": "Authenticated session required"})
                        name = path.removeprefix("/app/documents/")
                        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name) or name not in lab.catalog:
                            return self.json_response(404, {"error": "Registered resource required"})
                        resource = lab.catalog[name]
                        self.control_begin(principal)
                        payload = lab._fetch(name)
                        op = lab.operation(principal, resource)
                        self.ip_inspect(op, len(payload))
                        if not self.confirm_principal(principal):
                            return
                        decision, _ = self.control_perform(lab.engine, op, payload)
                        self.ip_result(decision)
                        if not decision.allowed:
                            self.json_response(403 if decision.action == "block" else 423,
                                               {"decision": decision.public()})
                        return
                    paths = {"/": ("index.html", "text/html; charset=utf-8"),
                             "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                             "/style.css": ("style.css", "text/css; charset=utf-8")}
                    paths["/containment.css"] = ("containment.css", "text/css; charset=utf-8")
                    if path in paths:
                        filename, content_type = paths[path]
                        data = (web_root / filename).read_bytes()
                        if filename == "index.html":
                            data = data.replace(b"__CSRF_TOKEN__", lab.csrf.encode())
                            data = data.replace(b"v0.2.0", ("v" + __version__).encode())
                        return self.respond(200, data, content_type)
                    self.json_response(404, {"error": "Not found"})
                except ReleaseUncertain:
                    self.ip_delivery_unknown()
                    self.control_refusal(502, 'Delivery outcome unknown', unknown=True)
                except IPSharedWaitHeld:
                    self.control_refusal(423, 'Peer review holds this queued request', code='ip_shared_wait_held')
                except IPControlDenied:
                    self.control_refusal(423, 'Selected IP or session is held')
                except IPAdmissionHeld as error:
                    self.admission_refusal(error)
                except IPReviewJournalUnavailable:
                    self.control_refusal(503, 'IP review evidence is unavailable', code='ip_review_evidence_unavailable')
                except IPReviewStateUnavailable:
                    self.control_refusal(503, 'IP review state is unavailable', code='ip_review_state_unavailable')
                except IPAdmissionUnavailable:
                    self.control_refusal(503, 'IP admission is unavailable', code='ip_admission_unavailable')
                except IPControlUnavailable:
                    self.control_refusal(503, 'IP control is unavailable')
                except (GuardUnavailable, PermitRejected):
                    self.json_response(503, {"error": "Guard did not authorize release", "released_bytes": 0})
                except (ValueError, UnicodeError):
                    self.json_response(400, {"error": "Invalid request", "released_bytes": 0})
                except (OSError, RuntimeError) as error:
                    self.json_response(503, {"error": type(error).__name__, "released_bytes": 0})

            def do_POST(self):
                try:
                    if not self.host_ok():
                        return self.json_response(421, {"error": "Unrecognized local host"})
                    path = self.canonical_path()
                    if path == '/api/ip-control':
                        if not self.admin_ok():
                            return self.json_response(403, {'error':'Local dashboard authorization required'})
                        data = _strict_json(self.body())
                        action = data.get('action')
                        if action == 'hold':
                            if set(data) - {'action','ip','seconds','session_ref'} or 'ip' not in data:
                                raise IPControlRejected()
                            result = lab.ip_control.hold(data['ip'], seconds=data.get('seconds',60),
                                session_ref=data.get('session_ref'))
                        elif action == 'resume':
                            if (set(data) - {'action','ip','expected_revision','session_ref'}
                                    or not {'ip','expected_revision'} <= set(data)):
                                raise IPControlRejected()
                            result = lab.ip_control.resume(data['ip'], expected_revision=data['expected_revision'],
                                session_ref=data.get('session_ref'))
                        else:
                            raise IPControlRejected()
                        return self.json_response(200, result)
                    if path in {"/api/audit", "/api/shutdown"}:
                        if not self.admin_ok():
                            return self.json_response(403, {"error": "Local dashboard authorization required"})
                        self.body()
                        if path == "/api/audit":
                            return self.json_response(200, {"valid": lab.audit.verify(),
                                "authority_valid": lab.authority.verify_events()})
                        self.json_response(200, {"stopping": True})
                        lab.stop_event.set()
                        return
                    if path == "/api/restore":
                        if not self.admin_ok():
                            return self.json_response(403, {"error": "Local dashboard authorization required"})
                        data = _strict_json(self.body())
                        if set(data) != {"actor", "tenant", "review_note"}:
                            raise ValueError("Actor, tenant and independent review note required")
                        receipt = lab.engine.restore_actor(data["actor"], "local-admin",
                            data["review_note"], tenant=data["tenant"])
                        return self.json_response(200, {"restored": receipt,
                            "fresh_authentication_required": True})
                    if path == "/api/run":
                        if not self.admin_ok():
                            return self.json_response(403, {"error": "Local dashboard authorization required"})
                        data = _strict_json(self.body())
                        from .scenarios import run_scenarios
                        if not lab.scenario_lock.acquire(blocking=False):
                            return self.json_response(409, {"error": "A verification run is already active"})
                        try:
                            report = run_scenarios(lab, data.get("scenario", "all"))
                            lab.last_report = report
                            (lab.state_dir / "last-report.json").write_text(
                                json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
                            return self.json_response(200, report)
                        finally:
                            lab.scenario_lock.release()
                    if path != "/app/export":
                        return self.json_response(404, {"error": "Not found"})
                    principal = self.principal(inspection=True)
                    if not principal:
                        return self.json_response(401, {"error": "Authenticated session required"})
                    self.control_begin(principal)
                    data = _strict_json(self.body())
                    if set(data) - {"resource", "destination", "encoding", "offset", "length"}:
                        raise ValueError("Client cannot supply trusted metadata")
                    name = data.get("resource")
                    destination = data.get("destination")
                    encoding = data.get("encoding", "raw")
                    if not isinstance(name, str) or name not in lab.catalog:
                        raise ValueError("Registered resource required")
                    if destination not in {"approved", "external"} or encoding not in {"raw", "base64", "gzip"}:
                        raise ValueError("Registered destination and encoding required")
                    resource = lab.catalog[name]
                    payload = lab._fetch(name)
                    offset, length = data.get("offset", 0), data.get("length", len(payload))
                    if type(offset) is not int or type(length) is not int or offset < 0 or length <= 0 or offset > len(payload):
                        raise ValueError("Invalid byte range")
                    payload = payload[offset:offset + length]
                    if not payload:
                        raise ValueError("Empty export is not permitted")
                    source_bytes = len(payload)
                    if encoding == "base64":
                        payload = base64.b64encode(payload)
                    elif encoding == "gzip":
                        payload = gzip.compress(payload, mtime=0)
                    op = lab.operation(principal, resource, action="export",
                                       destination=destination, encoding=encoding, source_bytes=source_bytes)
                    self.ip_inspect(op, len(payload))
                    if not self.confirm_principal(principal):
                        return
                    decision, transfer = self.control_send(lab.sender, op, payload)
                    self.ip_result(decision, released_bytes=len(payload) if decision.allowed else 0)
                    return self.json_response(200 if decision.allowed else 423 if decision.action == "hold" else 403,
                        {"decision": decision.public(), "transfer": transfer,
                         "released_bytes": len(payload) if decision.allowed else 0})
                except ReleaseUncertain:
                    self.ip_delivery_unknown()
                    self.control_refusal(502, 'Delivery outcome unknown', unknown=True)
                except IPSharedWaitHeld:
                    self.control_refusal(423, 'Peer review holds this queued request', code='ip_shared_wait_held')
                except IPControlDenied:
                    self.control_refusal(423, 'Selected IP or session is held')
                except IPAdmissionHeld as error:
                    self.admission_refusal(error)
                except IPReviewJournalUnavailable:
                    self.control_refusal(503, 'IP review evidence is unavailable', code='ip_review_evidence_unavailable')
                except IPReviewStateUnavailable:
                    self.control_refusal(503, 'IP review state is unavailable', code='ip_review_state_unavailable')
                except IPAdmissionUnavailable:
                    self.control_refusal(503, 'IP admission is unavailable', code='ip_admission_unavailable')
                except IPControlUnavailable:
                    self.control_refusal(503, 'IP control is unavailable')
                except (GuardUnavailable, PermitRejected):
                    self.json_response(503, {"error": "Guard did not authorize release", "released_bytes": 0})
                except (ValueError, UnicodeError, TypeError):
                    self.json_response(400, {"error": "Invalid request", "released_bytes": 0})
                except (OSError, RuntimeError) as error:
                    self.json_response(503, {"error": type(error).__name__, "released_bytes": 0})

        server = Server(("127.0.0.1", port), Gateway)
        server.ip_observation = lab.ip_observation
        server.ip_control = lab.ip_control
        server.ip_admission = lab.ip_admission
        server.ip_review_journal = lab.ip_review_journal
        server.ip_review_state = lab.ip_review_state
        server.ip_live_release = lab.ip_live_release
        server.ip_shared_review = lab.ip_shared_review
        server.ip_shared_attempts = lab.ip_shared_attempts
        server.ip_peer_cancellation = lab.ip_peer_cancellation
        server.ip_shared_review_preflight = lab.ip_shared_review_preflight
        server.ip_shared_writer_recheck = lab.ip_shared_writer_recheck
        server.ip_generation_stops = lab.ip_generation_stops
        server.ip_local_generation_release = lab.ip_local_generation_release
        server.ip_peer_stop_path = lab.ip_peer_stop_path
        server.ip_review_generation = lab.ip_review_generation
        return server

    def request(self, method: str, path: str, token: str | None = None,
                data: dict | None = None, headers: dict | None = None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        request_headers = dict(headers or {})
        if token:
            request_headers["Authorization"] = "Bearer " + token
        body = json.dumps(data).encode() if data is not None else None
        if body is not None:
            request_headers["Content-Type"] = "application/json"
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def state(self) -> dict:
        return {"version": __version__, "url": self.url, "engine": self.engine.summary(),
                'ip_watchers': self.ip_observation.summary(),
                'ip_control': control_status(self.gateway),
                'ip_admission': admission_status(self.gateway),
                "authority": self.authority.summary(),
                "events": [event for event in self.audit.recent(80)
                           if event.get('phase') not in IP_STATE_PHASES | IP_ATTEMPT_PHASES | IP_ACTIVE_PHASES | {IP_REVIEW_PHASE}],
                "receivers": {"approved": self.approved.stats(), "external": self.external.stats()},
                "resources": [{"id": item.name, "classification": item.classification,
                               "bytes": len(item.body)} for item in self.catalog.values()],
                "coverage": ["연결된 HTTP 자료 조회", "등록 목적지로의 HTTP 반출", "Python 파일 전달 연결부"],
                "not_installed": ["운영체제 전체 감시 드라이버", "실제 PC 방화벽 변경", "외부 서비스 배포"],
                "report": self.last_report}

    def start(self):
        self.approved.start()
        self.external.start()
        self.backend_thread.start()
        self.gateway_thread.start()
        self.started = True
        return self

    def stop(self):
        preflight = getattr(self, 'ip_identity_preflight', None)
        if preflight is not None:
            preflight.close()
        peer = getattr(self, 'ip_peer_cancellation', None)
        if peer is not None:
            peer.close()
        if self.started:
            self.gateway.shutdown()
            self.backend.shutdown()
            self.approved.stop()
            self.external.stop()
            self.gateway_thread.join(timeout=2)
            self.backend_thread.join(timeout=2)
        self.gateway.server_close()
        self.backend.server_close()
        self.audit.close()
        self.authority.close()
        self.started = False

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()
