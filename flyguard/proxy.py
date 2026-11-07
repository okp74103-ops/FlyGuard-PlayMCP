"""Reusable full-response guard for a fixed, authenticated upstream service."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import http.client
import threading
import time
from types import MethodType
from urllib.parse import urlsplit, unquote
from typing import Callable

from .engine import GuardEngine, GuardUnavailable, PermitRejected, ReleaseUncertain
from .lab import Principal, QuietHandler, Server
from .models import Operation
from .ip_http import HTTPIPObservation, IPObservedHTTPHandler, validate_ip_settings
from .ip_control import IPControl, IPControlDenied, IPControlUnavailable
from .ip_control_http import IPControlledHTTPHandler, IPSharedWaitHeld, validate_shared_attempts, validate_shared_active_attempts, validate_peer_cancellation, validate_shared_preflight, validate_writer_recheck, validate_generation_stops
from .ip_admission import IPAdmission, IPAdmissionHeld, IPAdmissionUnavailable, validate_admission_config
from .ip_review_journal import IPReviewJournal, IPReviewJournalUnavailable
from .ip_review_state import IPReviewState, IPReviewStateUnavailable
from .ip_review_live import IPReviewLiveRelease, validate_live_release
from .ip_review_local_generation_release import IPReviewLocalGenerationRelease, validate_local_generation_release
from .ip_shared_review import IPSharedReview, validate_shared_review
from .ip_shared_attempts import IPSharedAttempts
from .ip_review_generation import IPReviewGeneration, validate_generation_release
from .ip_active_recovery import IPActiveRecovery
from .ip_peer_cancellation import IPPeerCancellation
from .ip_peer_stops import IPPeerStopStore
from .sessions import SessionRegistry, SessionIdentity, AuthorityUnavailable
from .ip_identity_preflight import IPIdentityPreflight


@dataclass(frozen=True)
class ResourceRoute:
    name: str
    classification: str
    tenant: str
    upstream_path: str


class GuardedReverseProxy:
    """Exact route manifest, server-resolved identities, full-body pre-release gate.

    Only registered GET responses are covered. The upstream must independently
    authenticate this proxy or be otherwise inaccessible to clients. Other
    upstream egress and uninstrumented host processes are not protected here.
    """

    def __init__(self, engine: GuardEngine, upstream: str,
                 routes: dict[str, ResourceRoute], resolve_identity: Callable[[str], Principal | None],
                 upstream_headers: dict[str, str], *, port: int = 0,
                 max_response_bytes: int = 1024 * 1024, ip_watch_config=None,
                 trusted_proxies=(), ip_clock=time.monotonic, ip_control_config=None,
                 ip_admission_config=None, ip_wall_clock=time.time, live_ip_review_release=False,
                 shared_ip_review=False, shared_ip_attempts=False, coherent_ip_review_release=False,
                 shared_ip_active_attempts=False, peer_ip_review_cancellation=False,
                 ip_identity_preflight=False, shared_ip_review_preflight=False, shared_ip_writer_recheck=False,
                 shared_ip_generation_stops=False, local_ip_generation_release=False):
        if (type(ip_identity_preflight) is not bool or (ip_identity_preflight and
                (not peer_ip_review_cancellation or type(engine.authority) is not SessionRegistry
                 or not engine.authority.persistent
                 or type(resolve_identity) is not MethodType
                 or getattr(resolve_identity, '__self__', None) is not engine.authority
                 or getattr(resolve_identity, '__func__', None) is not SessionRegistry.resolve))):
            raise ValueError('IP identity preflight requires the actual persistent Registry resolver and peer cancellation.') from None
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
        self.ip_peer_stop_path = (None if str(engine.audit.path) == ":memory:" else
            Path(engine.audit.path).resolve().parent / "ip-peer-stops.sqlite3")
        if not peer_ip_review_cancellation and self.ip_peer_stop_path is not None:
            IPPeerStopStore.assert_disabled_allowed(self.ip_peer_stop_path)
        if not shared_ip_attempts:
            IPSharedAttempts.assert_disabled_allowed(engine.audit)
        elif not shared_ip_active_attempts:
            IPSharedAttempts.assert_active_disabled_allowed(engine.audit)
        if not callable(ip_wall_clock):
            raise ValueError('Invalid IP review clock.') from None
        target = urlsplit(upstream)
        if target.scheme not in {"http", "https"} or not target.hostname or target.username or target.query or target.fragment or target.path not in {"", "/"}:
            raise ValueError("Use a fixed HTTP(S) upstream origin without credentials or a path")
        if not upstream_headers:
            raise ValueError("Configure upstream authentication; do not leave a direct bypass")
        if max_response_bytes <= 0:
            raise ValueError("Response buffer must be positive")
        if any(not key.startswith("/") or "?" in key or ".." in key for key in routes):
            raise ValueError("Routes must be exact canonical paths")
        owner = self
        self.engine = engine
        self.upstream = target
        self.routes = dict(routes)
        self.upstream_headers = dict(upstream_headers)
        self.ip_control = IPControl(ip_control_config, clock=ip_clock)
        self.ip_review_journal = IPReviewJournal(engine.audit)
        if ip_admission_config.persist_reviews:
            self.ip_review_state = IPReviewState(engine.audit, ip_admission_config, wall_clock=ip_wall_clock)
            self.ip_admission = IPAdmission(ip_admission_config, clock=ip_clock,
                wall_clock=ip_wall_clock, scope_key=self.ip_review_state.scope_key)
            self.ip_admission.restore_reviews(**self.ip_review_state.load())
        else:
            IPReviewState.assert_disabled_allowed(engine.audit)
            self.ip_review_state = None
            self.ip_admission = IPAdmission(ip_admission_config, clock=ip_clock, wall_clock=ip_wall_clock)
        self.ip_live_release = (IPReviewLiveRelease(self.ip_admission, self.ip_review_state, authority=engine.authority)
                                if live_ip_review_release else None)
        self.ip_shared_review = (IPSharedReview(self.ip_admission, self.ip_review_state)
                                 if shared_ip_review else None)
        self.ip_shared_attempts = (IPSharedAttempts(self.ip_admission, self.ip_review_state, track_active=shared_ip_active_attempts,
                recovery_authority=engine.authority if shared_ip_active_attempts
                    and type(engine.authority) is SessionRegistry and engine.authority.persistent else None)
                                   if shared_ip_attempts else None)
        self.ip_active_recovery = (IPActiveRecovery(self.ip_shared_attempts, engine.authority)
            if shared_ip_active_attempts and type(engine.authority) is SessionRegistry
                and engine.authority.persistent else None)
        self.ip_review_generation = (IPReviewGeneration(self.ip_admission, self.ip_review_state)
                                     if coherent_ip_review_release else None)
        self.ip_peer_cancellation = (IPPeerCancellation(self.ip_admission, self.ip_review_state,
            self.ip_peer_stop_path) if peer_ip_review_cancellation else None)
        self.ip_local_generation_release = (IPReviewLocalGenerationRelease(self.ip_admission,
            self.ip_review_state, self.ip_peer_cancellation) if local_ip_generation_release else None)
        try:
            self.ip_identity_preflight = IPIdentityPreflight(engine.authority) if ip_identity_preflight else None
        except Exception:
            if self.ip_peer_cancellation is not None:
                self.ip_peer_cancellation.close()
            raise
        self.ip_observation = HTTPIPObservation(engine,
            lambda path: path if path in self.routes else '<unregistered>',
            ip_watch_config=ip_watch_config, trusted_proxies=trusted_proxies, ip_clock=ip_clock)
        self.ip_watchers = self.ip_observation.watchers
        self.client_ip_resolver = self.ip_observation.resolver

        class Handler(IPControlledHTTPHandler, IPObservedHTTPHandler, QuietHandler):
            def do_GET(self):
                if self.headers.get("Host") not in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}:
                    return self.json_response(421, {"error": "Unrecognized local host"})
                path = urlsplit(self.path)
                if path.query or unquote(path.path) != path.path or ".." in path.path or "\\" in path.path:
                    return self.json_response(400, {"error": "Noncanonical request"})
                rule = owner.routes.get(path.path)
                if not rule:
                    return self.json_response(403, {"error": "Unregistered protected route"})
                bearer = self.headers.get("Authorization", "")
                try:
                    resolver = owner.ip_identity_preflight.resolve if owner.ip_identity_preflight is not None else resolve_identity
                    principal = resolver(bearer[7:]) if bearer.startswith("Bearer ") else None
                    if owner.ip_identity_preflight is not None and principal is not None and type(principal) is not SessionIdentity:
                        raise AuthorityUnavailable('IP identity preflight is unavailable.') from None
                except AuthorityUnavailable:
                    return self.control_refusal(503, 'IP identity preflight is unavailable', code='ip_identity_preflight_unavailable')
                self.ip_identity(principal)
                if not principal:
                    return self.json_response(401, {"error": "Authenticated identity required"})
                try:
                    self.control_begin(principal)
                except IPControlDenied:
                    return self.control_refusal(423, 'Selected IP or session is held')
                except IPControlUnavailable:
                    return self.control_refusal(503, 'IP control is unavailable')
                except IPReviewStateUnavailable:
                    return self.control_refusal(503, 'IP review state is unavailable', code='ip_review_state_unavailable')
                connection_type = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
                connection = connection_type(target.hostname, target.port, timeout=3)
                try:
                    connection.request("GET", rule.upstream_path, headers=owner.upstream_headers)
                    response = connection.getresponse()
                    payload = response.read(max_response_bytes + 1)
                    if response.status != 200:
                        return self.json_response(502, {"error": "Upstream did not supply an inspectable resource"})
                    if len(payload) > max_response_bytes:
                        return self.json_response(413, {"error": "Complete-response inspection buffer exceeded", "released_bytes": 0})
                    op = Operation(principal.actor, principal.session, principal.role, principal.tenant,
                        rule.name, rule.tenant, rule.classification, step_up=principal.step_up,
                        process="registered-http-service")
                    self.ip_inspect(op, len(payload))
                    if owner.ip_identity_preflight is not None:
                        current = resolve_identity(bearer[7:])
                        if type(current) is not SessionIdentity or current != principal:
                            return self.control_refusal(401, 'Authenticated session changed during inspection')
                    decision, _ = self.control_perform(owner.engine, op, payload)
                    self.ip_result(decision)
                    if not decision.allowed:
                        self.json_response(403 if decision.action == "block" else 423,
                                           {"decision": decision.public(), "released_bytes": 0})
                except ReleaseUncertain:
                    self.ip_delivery_unknown()
                    pass  # The connection may already contain an authorized partial response.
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
                except (OSError, RuntimeError):
                    self.json_response(503, {"error": "Protected resource unavailable", "released_bytes": 0})
                finally:
                    connection.close()

        try:
            self.server = Server(("127.0.0.1", port), Handler)
        except Exception:
            if self.ip_identity_preflight is not None:
                self.ip_identity_preflight.close()
            if self.ip_peer_cancellation is not None:
                self.ip_peer_cancellation.close()
            raise
        self.server.ip_observation = self.ip_observation
        self.server.ip_control = self.ip_control
        self.server.ip_admission = self.ip_admission
        self.server.ip_review_journal = self.ip_review_journal
        self.server.ip_review_state = self.ip_review_state
        self.server.ip_live_release = self.ip_live_release
        self.server.ip_shared_review = self.ip_shared_review
        self.server.ip_shared_attempts = self.ip_shared_attempts
        self.server.ip_peer_cancellation = self.ip_peer_cancellation
        self.server.ip_shared_review_preflight = self.ip_shared_review_preflight
        self.server.ip_shared_writer_recheck = self.ip_shared_writer_recheck
        self.server.ip_generation_stops = self.ip_generation_stops
        self.server.ip_local_generation_release = self.ip_local_generation_release
        self.server.ip_peer_stop_path = self.ip_peer_stop_path
        self.server.ip_review_generation = self.ip_review_generation
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        preflight = getattr(self, 'ip_identity_preflight', None)
        if preflight is not None:
            preflight.close()
        peer = getattr(self, 'ip_peer_cancellation', None)
        if peer is not None:
            peer.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()
