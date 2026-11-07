from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import threading

from .audit import AuditLog, AuditError
from .engine import GuardEngine, GuardUnavailable
from .models import GuardConfig
from .policy import describe_policy
from .configured_authority import ConfiguredSessionAuthority
from .proxy import GuardedReverseProxy, ResourceRoute
from .ip_http import ip_settings_from_config
from .ip_control import IPControlConfig
from .ip_admission import IPAdmission, IPAdmissionConfig
from .ip_review_state import IPReviewState
from .ip_review_live import validate_live_release
from .ip_shared_review import validate_shared_review
from .ip_control_http import validate_shared_attempts, validate_shared_active_attempts, validate_peer_cancellation, validate_shared_preflight, validate_writer_recheck, validate_generation_stops
from .ip_review_local_generation_release import validate_local_generation_release
from .ip_shared_attempts import IPSharedAttempts
from .ip_review_generation import validate_generation_release
from .ip_peer_stops import IPPeerStopStore


def _ip_control_config(value):
    try:
        if type(value) is not dict:
            raise ValueError
        return IPControlConfig(**value)
    except Exception:
        raise ValueError('Invalid IP runtime control configuration') from None


def _ip_admission_config(value):
    try:
        if type(value) is not dict:
            raise ValueError
        return IPAdmissionConfig(**value)
    except Exception:
        raise ValueError('Invalid IP admission configuration') from None


def load_proxy_config(path: Path):
    config = json.loads(path.read_text(encoding="utf-8"))
    preflight = config.get('ip_identity_preflight', False)
    if type(preflight) is not bool or preflight:
        raise ValueError('IP identity preflight requires a host-owned persistent Registry resolver; configured credentials do not support it.') from None
    headers = {}
    for header, variable in config["upstream_auth_env"].items():
        value = os.environ.get(variable)
        if not value:
            raise ValueError(f"Required upstream credential environment variable is missing: {variable}")
        headers[header] = value
    identities = []
    for item in config["identities"]:
        token = os.environ.get(item["token_env"])
        if not token:
            raise ValueError(f"Required client credential environment variable is missing: {item['token_env']}")
        identities.append({"token": token, "actor": item["actor"], "role": item["role"],
            "tenant": item.get("tenant", "team-a"), "step_up": item.get("step_up", False)})
    if not identities:
        raise ValueError("At least one server-managed identity is required")
    routes = {route: ResourceRoute(**item) for route, item in config["routes"].items()}
    if not routes:
        raise ValueError("At least one registered route is required")
    # Validate trusted operator policy before persisting any credential binding.
    guard = GuardConfig(**config.get("guard", {}))
    ip_settings_from_config(config.get('ip_watch', {}))
    _ip_control_config(config.get('ip_control', {}))
    admission_config = _ip_admission_config(config.get('ip_admission', {}))
    validate_live_release(config.get('ip_review_live_release', False), admission_config)
    validate_shared_review(config.get('ip_review_shared', False), admission_config)
    validate_shared_attempts(config.get('ip_attempts_shared', False), admission_config,
                             config.get('ip_review_shared', False))
    validate_shared_active_attempts(config.get('ip_active_attempts_shared', False), admission_config,
                                    config.get('ip_attempts_shared', False))
    validate_generation_release(config.get('ip_review_coherent_release', False), admission_config,
        shared_review=config.get('ip_review_shared', False), shared_attempts=config.get('ip_attempts_shared', False),
        live_release=config.get('ip_review_live_release', False))

    validate_peer_cancellation(config.get('ip_review_peer_cancellation', False), admission_config,
        live_release=config.get('ip_review_live_release', False),
        shared_review=config.get('ip_review_shared', False),
        shared_attempts=config.get('ip_attempts_shared', False),
        shared_active=config.get('ip_active_attempts_shared', False),
        coherent_release=config.get('ip_review_coherent_release', False))
    validate_shared_preflight(config.get('ip_review_shared_preflight', False),
        peer_cancellation=config.get('ip_review_peer_cancellation', False))
    validate_writer_recheck(config.get('ip_review_shared_writer_recheck', False),
        shared_preflight=config.get('ip_review_shared_preflight', False))
    validate_generation_stops(config.get('ip_review_generation_stops', False),
        writer_recheck=config.get('ip_review_shared_writer_recheck', False))
    validate_local_generation_release(config.get('ip_review_local_generation_release', False),
        generation_stops=config.get('ip_review_generation_stops', False))

    state = path.resolve().parent / config.get("state_directory", ".state/integration")
    # Refuse a mismatched worker before reconciling the credential manifest.
    # A typo in policy must not revoke another running worker's credentials.
    peer_path = state / 'ip-peer-stops.sqlite3'
    if not config.get('ip_review_peer_cancellation', False):
        IPPeerStopStore.assert_disabled_allowed(peer_path)
    log = AuditLog(state / "audit.sqlite3")
    try:
        if not config.get('ip_attempts_shared', False):
            IPSharedAttempts.assert_disabled_allowed(log)
        elif not config.get('ip_active_attempts_shared', False):
            IPSharedAttempts.assert_active_disabled_allowed(log)
        log.bind_policy(describe_policy(guard))
        if admission_config.persist_reviews:
            review = IPReviewState(log, admission_config)
            review.load()
            if config.get('ip_attempts_shared', False):
                IPSharedAttempts(IPAdmission(admission_config, scope_key=review.scope_key), review,
                                 track_active=config.get('ip_active_attempts_shared', False))
            if config.get('ip_review_peer_cancellation', False):
                peer_store = IPPeerStopStore(IPAdmission(admission_config, scope_key=review.scope_key),
                                             review, peer_path)
                peer_store.close()
        else:
            IPReviewState.assert_disabled_allowed(log)
    except AuditError as error:
        raise GuardUnavailable("Review the shared policy before starting this configuration") from error
    finally:
        log.close()
    authority = ConfiguredSessionAuthority(state / "sessions.sqlite3", identities,
        administrator_ids={"integration-admin"},
        namespace=config.get("authority_namespace", "configured-bearer-v1"))
    return config, headers, routes, authority


def run_proxy_config(path: Path):
    config, headers, routes, authority = load_proxy_config(path)
    state = path.resolve().parent / config.get("state_directory", ".state/integration")
    audit = None
    try:
        audit = AuditLog(state / "audit.sqlite3")
        engine = GuardEngine(audit, GuardConfig(**config.get("guard", {})), authority=authority)
        with GuardedReverseProxy(engine, config["upstream"], routes, authority.resolve, headers,
            port=config.get("port", 8770), max_response_bytes=config.get("max_response_bytes", 1024 * 1024),
            ip_control_config=_ip_control_config(config.get('ip_control', {})),
            ip_admission_config=_ip_admission_config(config.get('ip_admission', {})),
            live_ip_review_release=config.get('ip_review_live_release', False),
            shared_ip_review=config.get('ip_review_shared', False),
            shared_ip_attempts=config.get('ip_attempts_shared', False),
            shared_ip_active_attempts=config.get('ip_active_attempts_shared', False),
            peer_ip_review_cancellation=config.get('ip_review_peer_cancellation', False),
            shared_ip_review_preflight=config.get('ip_review_shared_preflight', False),
            shared_ip_writer_recheck=config.get('ip_review_shared_writer_recheck', False),
            shared_ip_generation_stops=config.get('ip_review_generation_stops', False),
            local_ip_generation_release=config.get('ip_review_local_generation_release', False),
            coherent_ip_review_release=config.get('ip_review_coherent_release', False),
            **ip_settings_from_config(config.get('ip_watch', {}))) as proxy:
            print(f"FlyGuard protected service: {proxy.url}", flush=True)
            print(f"Registered routes: {len(routes)}. Credentials are not displayed.", flush=True)
            stop = threading.Event()
            signal.signal(signal.SIGINT, lambda *_: stop.set())
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, lambda *_: stop.set())
            stop.wait()
    finally:
        if audit is not None:
            audit.close()
        authority.close()
    return 0
