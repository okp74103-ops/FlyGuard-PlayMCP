from __future__ import annotations

from contextlib import nullcontext, ExitStack
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import secrets
import threading
import time
from typing import Callable, Any

from .audit import AuditLog, AuditError
from .brain import FlyBrain
from .controller import AdaptiveController
from .conversations import ConversationDenied, ConversationUnavailable
from .models import (Decision, GuardConfig, Operation, Permit, ResourcePart,
                     ResourceReleasePlan, ResourcePermit, ResourceDecision)
from .sessions import SessionDenied, AuthorityUnavailable, SessionRegistry, sanitize_review_note
from .policy import describe_policy


class GuardUnavailable(RuntimeError):
    pass


class PermitRejected(RuntimeError):
    pass


class MetadataRejected(PermitRejected):
    """Known resource metadata refusal after the preflight identity checks."""
    def __init__(self, code: str, reason: str):
        self.code = code
        super().__init__(reason)


class ReleaseUncertain(RuntimeError):
    """A permitted transport failed; some bytes may already have been delivered."""


@dataclass
class _Pending:
    fingerprint: str
    actor: str
    expires: float
    policy_version: int
    actor_epoch: int
    event_id: int


@dataclass
class _ResourcePending(_Pending):
    reservation_refs: tuple[str, ...]


class GuardEngine:
    QUOTA_CODES = frozenset({"release_budget", "actor_release_budget"})
    DENIAL_SEMANTICS = 2
    PAYLOAD_SEMANTICS = 2

    def __init__(self, audit: AuditLog, config: GuardConfig | None = None, *, authority=None,
                 conversation_authority=None):
        self.audit = audit
        self.config = config or GuardConfig()
        self.authority = authority
        self.conversation_authority = conversation_authority
        self.lock = threading.RLock()
        self.actors = {}
        self.pending: dict[str, _Pending] = {}
        self.resource_pending: dict[str, _ResourcePending] = {}
        self.available = True
        self.latencies: list[float] = []
        self._loaded_model_version = None
        self._policy_descriptor = describe_policy(self.config)
        try:
            with self.lock, self.audit.lock:
                self._require_owned_model_transaction()
                with self.audit.atomic():
                    self.actors = audit.states()
                    self._policy_fingerprint = self.audit.bind_policy(self._policy_descriptor)
                    self._refresh_models()
        except AuditError as error:
            raise GuardUnavailable("Shared policy does not authorize this worker") from error

    def _require_owned_model_transaction(self):
        # An uncommitted policy epoch can be reused after host rollback. Models
        # loaded at that epoch must never survive as supposedly reviewed data.
        # Caller holds engine + audit locks through the owned transaction.
        if self.audit.db.in_transaction:
            raise GuardUnavailable("Model initialization and reviews require their own audit transaction") from None

    def _assert_policy(self):
        try:
            if describe_policy(self.config) != self._policy_descriptor:
                raise GuardUnavailable("Local policy was changed without a reviewed transition")
            self.audit.assert_policy(self._policy_fingerprint)
        except (AuditError, ValueError) as error:
            raise GuardUnavailable("Worker policy differs from the current shared policy") from error

    def _authorize_context(self, op: Operation):
        if op.context_id is None:
            return
        if self.conversation_authority is None:
            raise GuardUnavailable("Conversation authority is unavailable")
        try:
            self.conversation_authority.authorize_operation(op)
        except ConversationDenied as error:
            raise PermitRejected("Current conversation did not authorize the operation") from error
        except ConversationUnavailable as error:
            raise GuardUnavailable("Conversation authority is unavailable") from error

    def _context_guard(self, op: Operation):
        if op.context_id is None:
            return nullcontext()
        if self.conversation_authority is None:
            raise GuardUnavailable("Conversation authority is unavailable")
        return self.conversation_authority.release_guard(op)

    def _refresh_models(self):
        version = self.policy_version
        if self._loaded_model_version == version:
            return
        brain = FlyBrain()
        brain.seed_verified_lab()
        history = self.audit.review_history()
        if history['revocations'] and not self.config.enable_review_revocation:
            raise GuardUnavailable('Reviewed experience withdrawals require an enabled policy') from None
        for review in history['active']:
            if review['phase'] == 'confirmed_normal':
                brain.learn_confirmed(review['features'], confirmed=True)
        controller = AdaptiveController(encoder=brain.encode)
        for memory in history['active']:
            if memory['phase'] != 'controller_training':
                continue
            controller.learn_confirmed(memory["features"], label=memory["label"],
                review_reference=memory["review_note"], confirmed=True)
        self.brain, self.controller = brain, controller
        self._loaded_model_version = version

    @property
    def policy_version(self):
        return self.audit.policy_version()

    @policy_version.setter
    def policy_version(self, value):
        self.audit.advance_policy(value)

    def _state(self, actor: str) -> dict:
        state = self.audit.state(actor)
        if state is None:
            state = {"denials": 0, "quota_denials": 0, "denial_semantics": self.DENIAL_SEMANTICS, "risk": 0.0,
            "last_action": "start", "focus": "patrol", "epoch": 0,
            "last_seen": 0.0, "resources": [], "evidence": []}
        elif state.get("denial_semantics") != self.DENIAL_SEMANTICS:
            if (type(state.get("denial_semantics", 1)) is not int
                    or state.get("denial_semantics", 1) != 1
                    or type(state.get("denials")) is not int or state["denials"] < 0):
                raise GuardUnavailable("Unrecognized actor denial state; independent review required")
            # Earlier versions counted quota refusals and derived chain refusals
            # as fresh compromise evidence. Reclassify only when the complete
            # durable decision history explains the old counter exactly.
            try:
                parts = json.loads(actor)
                if not isinstance(parts, list) or len(parts) != 2 or any(not isinstance(item, str) for item in parts):
                    raise ValueError("Actor key is not tenant-qualified")
                tenant, identity = parts
            except (TypeError, ValueError):
                raise GuardUnavailable("Legacy identity requires independent review") from None
            history = self.audit.denial_history(identity, tenant)
            verified = not history["ambiguous"] and history["total"] == state["denials"]
            previous = state["denials"]
            if verified:
                state["denials"] = history["security_denials"]
            state["quota_denials"] = history["quota_denials"]
            state["denial_semantics"] = self.DENIAL_SEMANTICS
            state["legacy_denials_unresolved"] = not verified
            if state["denials"] != previous:
                state["epoch"] += 1
            self.audit.append({"phase": "denials_reclassified", "actor": identity, "tenant": tenant,
                "previous_denials": previous, "security_denials": state["denials"],
                "quota_denials": state["quota_denials"], "verified_evidence": verified,
                "source_event": history["last_event"]}, actor_state=(actor, state))
        self.actors[actor] = state
        return state

    @staticmethod
    def _metadata_denial(op: Operation):
        if op.classification not in {"public", "internal", "restricted"} or op.action not in {"read", "export"}:
            return "unknown_metadata", "자료 등급이나 작업 유형을 확인할 수 없습니다."
        if op.tenant != op.resource_tenant and op.classification != "public":
            return "tenant_boundary", "다른 조직의 보호 자료입니다."
        if op.role not in {"guest", "analyst", "operator"}:
            return "unknown_role", "확인되지 않은 권한입니다."
        if op.classification == "restricted" and (op.role != "operator" or not op.step_up):
            return "clearance", "제한 자료를 열람할 권한 또는 추가 인증이 없습니다."
        if op.classification == "internal" and op.role == "guest":
            return "clearance", "내부 자료를 열람할 권한이 없습니다."
        if op.action == "export" and op.classification != "public" and not op.destination_trusted:
            return "egress_boundary", "보호 자료를 승인되지 않은 목적지로 보낼 수 없습니다."
        return None

    def preflight(self, op: Operation) -> None:
        """Check trusted metadata before invoking a registered resource reader.

        This is not a release permit: payload-dependent quotas, pattern checks
        and final live identity verification still require perform/prepare+commit.
        """
        with self.lock, self.audit.atomic():
            if not self.available:
                raise GuardUnavailable("Guard unavailable before tool admission")
            self._assert_policy()
            self._authorize_context(op)
            if self.authority is not None:
                try:
                    self.authority.authorize_operation(op)
                except SessionDenied as error:
                    raise PermitRejected("Session did not authorize tool admission") from error
            refusal = self._metadata_denial(op)
            if refusal is not None:
                raise MetadataRejected(*refusal)

    def _evaluate(self, op: Operation, payload: bytes, state: dict, *, quota=None) -> Decision:
        trace = ["관찰: 신뢰된 연결부에서 계정·자료 등급·목적지 확인"]
        if self.authority is not None:
            try:
                self.authority.authorize_operation(op)
            except SessionDenied as error:
                return Decision("block", error.code, "현재 세션의 권한을 확인할 수 없어 전달을 차단했습니다.",
                    1.0, 0.0, "contain", trace + [error.code], response_action="block", identity_verified=False)
        features = self.brain.features(op, len(payload), state["denials"], state["last_action"])
        novelty, cells = self.brain.assess(features) if self.config.enable_brain else (0.0, [])
        trace.append(f"기억 비교: 새로움 {novelty:.3f}, 활성 세포 {len(cells)}개")
        risk = min(1.0, state["denials"] * 0.19 + novelty * 0.4)
        action, code, reason = "allow", "normal", "허용된 작업입니다."
        metadata_denial = self._metadata_denial(op)
        if metadata_denial is not None:
            action = "block"
            code, reason = metadata_denial
        elif op.classification != "public" and self.config.enable_behavior and state["denials"] >= 3:
            action, code, reason = "block", "attack_chain", "앞선 접근 위반과 연결된 보호 자료 요청입니다."
            risk = max(risk, 0.88)
            trace.append("흐름 추적: 같은 계정의 반복 권한 위반 → 보호 자료 접근")
        elif op.classification != "public":
            if quota is None:
                since = time.time() - self.config.budget_window_seconds
                used = self.audit.used(op.actor_key, op.resource_key, since)
                actor_used = self.audit.used_actor(op.actor_key, since)
            else:
                used, actor_used = quota
            if used + op.release_amount(payload) > self.config.budget_bytes:
                action, code, reason = "block", "release_budget", "계정·자료별 누적 반출 한도를 초과했습니다."
                risk = max(risk, 0.8)
            elif actor_used + op.release_amount(payload) > self.config.actor_budget_bytes:
                action, code, reason = "block", "actor_release_budget", "여러 자료의 조회·반출을 합친 계정 전체 한도를 초과했습니다."
                risk = max(risk, 0.8)
                trace.append(f"전체 한도: 다른 자료·세션도 합산해 {actor_used} B 예약 / {self.config.actor_budget_bytes} B")
            elif op.action == "export" and self.config.enable_brain and novelty >= self.config.novelty_hold_threshold:
                action, code, reason = "hold", "novel_pattern", "학습된 정상 반출과 다른 패턴이므로 전송을 보류했습니다."
                risk = max(risk, 0.6)
        decision = Decision(action, code, reason, round(risk, 4), novelty, "patrol", trace, cells)
        if self.config.enable_adaptive:
            self.controller.restore_actor(op, state.get("controller") or {
                "version": 1, "encoder_id": self.controller.encoder_id,
                "tenant": op.tenant, "actor": op.actor, "history": None})
            if quota is None:
                since = time.time() - self.config.budget_window_seconds
                used = self.audit.used(op.actor_key, op.resource_key, since)
                actor_used = self.audit.used_actor(op.actor_key, since)
            else:
                used, actor_used = quota
            # Give the bounded controller the tighter remaining quota. Both
            # fixed limits were already enforced above and cannot be relaxed.
            if actor_used * self.config.budget_bytes > used * self.config.actor_budget_bytes:
                used, limit = actor_used, self.config.actor_budget_bytes
            else:
                limit = self.config.budget_bytes
            proposal = self.controller.assess(op, op.release_amount(payload), novelty=novelty,
                hard_code=code if action == "block" else None,
                budget_used=used, budget_limit=limit)
            decision.response_action = proposal.action
            decision.suspected_goal = proposal.suspected_goal
            decision.evidence = [item.__dict__ for item in proposal.evidence]
            decision.controller_features = proposal.features
            risk = max(risk, proposal.risk)
            if action == "allow" and proposal.gate != "allow":
                action, code, reason = proposal.gate, "adaptive_step_up", proposal.rationale
            if proposal.action in {"revoke_session", "quarantine_actor"}:
                action = "block"
                trace.append("행동 연결: " + proposal.rationale)
        if action == "block":
            risk = max(risk, 0.75)
        focus = "contain" if action == "block" else "inspect" if action == "hold" or risk >= 0.3 else "patrol"
        trace.append(f"행동 선택: {reason}")
        trace.append("집행 위치: 자료 전달 전")
        decision.action, decision.code, decision.reason = action, code, reason
        decision.risk, decision.focus, decision.trace = round(risk, 4), focus, trace
        return decision

    def _transition_decision(self, op: Operation, decision: Decision, state: dict):
        """Apply the original evaluated-operation response and ordered state fold."""
        response_event_id = None
        if decision.response_action in {"revoke_session", "quarantine_actor"}:
            if self.authority is not None and self.config.enable_containment:
                try:
                    if decision.response_action == "revoke_session":
                        response = self.authority.revoke_session(op.session, decision.reason, actor=op.actor, tenant=op.tenant)
                    else:
                        response = self.authority.quarantine_actor(op.actor, decision.reason, tenant=op.tenant)
                    decision.response_applied = response.get("local_applied") is True
                    self.controller.record_action_result(op, decision.response_action, success=decision.response_applied)
                    response_event_id = self.audit.append({"phase": "response", "actor": op.actor, "tenant": op.tenant,
                        "session": op.session, "action": decision.response_action,
                        "applied": decision.response_applied, "receipt": response})
                    decision.trace.append("권한 집행: " + ("세션 폐기" if decision.response_action == "revoke_session" else "계정 격리"))
                except Exception as error:
                    decision.response_error = type(error).__name__
                    decision.trace.append("권한 집행 결과를 확인할 수 없어 현재 요청은 계속 차단합니다.")
            else:
                decision.response_error = "authority_not_connected"
        if decision.action == "block" and decision.identity_verified:
            if decision.code in self.QUOTA_CODES:
                state["quota_denials"] += 1
            elif decision.code != "attack_chain":
                state["denials"] += 1
            # Every later refusal still invalidates already prepared permits.
            state["epoch"] += 1
        state.update({"risk": decision.risk, "focus": decision.focus,
                      "last_action": op.action, "last_seen": time.time()})
        if self.config.enable_adaptive and decision.identity_verified:
            state["controller"] = self.controller.snapshot_actor(op)
        if op.resource not in state["resources"]:
            state["resources"] = (state["resources"] + [op.resource])[-12:]
        if decision.action != "allow":
            state["evidence"] = (state["evidence"] + [decision.code])[-8:]
        return response_event_id

    def prepare(self, op: Operation, payload: bytes) -> tuple[Decision, Permit | None]:
        return self._prepare(op, payload, time.perf_counter())

    def _prepare(self, op: Operation, payload: bytes, started: float) -> tuple[Decision, Permit | None]:
        # A returned capability must outlive a COMMITTED decision/reservation,
        # not a host transaction that may later roll back independently.
        with self.lock, self.audit.lock:
            try:
                outer = self.audit.db.in_transaction
            except Exception:
                raise GuardUnavailable("Audit is unavailable before permit preparation") from None
            if outer:
                raise GuardUnavailable("Permit preparation requires its own committed transaction") from None
            before = set(self.pending)
            try:
                return self._prepare_owned(op, payload, started)
            except BaseException:
                # _prepare_owned may have registered a local capability before
                # SQLite's final COMMIT failed. Never retain that orphan.
                for token in set(self.pending) - before:
                    self.pending.pop(token, None)
                raise

    def _prepare_owned(self, op: Operation, payload: bytes, started: float) -> tuple[Decision, Permit | None]:
        with self.lock, self.audit.atomic():
            if not self.available:
                raise GuardUnavailable("Guard is unavailable; no permit issued")
            if type(payload) is not bytes:
                # A bytes subclass can override len/concatenation while a
                # transport still sends its different underlying buffer.
                raise TypeError("Payload must be exact immutable bytes") from None
            if (time.perf_counter() - started) * 1000 > self.config.deadline_ms:
                raise GuardUnavailable("Decision queue deadline exceeded; no permit issued")
            # Keep the reported policy-evaluation metric separate from the
            # admission budget, which also includes lock/database queue time.
            evaluation_started = time.perf_counter()
            self._assert_policy()
            self._authorize_context(op)
            self._refresh_models()
            now = time.monotonic()
            for token in [key for key, pending in self.pending.items() if pending.expires < now]:
                self.pending.pop(token, None)
            state = self._state(op.actor_key)
            state["actor"] = op.actor
            state["tenant"] = op.tenant
            model_features = self.brain.features(op, len(payload), state["denials"], state["last_action"])
            decision = self._evaluate(op, payload, state)
            decision.elapsed_ms = round((time.perf_counter() - evaluation_started) * 1000, 3)
            if (time.perf_counter() - started) * 1000 > self.config.deadline_ms:
                raise GuardUnavailable("Decision deadline exceeded; release refused")
            self.latencies.append(decision.elapsed_ms)
            self.latencies = self.latencies[-2000:]
            self._transition_decision(op, decision, state)
            token = secrets.token_urlsafe(32) if decision.allowed else None
            reservation = None
            if token and op.classification != "public":
                reservation = (hashlib.sha256(token.encode()).hexdigest(), op.actor_key, op.resource_key, time.time(), op.release_amount(payload))
            item = {"phase": "decision", "actor": op.actor, "tenant": op.tenant, "session": op.session,
                    "role": op.role, "resource": op.resource, "classification": op.classification,
                    "operation": op.action, "destination": op.destination,
                    "encoding": op.encoding, "bytes": len(payload), "source_bytes": op.release_amount(payload),
                    "features": model_features,
                    "payload_sha256": hashlib.sha256(payload).hexdigest(),
                    **decision.public()}
            if op.context_id is not None:
                item["context_id"] = op.context_id
            decision.event_id = self.audit.append(item, reservation,
                (op.actor_key, state) if decision.identity_verified else None)
            if not token:
                return decision, None
            self.pending[token] = _Pending(op.fingerprint(payload), op.actor_key,
                time.monotonic() + self.config.permit_ttl_seconds, self.policy_version,
                state["epoch"], decision.event_id)
            return decision, Permit(token)


    @staticmethod
    def _resource_components(plan, payload):
        """Validate bounded trusted claims; return metadata then real members."""
        if type(payload) is not bytes or not 1 <= len(payload) <= 4096:
            raise ValueError("Resource wire must be exact bytes of length 1..4096")
        if type(plan) is not ResourceReleasePlan or type(plan.parts) is not tuple or len(plan.parts) > 128:
            raise ValueError("Use an exact bounded resource plan")
        bounds = {name: 256 for name in (
            "actor", "session", "tenant", "resource", "resource_tenant", "destination", "process")}
        bounds.update(role=64, classification=32, action=32, encoding=32)
        common = ("actor", "session", "role", "tenant", "step_up", "action",
                  "destination", "destination_trusted", "encoding", "process", "context_id")
        operations = [plan.metadata]
        previous = 0
        gaps = []
        members = []
        for part in plan.parts:
            if (type(part) is not ResourcePart or type(part.start) is not int
                    or type(part.end) is not int
                    or not previous <= part.start < part.end <= len(payload)):
                raise ValueError("Resource spans must be ordered, disjoint exact integer offsets")
            gaps.append(payload[previous:part.start])
            previous = part.end
            operations.append(part.operation)
            members.append((part.operation, payload[part.start:part.end]))
        gaps.append(payload[previous:])
        keys = set()
        for op in operations:
            if type(op) is not Operation:
                raise ValueError("Every resource needs an exact trusted Operation")
            for name, limit in bounds.items():
                value = getattr(op, name)
                if type(value) is not str or not 1 <= len(value) <= limit:
                    raise ValueError("Invalid exact bounded resource claim: " + name)
            if type(op.step_up) is not bool or type(op.destination_trusted) is not bool:
                raise ValueError("Resource security assertions must be exact booleans")
            if (op.classification != "internal" or op.action != "read"
                    or op.encoding != "raw" or op.source_bytes is not None or op.context_id is not None):
                raise ValueError("Resource v1 supports internal/read/raw without source or context overrides")
            if any(getattr(op, name) != getattr(plan.metadata, name) for name in common):
                raise ValueError("All resource components must share the complete live scope")
            if op.resource_key in keys:
                raise ValueError("Metadata and member resource keys must be distinct")
            keys.add(op.resource_key)
        components = ((plan.metadata, b"".join(gaps)), *members)
        if sum(len(body) for _, body in components) != len(payload):
            raise ValueError("Resource span attribution does not cover the wire")
        return components

    @staticmethod
    def _resource_fingerprint(plan, payload, components):
        descriptor = {
            "metadata": plan.metadata.fingerprint(components[0][1]),
            "parts": [[part.start, part.end, part.operation.fingerprint(body)]
                      for part, (_, body) in zip(plan.parts, components[1:])],
            "amounts": [len(body) for _, body in components],
        }
        encoded = json.dumps(descriptor, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded + b"\x00" + payload).hexdigest()

    def _restore_resource_cache(self, op):
        """Discard speculative folds and reload only after the owned rollback."""
        try:
            if self.audit.db.in_transaction:
                raise GuardUnavailable("Resource rollback completion is unconfirmed")
            with self.audit.atomic():
                self.actors = self.audit.states()
                self._loaded_model_version = None
                self._refresh_models()
                state = self.actors.get(op.actor_key)
                self.controller.restore_actor(op, (state or {}).get("controller") or {
                    "version": 1, "encoder_id": self.controller.encoder_id,
                    "tenant": op.tenant, "actor": op.actor, "history": None})
        except Exception:
            self.available = False

    def prepare_resources(self, plan: ResourceReleasePlan, payload: bytes):
        return self._prepare_resources(plan, payload, time.perf_counter())

    def _prepare_resources(self, plan, payload, started):
        components = self._resource_components(plan, payload)
        if type(self.authority) is not SessionRegistry:
            raise ValueError("Resource v1 requires the native SessionRegistry")
        with self.lock, self.audit.lock:
            try:
                if self.audit.db.in_transaction:
                    raise GuardUnavailable("Resource preparation requires its own committed transaction")
            except GuardUnavailable:
                raise
            except Exception:
                raise GuardUnavailable("Audit unavailable before resource preparation") from None
            before = set(self.resource_pending)
            try:
                return self._prepare_resources_owned(plan, payload, components, started)
            except BaseException as error:
                for token in set(self.resource_pending) - before:
                    self.resource_pending.pop(token, None)
                self._restore_resource_cache(plan.metadata)
                if isinstance(error, (GuardUnavailable, ValueError, TypeError)):
                    raise
                if isinstance(error, Exception):
                    raise GuardUnavailable("Resource preparation persistence is unavailable; charge may be unknown") from error
                raise

    def _prepare_resources_owned(self, plan, payload, components, started):
        with self.audit.atomic():
            if not self.available:
                raise GuardUnavailable("Guard unavailable before resource preparation")
            if (time.perf_counter() - started) * 1000 > self.config.deadline_ms:
                raise GuardUnavailable("Resource decision queue deadline exceeded")
            evaluation_started = time.perf_counter()
            self._assert_policy()
            self._refresh_models()
            expires = time.monotonic() + self.config.permit_ttl_seconds
            stamp = time.time()
            cutoff = stamp - self.config.budget_window_seconds
            for token in [t for t, pending in self.resource_pending.items() if pending.expires < time.monotonic()]:
                self.resource_pending.pop(token, None)
            actor = plan.metadata.actor_key
            state = deepcopy(self._state(actor))
            state.update(actor=plan.metadata.actor, tenant=plan.metadata.tenant)
            actor_used = self.audit.used_actor(actor, cutoff)
            base_used = {op.resource_key: self.audit.used(actor, op.resource_key, cutoff)
                         for op, _ in components}
            actor_prefix = 0
            verified = False
            results = []
            max_risk = 0.0
            for index, (op, body) in enumerate(components):
                features = self.brain.features(op, len(body), state["denials"], state["last_action"])
                decision = self._evaluate(op, body, state,
                    quota=(base_used[op.resource_key], actor_used + actor_prefix))
                if (time.perf_counter() - started) * 1000 > self.config.deadline_ms:
                    raise GuardUnavailable("Resource decision deadline exceeded")
                response_id = None
                if decision.identity_verified:
                    response_id = self._transition_decision(op, decision, state)
                    verified = True
                component = {
                    "phase": "resource_component", "index": index, "actor": op.actor,
                    "tenant": op.tenant, "session": op.session, "role": op.role,
                    "resource": op.resource, "resource_tenant": op.resource_tenant,
                    "classification": op.classification, "operation": op.action,
                    "destination": op.destination, "encoding": op.encoding,
                    "bytes": len(body), "source_bytes": len(body),
                    "payload_sha256": hashlib.sha256(body).hexdigest(),
                    "features": features, "response_event_id": response_id,
                    **decision.public()}
                decision.event_id = self.audit.append(component)
                results.append({"index": index, "resource": op.resource,
                    "resource_tenant": op.resource_tenant, "bytes": len(body),
                    "response_event_id": response_id, **decision.public()})
                max_risk = max(max_risk, decision.risk)
                if not decision.allowed:
                    break
                actor_prefix += len(body)
            if (time.perf_counter() - started) * 1000 > self.config.deadline_ms:
                raise GuardUnavailable("Resource decision deadline exceeded before allocation")
            fields = decision.public()
            fields.update(event_id=None, risk=max_risk, components=tuple(results),
                          evaluated_prefix_count=len(results), total_components=len(components))
            aggregate = ResourceDecision(**fields)
            if aggregate.allowed:
                # Extra full-plan hard AND after the original ordered checks.
                if (actor_used + len(payload) > self.config.actor_budget_bytes
                        or any(base_used[op.resource_key] + len(body) > self.config.budget_bytes
                               for op, body in components)):
                    raise GuardUnavailable("Resource full-plan quota integrity check failed")
                aggregate.code = "resource_batch"
                aggregate.reason = "Every resource component permits this one exact wire."
            aggregate.elapsed_ms = round((time.perf_counter() - evaluation_started) * 1000, 3)
            token = secrets.token_urlsafe(32) if aggregate.allowed else None
            refs = tuple(hashlib.sha256(
                (token + ":resource:" + str(index)).encode()).hexdigest()
                for index in range(len(components))) if token else ()
            failure_index = len(results) - 1 if not aggregate.allowed else None
            item = {"phase": "decision", "resource_batch": True, "actor": plan.metadata.actor,
                "tenant": plan.metadata.tenant, "session": plan.metadata.session,
                "role": plan.metadata.role, "operation": "read", "classification": "internal",
                "destination": plan.metadata.destination, "encoding": "raw",
                "resource": results[-1]["resource"] if failure_index is not None else None,
                "resource_tenant": results[-1]["resource_tenant"] if failure_index is not None else None,
                "resources": [{"resource": op.resource, "resource_tenant": op.resource_tenant,
                               "bytes": len(body)} for op, body in components],
                "failure_component_index": failure_index,
                "bytes": len(payload), "source_bytes": len(payload),
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "reservation_refs": refs, **aggregate.public()}
            aggregate.event_id = self.audit.append(item, actor_state=(actor, state) if verified else None)
            if verified:
                self.actors[actor] = state
            else:
                self.actors.pop(actor, None)
            self.latencies.append(aggregate.elapsed_ms)
            self.latencies = self.latencies[-2000:]
            if token is None:
                return aggregate, None
            for index, ((op, body), ref) in enumerate(zip(components, refs)):
                self.audit.append({"phase": "resource_allocation", "decision_id": aggregate.event_id,
                    "component_index": index, "actor": op.actor, "tenant": op.tenant,
                    "resource": op.resource, "resource_tenant": op.resource_tenant,
                    "bytes": len(body), "reservation_ref": ref},
                    (ref, actor, op.resource_key, stamp, len(body)))
            if (time.perf_counter() - started) * 1000 > self.config.deadline_ms:
                raise GuardUnavailable("Resource allocation deadline exceeded")
            self.resource_pending[token] = _ResourcePending(
                self._resource_fingerprint(plan, payload, components), actor, expires,
                self.policy_version, state["epoch"], aggregate.event_id, refs)
            return aggregate, ResourcePermit(token)

    def cancel_resources(self, permit: ResourcePermit) -> bool:
        """Consume the group; all already committed allocations stay charged."""
        if type(permit) is not ResourcePermit or type(permit.token) is not str:
            raise PermitRejected("Resource cancellation requires a resource permit")
        with self.lock:
            pending = self.resource_pending.pop(permit.token, None)
            if pending is None:
                return False
            try:
                with self.audit.atomic():
                    self.audit.append({"phase": "resource_permit_cancelled",
                        "decision_id": pending.event_id, "reservation_refs": pending.reservation_refs})
                return True
            except Exception:
                raise GuardUnavailable("Resource cancellation could not be recorded") from None

    def commit_resources(self, permit: ResourcePermit, plan: ResourceReleasePlan, payload: bytes,
                         deliver: Callable[[bytes], Any], *, before_emit=None):
        if type(permit) is not ResourcePermit or type(permit.token) is not str:
            raise PermitRejected("Resource release requires a resource permit")
        with self.lock, self.audit.lock:
            try:
                unavailable = self.audit.db.in_transaction
            except Exception:
                unavailable = True
            if unavailable:
                self.resource_pending.pop(permit.token, None)
                raise GuardUnavailable("Resource release requires its own committed transaction")
            pending = self.resource_pending.pop(permit.token, None)
            started_delivery = False
            outcome_error = None
            evidence = {}
            try:
                with self.audit.atomic():
                    if not self.available or type(self.authority) is not SessionRegistry:
                        raise GuardUnavailable("Native resource authority unavailable")
                    self._assert_policy()
                    try:
                        components = self._resource_components(plan, payload)
                    except (ValueError, TypeError):
                        raise PermitRejected("Resource release plan is invalid") from None
                    if (pending is None
                            or pending.fingerprint != self._resource_fingerprint(plan, payload, components)):
                        raise PermitRejected("Unknown, consumed or mismatched resource permit")
                    if pending.expires < time.monotonic() or pending.policy_version != self.policy_version:
                        raise PermitRejected("Expired or policy-invalidated resource permit")
                    if pending.actor_epoch != self._state(plan.metadata.actor_key)["epoch"]:
                        raise PermitRejected("A later violation invalidated the resource permit")
                    evidence = {"decision_id": pending.event_id, "actor": plan.metadata.actor,
                        "tenant": plan.metadata.tenant, "bytes": len(payload),
                        "reservation_refs": pending.reservation_refs,
                        "resources": [op.resource for op, _ in components]}
                    self.audit.append({"phase": "resource_release", **evidence})
                    with ExitStack() as guards:
                        for op, _ in components:
                            guards.enter_context(self.authority.release_guard(op))
                        if before_emit is not None:
                            if not callable(before_emit):
                                raise PermitRejected("Resource final admission must be callable")
                            before_emit()
                        started_delivery = True
                        try:
                            result = deliver(payload)
                            self.audit.append({"phase": "resource_delivered", **evidence})
                        except Exception as error:
                            outcome_error = error
                            self.audit.append({"phase": "resource_delivery_unknown",
                                **evidence, "authorized_bytes": len(payload),
                                "error_type": type(error).__name__})
                if outcome_error is not None:
                    raise ReleaseUncertain("Resource wire delivery failed; actual receipt is unknown") from outcome_error
                return result
            except Exception as error:
                if not started_delivery:
                    if isinstance(error, SessionDenied):
                        raise PermitRejected("Current native session refused resource release") from error
                    if isinstance(error, AuthorityUnavailable):
                        raise GuardUnavailable("Native session unavailable before resource release") from error
                    raise
                if not isinstance(error, ReleaseUncertain):
                    try:
                        self.audit.append({"phase": "resource_delivery_unknown", **evidence,
                            "authorized_bytes": len(payload), "error_type": type(error).__name__})
                    except Exception:
                        self.available = False
                    raise ReleaseUncertain("Resource emission began before persistence failed") from error
                raise

    def perform_resources(self, plan: ResourceReleasePlan, payload: bytes,
                          deliver: Callable[[bytes], Any], *, before_emit=None):
        if before_emit is not None and not callable(before_emit):
            raise ValueError("Use a trusted resource final admission callback")
        started = time.perf_counter()
        with self.lock:
            decision, permit = self._prepare_resources(plan, payload, started)
            if permit is None:
                return decision, None
            return decision, self.commit_resources(
                permit, plan, payload, deliver, before_emit=before_emit)


    def confirm_normal(self, event_id: int, review_note: str):
        """Trusted operator feedback; unavailable through public HTTP endpoints.

        Only a novelty hold can become a confirmed normal example. Hard access
        and egress rules remain in force. Feedback is audited and replayed.
        """
        with self.lock, self.audit.lock:
            self._require_owned_model_transaction()
            return self._confirm_normal_owned(event_id, review_note)

    def _confirm_normal_owned(self, event_id, review_note):
        with self.lock, self.audit.atomic():
            self._assert_policy()
            self._refresh_models()
            review_note = (self.authority.sanitize_review_note(review_note)
                           if self.authority is not None else sanitize_review_note(review_note))
            entry = self.audit.get(event_id)
            if entry.get("resource_batch") is True:
                raise ValueError("Reviewed batch feedback is unsupported in resource v1")
            if entry.get("phase") != "decision" or entry.get("code") != "novel_pattern":
                raise ValueError("Only a reviewed novelty hold can be learned as normal")
            if not isinstance(review_note, str) or not 1 <= len(review_note.strip()) <= 240:
                raise ValueError("Provide a short independent review note without secrets")
            features = entry.get("features")
            if not isinstance(features, dict):
                raise ValueError("Event has no trainable features; generate a new reviewed sample")
            key = f"{features['role']}:{features['action']}"
            if len(self.brain.normal.get(key, [])) >= 512:
                raise ValueError("Curate the reviewed model before adding more samples")
            candidate = deepcopy(self.brain)
            candidate.learn_confirmed(features, confirmed=True)
            self.audit.append({"phase": "confirmed_normal", "source_event": event_id,
                               "features": features, "review_note": review_note.strip()})
            self.policy_version += 1

    def confirm_experience(self, event_id: int, label: str, review_note: str):
        """Persist independently reviewed normal/danger sequence experience."""
        with self.lock, self.audit.lock:
            self._require_owned_model_transaction()
            return self._confirm_experience_owned(event_id, label, review_note)

    def _confirm_experience_owned(self, event_id, label, review_note):
        with self.lock, self.audit.atomic():
            self._assert_policy()
            review_note = (self.authority.sanitize_review_note(review_note)
                           if self.authority is not None else sanitize_review_note(review_note))
            self._refresh_models()
            entry = self.audit.get(event_id)
            if entry.get("resource_batch") is True:
                raise ValueError("Reviewed batch feedback is unsupported in resource v1")
            if entry.get("phase") != "decision" or not entry.get("identity_verified", True):
                raise ValueError("A verified-identity decision is required")
            features = entry.get("controller_features")
            candidate = AdaptiveController(encoder=self.brain.encode)
            candidate.restore(self.controller.snapshot())
            candidate.learn_confirmed(features, label=label,
                review_reference=review_note, confirmed=True)
            self.audit.append({"phase": "controller_training", "source_event": event_id,
                "features": features, "label": label, "review_note": review_note})
            self.policy_version += 1

    def revoke_review(self, review_event_id: int, review_note: str) -> dict:
        """Trusted opt-in withdrawal; never expose storage diagnostics."""
        error_kind = None
        try:
            return self._revoke_review_owned(review_event_id, review_note)
        except AuditError:
            error_kind = AuditError
        except GuardUnavailable:
            error_kind = GuardUnavailable
        if error_kind is not None:
            raise error_kind('Review withdrawal could not be committed under the enabled policy') from None

    def _revoke_review_owned(self, review_event_id: int, review_note: str) -> dict:
        """Withdraw one reviewed memory through an opt-in trusted host policy.

        Use the review's audit ID, not its source decision ID. Original evidence
        remains intact; duplicate calls do not advance the epoch again. A later
        explicit approval is a new review and is not silently withdrawn too.
        This does not restore actors, sessions or charged release budgets.
        """
        from .review_lifecycle import valid_source, valid_revocation_note
        with self.lock, self.audit.lock:
            self._require_owned_model_transaction()
            if not self.config.enable_review_revocation:
                raise GuardUnavailable('Review withdrawals require an explicitly enabled shared policy') from None
            if type(review_event_id) is not int or review_event_id < 1:
                raise ValueError('Choose a committed review event identifier') from None
            with self.audit.atomic():
                self._assert_policy()
                note = (self.authority.sanitize_review_note(review_note) if self.authority is not None
                        else sanitize_review_note(review_note))
                if not valid_revocation_note(note):
                    raise ValueError('Provide a valid UTF-8 review withdrawal note of at most 240 characters') from None
                history = self.audit.review_history()
                review = history['reviews'].get(review_event_id)
                if review is None or not valid_source(review_event_id, review, history['decisions']):
                    raise ValueError('Choose a committed review with a source decision') from None
                withdrawn = history['revocations'].get(review_event_id)
                if withdrawn is None:
                    event_id = self.audit.append({'phase':'review_revoked', 'revocation_version':1,
                        'review_event_id':review_event_id, 'review_phase':review['phase'],
                        'review_sha256':history['digests'][review_event_id],
                        'source_event':review['source_event'], 'review_note':note})
                    self.policy_version += 1
                else:
                    event_id = withdrawn['event_id']
                # Do not refresh or alter either live model before COMMIT.
                # An old permit is fenced by the new durable epoch; the next
                # prepare/restart rebuilds the ordered active review set.
                return {'review_event_id':review_event_id, 'revocation_event_id':event_id,
                    'source_event_id':review['source_event'], 'review_phase':review['phase'],
                    'policy_version':self.policy_version, 'already_revoked':withdrawn is not None}

    def restore_actor(self, actor: str, administrator: str, review_note: str, *, tenant="team-a"):
        """Trusted operator recovery; old sessions and pending permits stay invalid."""
        if self.authority is None:
            raise GuardUnavailable("No session authority is connected")
        key = json.dumps([tenant, actor], ensure_ascii=False, separators=(",", ":"))
        try:
            with self.lock:
                with self.audit.atomic():
                    self._assert_policy()
                    previous = self._state(key)
                    recovery = self.authority.begin_restoration(actor, administrator, review_note, tenant=tenant)
                    review_note = recovery["review_note"]
                    state = {"actor": actor, "tenant": tenant, "denials": 0,
                        "quota_denials": 0, "denial_semantics": self.DENIAL_SEMANTICS, "risk": 0,
                        "last_action": "none", "focus": "patrol", "epoch": previous["epoch"] + 1,
                        "last_seen": time.time(), "resources": [], "evidence": []}
                    self.audit.append({"phase": "actor_recovery_review", "actor": actor, "tenant": tenant,
                        "administrator": administrator, "review_note": review_note,
                        "recovery_sha256": hashlib.sha256(recovery["ticket"].encode()).hexdigest()},
                        actor_state=(key, state))
                # Quarantine remains active until the independent review and
                # actor-state reset have both survived the audit COMMIT.
                receipt = self.authority.complete_restoration(recovery["ticket"])
                self.actors[key] = state
                try:
                    self.audit.append({"phase": "actor_restored", "actor": actor, "tenant": tenant,
                        "administrator": administrator, "review_note": review_note, "receipt": receipt})
                    receipt["guard_completion_recorded"] = True
                except Exception:
                    # The review is durable and the authority has its own
                    # completion evidence; do not pretend restoration failed.
                    self.available = False
                    receipt["guard_completion_recorded"] = False
            return receipt
        except (ValueError, PermissionError):
            raise
        except Exception:
            self.available = False
            raise

    def cancel(self, permit: Permit) -> bool:
        """Consume a prepared local permit without releasing or refunding data.

        Cancellation only reduces authority, so it remains available after a
        policy/session/context transition or a local availability change. The
        event is committed before True when this call owns the audit transaction;
        a host-owned outer transaction still requires the host's own COMMIT.
        A missing permit returns False without touching the store. Persistence
        failure never restores the local capability, including failed transaction
        entry. Its original quota reservation stays charged.
        """
        if type(permit) is not Permit or type(permit.token) is not str:
            raise PermitRejected("Cancellation requires a local permit") from None
        token = permit.token
        with self.lock:
            pending = self.pending.pop(token, None)
            if pending is None:
                return False
            try:
                with self.audit.atomic():
                    self.audit.append({"phase": "permit_cancelled", "decision_id": pending.event_id})
                return True
            except Exception:
                raise GuardUnavailable("Permit cancellation could not be recorded") from None

    def commit(self, permit: Permit, op: Operation, payload: bytes,
               deliver: Callable[[bytes], Any], *, before_emit=None) -> Any:
        """Use a committed permit in an owned audit transaction, once only.

        A caller-owned transaction on this audit connection is refused before
        emission and consumes the local permit without refunding its charge.
        """
        if type(permit) is not Permit or type(permit.token) is not str:
            raise PermitRejected("Single release requires a single-operation permit") from None
        with self.lock, self.audit.lock:
            unavailable = False
            try:
                unavailable = self.audit.db.in_transaction
            except Exception:
                unavailable = True
            if unavailable:
                if type(permit) is Permit and type(permit.token) is str:
                    self.pending.pop(permit.token, None)
                raise GuardUnavailable("Release requires its own committed audit transaction") from None
            return self._commit_owned(permit, op, payload, deliver, before_emit=before_emit)

    def _commit_owned(self, permit: Permit, op: Operation, payload: bytes,
                      deliver: Callable[[bytes], Any], *, before_emit=None) -> Any:
        """Consume a payload-bound, single-use permit before invoking the sender.

        Evaluation, quota reservation and release are serialized in this local
        implementation. This favors correctness over high-throughput operation.
        ``before_emit`` is a trusted transport's side-effect-free final admission
        check, never a model argument. It runs after both live guards enter and
        must not emit data or change identity state. Its failure is pre-release.
        """
        started_delivery = False
        outcome_error = None
        pending = None
        try:
            with self.lock, self.audit.atomic():
                pending = self.pending.pop(permit.token, None)
                if type(payload) is not bytes:
                    raise PermitRejected("Release requires exact immutable bytes") from None
                if not self.available:
                    raise GuardUnavailable("Guard unavailable before commit")
                self._assert_policy()
                if not pending or pending.fingerprint != op.fingerprint(payload):
                    raise PermitRejected("Unknown, consumed or payload-mismatched permit")
                if pending.expires < time.monotonic() or pending.policy_version != self.policy_version:
                    raise PermitRejected("Expired or invalidated permit")
                if pending.actor_epoch != self._state(op.actor_key)["epoch"]:
                    raise PermitRejected("A later violation invalidated this actor's permit")
                self.audit.append({"phase": "release", "decision_id": pending.event_id,
                    "actor": op.actor, "tenant": op.tenant, "resource": op.resource, "bytes": len(payload)})
                # Both live authorities must ENTER before the callback starts.
                # A guard admission failure is a zero-delivery refusal, while
                # either authority's final COMMIT can fail after real delivery.
                context_guard = self._context_guard(op)
                with context_guard, (self.authority.release_guard(op) if self.authority is not None else nullcontext()):
                    if before_emit is not None:
                        if not callable(before_emit):
                            raise PermitRejected("Final release admission check must be callable") from None
                        before_emit()
                    started_delivery = True
                    try:
                        result = deliver(payload)
                        self.audit.append({"phase": "delivered", "decision_id": pending.event_id,
                            "actor": op.actor, "tenant": op.tenant, "resource": op.resource, "bytes": len(payload)})
                    except Exception as error:
                        outcome_error = error
                        self.audit.append({"phase": "delivery_unknown", "decision_id": pending.event_id,
                            "actor": op.actor, "tenant": op.tenant, "resource": op.resource,
                            "authorized_bytes": len(payload), "error_type": type(error).__name__})
            if outcome_error is not None:
                raise ReleaseUncertain("Permitted delivery failed; receipt must be checked") from outcome_error
            return result
        except Exception as error:
            if not started_delivery:
                if isinstance(error, ConversationDenied):
                    raise PermitRejected("Current conversation refused release") from error
                if isinstance(error, ConversationUnavailable):
                    raise GuardUnavailable("Conversation authority unavailable before delivery") from error
                if isinstance(error, SessionDenied):
                    raise PermitRejected("Current session authority refused release") from error
                if isinstance(error, AuthorityUnavailable):
                    raise GuardUnavailable("Session authority unavailable before delivery") from error
                raise
            if not isinstance(error, ReleaseUncertain):
                try:
                    self.audit.append({"phase": "delivery_unknown", "decision_id": pending.event_id,
                        "actor": op.actor, "tenant": op.tenant, "resource": op.resource,
                        "authorized_bytes": len(payload), "error_type": type(error).__name__})
                except Exception:
                    self.available = False
                raise ReleaseUncertain("Release started before persistence failed; check receipt") from error
            raise

    def perform(self, op: Operation, payload: bytes,
                deliver: Callable[[bytes], Any], *, before_emit=None) -> tuple[Decision, Any]:
        if before_emit is not None and not callable(before_emit):
            raise ValueError('Use a trusted final admission callback') from None
        started = time.perf_counter()
        with self.lock:
            decision, permit = self._prepare(op, payload, started)
            if permit is None:
                return decision, None
            if before_emit is None:
                return decision, self.commit(permit, op, payload, deliver)
            return decision, self.commit(permit, op, payload, deliver, before_emit=before_emit)

    def summary(self) -> dict:
        with self.lock:
            try:
                self._assert_policy()
                policy_current = True
            except GuardUnavailable:
                policy_current = False
            values = sorted(self.latencies)
            return {"available": self.available and policy_current, "policy_version": self.policy_version,
                    "policy_current": policy_current, "policy_fingerprint": self._policy_fingerprint,
                    "brain_enabled": self.config.enable_brain,
                    "budget_bytes": self.config.budget_bytes,
                    "actor_budget_bytes": self.config.actor_budget_bytes,
                    "window_seconds": self.config.budget_window_seconds,
                    "actors": [{"actor": actor, **state} for actor, state in self.actors.items()][-40:],
                    "brain": self.brain.summary(), "controller": self.controller.summary(),
                    "authority_connected": self.authority is not None, "counts": self.audit.counts(),
                    "latency": {"samples": len(values), "p50_ms": values[len(values)//2] if values else 0,
                                "p95_ms": values[min(len(values)-1, int(len(values)*0.95))] if values else 0}}
