"""Bounded adaptive defense over trusted observations and reviewed sparse memory.

The controller proposes actions; it cannot execute commands, revoke an identity,
or authorize bytes itself. The enforcement/identity adapters must apply a
proposal before release, persist it, and report the actual action result.

Scores are operational policy scores, not calibrated probabilities. Unfamiliar
behavior alone can request observation or step-up, never confirm compromise.
"""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import math
import threading
import time
from typing import Callable, Iterable, Mapping

from .brain import FlyBrain
from .models import Operation


class ControllerCapacityError(RuntimeError):
    """A bounded history could not accept another live identity safely."""


@dataclass(frozen=True)
class Evidence:
    kind: str
    strength: float
    detail: str


@dataclass(frozen=True)
class Proposal:
    action: str
    gate: str
    risk: float
    suspected_goal: str
    evidence: tuple[Evidence, ...]
    features: dict[str, str]
    active_cells: tuple[int, ...]
    normal_similarity: float
    danger_similarity: float
    rationale: str

    def public(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class _Attempt:
    at: float
    session: str
    role: str
    resource: str
    classification: str
    action: str
    destination: str
    destination_trusted: bool
    hard_code: str | None
    size: int


@dataclass
class _Track:
    attempts: deque[_Attempt]
    # Only successful, independently reported containment belongs in this set.
    contained_sessions: set[str]
    last_seen: float


@dataclass(frozen=True)
class _Memory:
    features: dict[str, str]
    signature: frozenset[int]
    label: str
    reference: str


class AdaptiveController:
    """A local, deterministic observe/decide/reobserve controller.

    Typical integration::

        controller = AdaptiveController(encoder=engine.brain.encode)
        proposal = controller.assess(op, len(payload), novelty=novelty,
                                     hard_code=static_violation)
        # enforce hard policy first; hold/block must not call the sender
        # execute registered identity action, then report verified completion
        controller.record_action_result(op, proposal.action, success=True)

    Root callers must authenticate every Operation and supply all observations
    from trusted server state. Public clients must not choose hard_code, quota
    counters, step_up, or the outcome of an identity-control action.
    """

    PROBE_CODES = frozenset({"clearance", "tenant_boundary", "unknown_metadata", "unknown_role"})
    HARD_CODES = PROBE_CODES | frozenset({"egress_boundary", "release_budget", "actor_budget",
                                        "resource_budget", "confirmed_compromise", "session_revoked",
                                        "actor_quarantined", "attack_chain"})
    FEATURE_KEYS = frozenset({"role", "action", "classification", "destination", "encoding",
                             "sequence", "probes", "violations", "targets", "sessions",
                             "quota", "tenant", "step_up", "contained_retry"})

    def __init__(self, encoder: Callable[[dict[str, str]], Iterable[int]] | None = None,
                 *, clock: Callable[[], float] = time.time, window_seconds: float = 300,
                 max_actors: int = 4096, max_attempts: int = 48,
                 memory_capacity: int = 512, encoder_id: str = "flyguard-sparse-v1"):
        if window_seconds <= 0 or max_actors <= 0 or max_attempts < 4 or memory_capacity <= 0:
            raise ValueError("Controller bounds must be positive; keep at least four attempts")
        self._encoder_owner = FlyBrain() if encoder is None else None
        self.encoder = encoder or self._encoder_owner.encode
        self.clock = clock
        self.window_seconds = float(window_seconds)
        self.max_actors = max_actors
        self.max_attempts = max_attempts
        self.memory_capacity = memory_capacity
        self.encoder_id = encoder_id
        self._tracks: dict[tuple[str, str], _Track] = {}
        self._memories: list[_Memory] = []
        self._lock = threading.RLock()

    @staticmethod
    def _identity(op: Operation) -> tuple[str, str]:
        for value in (op.tenant, op.actor, op.session):
            if not isinstance(value, str) or not value or len(value) > 256 or any(ord(char) < 32 for char in value):
                raise ValueError("Trusted identity fields must be nonempty bounded strings")
        for value in (op.role, op.resource, op.resource_tenant, op.classification,
                      op.action, op.destination, op.encoding):
            if not isinstance(value, str) or not value or len(value) > 512 or any(ord(char) < 32 for char in value):
                raise ValueError("Trusted observation metadata is invalid")
        return op.tenant, op.actor

    def _track(self, op: Operation, now: float) -> _Track:
        key = self._identity(op)
        # Never silently forget an active identity to make room for an attacker.
        if key not in self._tracks and len(self._tracks) >= self.max_actors:
            stale = [identity for identity, track in self._tracks.items()
                     if track.last_seen < now - self.window_seconds]
            for identity in stale:
                del self._tracks[identity]
            if len(self._tracks) >= self.max_actors:
                raise ControllerCapacityError("Live identity capacity reached; no adaptive approval")
        track = self._tracks.setdefault(key, _Track(deque(maxlen=self.max_attempts), set(), now))
        while track.attempts and track.attempts[0].at < now - self.window_seconds:
            track.attempts.popleft()
        track.last_seen = now
        return track

    @staticmethod
    def _bucket(value: int, one: str = "one") -> str:
        return "none" if value == 0 else one if value == 1 else "few" if value < 4 else "many"

    def _features(self, op: Operation, attempts: list[_Attempt], hard_code: str | None,
                  budget_used: int, budget_limit: int | None, retry: bool) -> dict[str, str]:
        probes = [event for event in attempts if event.hard_code in self.PROBE_CODES]
        violations = [event for event in attempts if event.hard_code]
        # Sequence encodes order. The same set of requests in a different order
        # is not the same sparse observation.
        stages = []
        for event in attempts[-4:]:
            stage = "probe" if event.hard_code in self.PROBE_CODES else "egress-denied" if event.hard_code == "egress_boundary" else event.action
            stages.append(stage)
        stages.append("probe" if hard_code in self.PROBE_CODES else "egress-denied" if hard_code == "egress_boundary" else op.action)
        ratio = budget_used / budget_limit if budget_limit else 0.0
        return {
            "role": op.role, "action": op.action, "classification": op.classification,
            "destination": "trusted" if op.destination_trusted else op.destination,
            "encoding": op.encoding, "sequence": ">".join(stages),
            "probes": self._bucket(len(probes)), "violations": self._bucket(len(violations)),
            "targets": self._bucket(len({event.resource for event in probes})),
            "sessions": self._bucket(len({event.session for event in attempts} | {op.session})),
            "quota": "exceeded" if ratio > 1 else "near" if ratio >= .8 else "normal",
            "tenant": "same" if op.tenant == op.resource_tenant else "other",
            "step_up": "verified" if op.step_up else "absent",
            "contained_retry": "yes" if retry else "no",
        }

    def _signature(self, features: Mapping[str, str]) -> frozenset[int]:
        signature = frozenset(self.encoder(dict(features)))
        if not signature or len(signature) > 4096 or any(type(index) is not int or index < 0 or index > 1_000_000 for index in signature):
            raise ValueError("Sparse encoder returned an invalid bounded signature")
        return signature

    def _similarities(self, features: dict[str, str], signature: frozenset[int]) -> tuple[float, float]:
        scores = {"normal": 0.0, "danger": 0.0}
        for memory in self._memories:
            # A guest's action is not equivalent to a reviewed operator action.
            if memory.features["role"] != features["role"] or memory.features["action"] != features["action"]:
                continue
            similarity = len(signature & memory.signature) / max(len(signature), len(memory.signature))
            scores[memory.label] = max(scores[memory.label], similarity)
        return scores["normal"], scores["danger"]

    def assess(self, op: Operation, payload_bytes: int, *, novelty: float = 0.0,
               hard_code: str | None = None, budget_used: int = 0,
               budget_limit: int | None = None) -> Proposal:
        """Observe this attempt and propose a bounded, pre-release response.

        Only a trusted policy evaluator may supply hard_code. Unknown nonempty
        policy codes also remain blocked; adding a new policy cannot fail open.
        No observation is automatically inserted into either memory class.
        """
        if type(payload_bytes) is not int or payload_bytes < 0 or type(budget_used) is not int or budget_used < 0:
            raise ValueError("Payload and budget counts must be nonnegative integers")
        if budget_limit is not None and (type(budget_limit) is not int or budget_limit <= 0):
            raise ValueError("Quota limit must be a positive integer")
        if type(novelty) not in {int, float} or not math.isfinite(novelty) or not 0 <= novelty <= 1:
            raise ValueError("Novelty must be finite and in [0, 1]")
        if hard_code is not None and (not isinstance(hard_code, str) or not hard_code or len(hard_code) > 80):
            raise ValueError("Hard policy code must be a short nonempty string")
        now = self.clock()
        if not math.isfinite(now):
            raise ValueError("Trusted clock is invalid")
        with self._lock:
            track = self._track(op, now)
            previous = list(track.attempts)
            protected = op.classification in {"internal", "restricted"}
            release_attempt = protected and op.action in {"read", "export"}
            probes = [event for event in previous if event.hard_code in self.PROBE_CODES]
            distinct_probe_targets = {event.resource for event in probes}
            # A routine quota refusal is not another independent access probe.
            prior_boundary_kinds = {event.hard_code for event in previous if event.hard_code in self.PROBE_CODES}
            after_containment = bool(track.contained_sessions and op.session not in track.contained_sessions)
            features = self._features(op, previous, hard_code, budget_used, budget_limit, after_containment)
            signature = self._signature(features)
            normal_similarity, danger_similarity = self._similarities(features, signature)
            learned_danger = danger_similarity >= .78 and danger_similarity - normal_similarity >= .18
            evidence = []
            risk = min(.18, novelty * .18)
            action, gate, goal = "observe", "allow", "normal_activity"
            rationale = "확인된 정책 위반이나 충분한 위험 근거가 없습니다."

            if novelty >= .35:
                evidence.append(Evidence("unfamiliar_pattern", round(novelty, 4), "정상 기억과 다른 패턴이며 공격 확정 근거는 아닙니다."))
                action, goal = "inspect", "unfamiliar_activity"
                rationale = "낯선 동작을 연결해 관찰합니다."
            if probes:
                evidence.append(Evidence("prior_access_probes", min(.6, len(probes) * .13),
                    f"같은 계정의 최근 권한 위반 시도 {len(probes)}개, 대상 {len(distinct_probe_targets)}개를 연결했습니다."))
                risk = max(risk, min(.6, len(probes) * .14 + max(0, len(distinct_probe_targets) - 1) * .08))
                action, goal = "inspect", "privilege_probe"
                rationale = "앞선 권한 위반과 현재 요청의 연결을 조사합니다."
            if release_attempt and len(probes) >= 2:
                risk = max(risk, .52)
                action, gate, goal = "step_up", "hold", "possible_data_exfiltration"
                rationale = "권한 탐색 뒤 보호 자료를 전달하려는 흐름이므로 추가 인증까지 전달을 보류합니다."
                evidence.append(Evidence("probe_to_release", .65, "권한 위반 시도 뒤 보호 자료 전달 요청이 이어졌습니다."))
            if learned_danger and release_attempt:
                risk = max(risk, .66)
                action, gate, goal = "step_up", "hold", "possible_data_exfiltration"
                rationale = "검토된 위험 경험과 현재 행동 순서가 유사해 추가 확인이 필요합니다."
                evidence.append(Evidence("reviewed_danger_match", round(danger_similarity, 4),
                    f"위험 기억 유사도 {danger_similarity:.3f}, 정상 기억 유사도 {normal_similarity:.3f}입니다."))
            if release_attempt and novelty >= .55 and not op.step_up and not probes:
                risk = max(risk, .45)
                action, gate, goal = "step_up", "hold", "unfamiliar_activity"
                rationale = "보호 자료의 매우 낯선 전달 요청이므로 추가 인증까지 보류합니다."
            if budget_limit and budget_used + payload_bytes > budget_limit and release_attempt:
                # A quota is a trusted hard boundary, including read responses.
                hard_code = hard_code or "release_budget"

            if hard_code:
                action, gate = "block", "block"
                risk = max(risk, .72)
                rationale = "확인된 보호 정책 위반이므로 현재 전달을 차단합니다."
                evidence.append(Evidence("hard_policy", 1.0, f"서버 정책 위반: {hard_code}"))
                if hard_code == "egress_boundary":
                    goal = "possible_data_exfiltration"
                elif hard_code in self.PROBE_CODES:
                    goal = "privilege_probe"
                # Correlate independent policy boundaries with an actual
                # protected egress attempt before proposing token revocation.
                correlated_egress = (hard_code == "egress_boundary" and protected
                    and op.action == "export" and len(probes) >= 2
                    and (len(prior_boundary_kinds) >= 2 or len(distinct_probe_targets) >= 2))
                if correlated_egress:
                    action, risk = "revoke_session", max(risk, .91)
                    rationale = "여러 보호 경계를 탐색한 뒤 미승인 반출을 시도해 해당 세션 폐기를 제안합니다."
                    evidence.append(Evidence("correlated_boundary_escape", .95, "서로 다른 탐색 단서와 미승인 반출 시도를 연결했습니다."))
                # Escalate actor-wide only when a VERIFIED earlier containment
                # was bypassed with another session and new strong evidence.
                if correlated_egress and after_containment:
                    action, risk, goal = "quarantine_actor", .98, "repeated_containment_evasion"
                    rationale = "실제로 폐기한 세션 뒤 다른 세션에서 연관 반출이 재발해 계정 격리를 제안합니다."
                    evidence.append(Evidence("verified_containment_evasion", .98, "확인된 세션 폐기 뒤 새 세션의 연관 침입 시도입니다."))
                if hard_code == "confirmed_compromise":
                    action, risk, goal = "quarantine_actor", 1.0, "confirmed_compromise"
                    rationale = "신뢰된 침해 확인 신호에 따라 계정 격리를 제안합니다."

            # Successful extra authentication only resolves uncertainty. It
            # cannot erase correlated violations or the fixed security policy.
            if gate == "hold" and op.step_up and not probes and not learned_danger:
                gate, action, risk = "allow", "inspect", min(risk, .3)
                rationale = "추가 인증이 확인되어 낯선 동작을 관찰하며 허용합니다."

            track.attempts.append(_Attempt(now, op.session, op.role, op.resource,
                op.classification, op.action, op.destination, op.destination_trusted,
                hard_code, payload_bytes))
            return Proposal(action, gate, round(risk, 4), goal, tuple(evidence),
                features, tuple(sorted(signature)), round(normal_similarity, 5),
                round(danger_similarity, 5), rationale)

    def record_action_result(self, op: Operation, action: str, *, success: bool):
        """Record a trusted executor's result, never the model's own prediction."""
        if action not in {"observe", "inspect", "step_up", "block", "revoke_session", "quarantine_actor"}:
            raise ValueError("Unknown bounded defense action")
        if type(success) is not bool:
            raise ValueError("Action completion must be a trusted boolean")
        with self._lock:
            track = self._track(op, self.clock())
            if success and action in {"revoke_session", "quarantine_actor"}:
                track.contained_sessions.add(op.session)
                if len(track.contained_sessions) > self.max_attempts:
                    # Token authority retains permanent revocations; this is
                    # only a bounded recent-correlation cache.
                    track.contained_sessions = set(sorted(track.contained_sessions)[-self.max_attempts:])

    def learn_confirmed(self, features: Mapping[str, str], *, label: str,
                        review_reference: str, confirmed: bool = False):
        """Learn an independently reviewed normal/danger context signature."""
        if confirmed is not True:
            raise ValueError("Independent confirmation is required")
        if label not in {"normal", "danger"}:
            raise ValueError("Reviewed label must be normal or danger")
        if not isinstance(review_reference, str) or not 1 <= len(review_reference.strip()) <= 240:
            raise ValueError("A short review reference without secrets is required")
        if set(features) != self.FEATURE_KEYS or any(not isinstance(value, str) or not value or len(value) > 160 for value in features.values()):
            raise ValueError("Features must be a complete bounded controller observation")
        signature = self._signature(features)
        with self._lock:
            if any(memory.features == dict(features) and memory.label != label for memory in self._memories):
                raise ValueError("Contradictory reviewed labels require explicit model curation")
            if any(memory.label == label and memory.signature == signature for memory in self._memories):
                return
            if len(self._memories) >= self.memory_capacity:
                raise ControllerCapacityError("Reviewed memory is full; curate it explicitly")
            self._memories.append(_Memory(dict(features), signature, label, review_reference.strip()))

    def snapshot(self) -> dict:
        """Bounded state for the integrator to place in its authenticated audit."""
        with self._lock:
            return {"version": 1, "encoder_id": self.encoder_id,
                "actors": [{"tenant": tenant, "actor": actor, "last_seen": track.last_seen,
                            "attempts": [asdict(event) for event in track.attempts],
                            "contained_sessions": sorted(track.contained_sessions)}
                           for (tenant, actor), track in self._tracks.items()],
                "reviewed_memory": [{"features": dict(memory.features), "label": memory.label,
                                     "review_reference": memory.reference} for memory in self._memories]}

    def snapshot_actor(self, op: Operation) -> dict:
        """Actor-local state for a shared audit transaction in multiple workers.

        Reviewed model memory is deliberately separate from volatile identity
        history. A root integrator can reload this state while holding its
        cross-process transaction, assess, then persist the returned snapshot.
        """
        key = self._identity(op)
        with self._lock:
            track = self._tracks.get(key)
            return {"version": 1, "encoder_id": self.encoder_id,
                    "tenant": op.tenant, "actor": op.actor,
                    "history": None if track is None else {
                        "tenant": op.tenant, "actor": op.actor,
                        "last_seen": track.last_seen,
                        "attempts": [asdict(event) for event in track.attempts],
                        "contained_sessions": sorted(track.contained_sessions)}}

    def restore_actor(self, op: Operation, snapshot: Mapping):
        """Replace exactly one actor from a trusted latest database snapshot."""
        key = self._identity(op)
        if snapshot.get("version") != 1 or snapshot.get("encoder_id") != self.encoder_id:
            raise ValueError("Actor snapshot version/encoder mismatch")
        if (snapshot.get("tenant"), snapshot.get("actor")) != key:
            raise ValueError("Actor snapshot cannot cross identity/tenant boundaries")
        history = snapshot.get("history")
        if history is not None and (history.get("tenant"), history.get("actor")) != key:
            raise ValueError("Nested history cannot cross identity/tenant boundaries")
        temporary = AdaptiveController(self.encoder, clock=self.clock,
            window_seconds=self.window_seconds, max_actors=self.max_actors,
            max_attempts=self.max_attempts, memory_capacity=self.memory_capacity,
            encoder_id=self.encoder_id)
        temporary.restore({"version": 1, "encoder_id": self.encoder_id,
                           "actors": [] if history is None else [history],
                           "reviewed_memory": []})
        with self._lock:
            if key not in self._tracks and key in temporary._tracks:
                self._track(op, self.clock())
            self._tracks.pop(key, None)
            if key in temporary._tracks:
                self._tracks[key] = temporary._tracks[key]

    def restore(self, snapshot: Mapping):
        """Restore a validated audit snapshot; it must never come from a client."""
        if snapshot.get("version") != 1 or snapshot.get("encoder_id") != self.encoder_id:
            raise ValueError("Controller snapshot version/encoder mismatch")
        actors, memories = snapshot.get("actors"), snapshot.get("reviewed_memory")
        if not isinstance(actors, list) or not isinstance(memories, list) or len(actors) > self.max_actors or len(memories) > self.memory_capacity:
            raise ValueError("Controller snapshot exceeds configured bounds")
        now = self.clock()
        new_tracks = {}
        new_memories = []
        for entry in actors:
            if not isinstance(entry, dict) or not isinstance(entry.get("attempts"), list) or len(entry["attempts"]) > self.max_attempts:
                raise ValueError("Invalid bounded actor history")
            tenant, actor = entry.get("tenant"), entry.get("actor")
            sentinel = Operation(actor, "restore", "guest", tenant, "restore", tenant, "public")
            key = self._identity(sentinel)
            contained = entry.get("contained_sessions", [])
            if not isinstance(contained, list) or len(contained) > self.max_attempts or any(not isinstance(item, str) or not item or len(item) > 256 for item in contained):
                raise ValueError("Invalid containment history")
            attempts = deque(maxlen=self.max_attempts)
            for value in entry["attempts"]:
                event = _Attempt(**value)
                if not isinstance(event.at, (int, float)) or not math.isfinite(event.at) or event.at > now + 5:
                    raise ValueError("Invalid trusted history timestamp")
                if type(event.size) is not int or event.size < 0:
                    raise ValueError("Invalid history byte count")
                for field in (event.session, event.role, event.resource, event.classification,
                              event.action, event.destination):
                    if not isinstance(field, str) or not field or len(field) > 512 or any(ord(char) < 32 for char in field):
                        raise ValueError("Invalid bounded history metadata")
                if type(event.destination_trusted) is not bool:
                    raise ValueError("Invalid destination-trust observation")
                if event.hard_code is not None and (not isinstance(event.hard_code, str) or not event.hard_code or len(event.hard_code) > 80):
                    raise ValueError("Invalid historical policy code")
                if event.at >= now - self.window_seconds:
                    attempts.append(event)
            last_seen = entry.get("last_seen", now)
            if not isinstance(last_seen, (int, float)) or not math.isfinite(last_seen) or last_seen > now + 5:
                raise ValueError("Invalid actor timestamp")
            if attempts:
                new_tracks[key] = _Track(attempts, set(contained), min(float(last_seen), now))
        for entry in memories:
            if not isinstance(entry, dict):
                raise ValueError("Invalid reviewed memory record")
            features, label, reference = entry.get("features"), entry.get("label"), entry.get("review_reference")
            if not isinstance(features, dict) or set(features) != self.FEATURE_KEYS or any(not isinstance(value, str) or not value or len(value) > 160 for value in features.values()):
                raise ValueError("Invalid reviewed memory features")
            if label not in {"normal", "danger"} or not isinstance(reference, str) or not 1 <= len(reference) <= 240:
                raise ValueError("Invalid reviewed memory label/reference")
            new_memories.append(_Memory(dict(features), self._signature(features), label, reference))
        with self._lock:
            self._tracks, self._memories = new_tracks, new_memories

    def summary(self) -> dict:
        with self._lock:
            return {"tracked_actors": len(self._tracks), "reviewed_normal": sum(memory.label == "normal" for memory in self._memories),
                    "reviewed_danger": sum(memory.label == "danger" for memory in self._memories),
                    "online_auto_learning": False, "history_window_seconds": self.window_seconds,
                    "actions_executed_by_controller": False}
