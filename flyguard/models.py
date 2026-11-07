from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import re


@dataclass(frozen=True)
class Operation:
    """Trusted adapter metadata, never populated from an unauthenticated claim."""

    actor: str
    session: str
    role: str
    tenant: str
    resource: str
    resource_tenant: str
    classification: str
    action: str = "read"
    destination: str = "client"
    destination_trusted: bool = False
    encoding: str = "raw"
    process: str = "web-service"
    step_up: bool = False
    source_bytes: int | None = None
    context_id: str | None = None

    def __post_init__(self):
        if type(self.step_up) is not bool or type(self.destination_trusted) is not bool:
            raise ValueError("Trusted security assertions must be boolean")
        for field_name in ("actor", "session", "role", "tenant", "resource", "resource_tenant"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value or len(value) > 256:
                raise ValueError(f"Invalid trusted identity field: {field_name}")
        if self.source_bytes is not None and (type(self.source_bytes) is not int or not 0 <= self.source_bytes <= 2**63 - 1):
            raise ValueError("Invalid trusted original byte count")
        if self.context_id is not None and (type(self.context_id) is not str
                or re.fullmatch(r"ctx_[0-9a-f]{32}", self.context_id) is None):
            raise ValueError("Invalid trusted conversation context identifier")

    @property
    def actor_key(self) -> str:
        return json.dumps([self.tenant, self.actor], ensure_ascii=False, separators=(",", ":"))

    @property
    def resource_key(self) -> str:
        return json.dumps([self.resource_tenant, self.resource], ensure_ascii=False, separators=(",", ":"))

    def release_amount(self, payload: bytes) -> int:
        return max(len(payload), self.source_bytes or 0)

    def fingerprint(self, payload: bytes) -> str:
        descriptor = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(descriptor.encode() + b"\x00" + payload).hexdigest()


@dataclass
class Decision:
    action: str
    code: str
    reason: str
    risk: float
    novelty: float
    focus: str
    trace: list[str] = field(default_factory=list)
    active_cells: list[int] = field(default_factory=list)
    elapsed_ms: float = 0.0
    event_id: int | None = None
    response_action: str = "observe"
    response_applied: bool = False
    response_error: str | None = None
    suspected_goal: str = "normal_activity"
    evidence: list[dict] = field(default_factory=list)
    controller_features: dict[str, str] = field(default_factory=dict)
    identity_verified: bool = True

    @property
    def allowed(self) -> bool:
        return self.action == "allow"

    def public(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Permit:
    token: str


@dataclass(frozen=True)
class GuardConfig:
    budget_bytes: int = 1024
    budget_window_seconds: float = 60.0
    permit_ttl_seconds: float = 2.0
    deadline_ms: float = 250.0
    novelty_hold_threshold: float = 0.20
    enable_brain: bool = True
    enable_behavior: bool = True
    enable_adaptive: bool = True
    enable_containment: bool = True
    actor_budget_bytes: int = 4096
    enable_review_revocation: bool = False

    def __post_init__(self):
        for value in (self.budget_bytes, self.actor_budget_bytes):
            if type(value) is not int or not 1 <= value <= 2**63 - 1:
                raise ValueError("Release budgets must be positive signed 64-bit integers")
        for value in (self.budget_window_seconds, self.permit_ttl_seconds,
                      self.deadline_ms, self.novelty_hold_threshold):
            if type(value) not in (int, float) or not math.isfinite(value):
                raise ValueError("Guard limits must be finite numbers")
        for value in (self.enable_brain, self.enable_behavior, self.enable_adaptive, self.enable_containment,
                      self.enable_review_revocation):
            if type(value) is not bool:
                raise ValueError("Guard switches must be boolean")
        if self.budget_window_seconds <= 0:
            raise ValueError("Release budget and window must be positive")
        if self.permit_ttl_seconds <= 0 or self.deadline_ms <= 0:
            raise ValueError("Permit lifetime and deadline must be positive")
        if not 0 < self.novelty_hold_threshold <= 1:
            raise ValueError("Novelty threshold must be in (0, 1]")


@dataclass(frozen=True)
class ResourcePart:
    """Trusted attribution of one member's exact span in an immutable wire."""
    operation: Operation
    start: int
    end: int


@dataclass(frozen=True)
class ResourceReleasePlan:
    """One metadata complement plus ordered, disjoint member spans."""
    metadata: Operation
    parts: tuple[ResourcePart, ...]


@dataclass(frozen=True)
class ResourcePermit:
    """Whole-plan capability, never a single-operation Permit."""
    token: str


@dataclass
class ResourceDecision(Decision):
    components: tuple[dict, ...] = ()
    evaluated_prefix_count: int = 0
    total_components: int = 0

    def public(self) -> dict:
        result = asdict(self)
        # No single component's features represent the whole wire. Reviewed
        # batch feedback needs a separate contract before it can be supported.
        result.pop("controller_features", None)
        return result
