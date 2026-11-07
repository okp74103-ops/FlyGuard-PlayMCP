"""Canonical local policy descriptions shared by all workers of one audit DB."""
from __future__ import annotations

from dataclasses import asdict, fields

from .models import GuardConfig


POLICY_SCHEMA = "flyguard-policy-v2"
_FLOAT_FIELDS = ("budget_window_seconds", "permit_ttl_seconds", "deadline_ms", "novelty_hold_threshold")


def describe_policy(config: GuardConfig) -> dict:
    if not isinstance(config, GuardConfig):
        raise ValueError("A validated GuardConfig is required")
    # Revalidate even if an embedding application bypassed frozen dataclass
    # protections. Equal numeric durations must not differ as 60 vs 60.0.
    values = asdict(GuardConfig(**asdict(config)))
    # Preserve the exact pre-extension policy for existing deployments. The
    # opt-in marker makes old workers mismatch rather than ignore withdrawals.
    if not values['enable_review_revocation']:
        values.pop('enable_review_revocation')
    for name in _FLOAT_FIELDS:
        values[name] = float(values[name])
    return {"schema": POLICY_SCHEMA, "guard": values}


def config_from_policy(descriptor: dict) -> GuardConfig:
    if (not isinstance(descriptor, dict) or set(descriptor) != {"schema", "guard"}
            or descriptor["schema"] != POLICY_SCHEMA or not isinstance(descriptor["guard"], dict)
            or set(descriptor["guard"]) not in (
                {field.name for field in fields(GuardConfig)},
                {field.name for field in fields(GuardConfig)} - {'enable_review_revocation'})):
        raise ValueError("Stored policy schema or fields are incompatible")
    config = GuardConfig(**descriptor["guard"])
    if describe_policy(config) != descriptor:
        raise ValueError("Stored policy is not canonical")
    return config


def load_bound_config(audit) -> GuardConfig:
    """Trusted management commands must use the actual stored policy."""
    stored = audit.bound_policy()
    return config_from_policy(stored["descriptor"]) if stored is not None else GuardConfig()
