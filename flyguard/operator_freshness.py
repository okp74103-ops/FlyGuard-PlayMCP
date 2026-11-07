"""Optional limits on the age of a local Registry operator session.

The server chooses the limit; this module imposes no default duration. A
Registry ``issued_at`` timestamp records session issuance, not proof of when
reauthentication or MFA occurred. Callers must still check the current session,
operator role, allowlist and server-confirmed step-up at the native operation.
This pure policy reads no clock or database and never retains a credential.
"""
from dataclasses import dataclass
import math

from .sessions import AuthorityUnavailable, SessionIdentity


class OperatorFreshnessDenied(PermissionError):
    def __init__(self):
        super().__init__("Operator session age exceeds the configured limit.")


class OperatorFreshnessUnavailable(AuthorityUnavailable):
    def __init__(self):
        super().__init__("Operator session age could not be verified.")


def _finite_number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except (OverflowError, TypeError, ValueError):
        return False


@dataclass(frozen=True)
class OperatorFreshnessPolicy:
    max_age_seconds: float | int | None = None

    def __post_init__(self):
        value = self.max_age_seconds
        if value is not None and (not _finite_number(value) or value <= 0):
            raise ValueError("Operator session age limit must be finite and positive, or None.") from None

    @property
    def enabled(self):
        return self.max_age_seconds is not None

    def check(self, identity, effective_now):
        if self.max_age_seconds is None:
            return True
        if type(identity) is not SessionIdentity:
            raise OperatorFreshnessUnavailable() from None
        issued = identity.issued_at
        if (not _finite_number(issued) or issued < 0
                or not _finite_number(effective_now) or effective_now < 0
                or issued > effective_now):
            raise OperatorFreshnessUnavailable() from None
        age = effective_now - issued
        if not _finite_number(age) or age < 0:
            raise OperatorFreshnessUnavailable() from None
        if age >= self.max_age_seconds:
            raise OperatorFreshnessDenied() from None
        return True
