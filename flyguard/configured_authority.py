"""Persistently bind operator-configured opaque bearers to guarded sessions.

The environment credential is a bootstrap authentication assertion supplied by
the trusted configuration loader. It is not an OpenAI API key. The wrapper keeps
only its domain-separated digest and bound session identifiers. Reopening the
same configuration cannot resurrect a revoked or expired bound session.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
from pathlib import Path
from typing import Iterable

from .sessions import SessionDenied, SessionRegistry


def _credential_digest(token) -> str | None:
    if (not isinstance(token, str) or not 16 <= len(token) <= 4096
            or any(ord(char) < 33 or ord(char) > 126 for char in token)):
        return None
    return hashlib.sha256(b"FlyGuard configured bearer v1\x00" + token.encode("ascii")).hexdigest()


class ConfiguredSessionAuthority:
    """Complete authoritative credential manifest for one local authority DB.

    Use a separate DB/namespace for independently managed configurations. A
    credential removed from this manifest is disabled and its old session is
    revoked, including for earlier running wrapper instances.

    Restoration clears a reviewed actor quarantine locally, but never revives
    old bearer sessions. Rotate the external credential and establish a NEW
    trusted binding after independently authenticating the actor again.
    """

    def __init__(self, path: str | Path, identities: Iterable[dict], *,
                 administrator_ids: Iterable[str] = (),
                 namespace: str = "configured-bearer-v1", **registry_options):
        manifest = list(identities)
        administrators = tuple(administrator_ids)
        if not manifest or len(manifest) > 256:
            raise ValueError("Configure between 1 and 256 trusted identities")
        bindings = []
        digests = set()
        lengths = set()
        raw_tokens = []
        for item in manifest:
            token = item.get("token")
            digest = _credential_digest(token)
            if digest is None:
                raise ValueError("Configured bearer must be 16-4096 visible ASCII characters")
            if digest in digests:
                raise ValueError("Duplicate configured credential")
            digests.add(digest)
            lengths.add(len(token))
            raw_tokens.append(token)
            if not {"actor", "role"} <= item.keys():
                raise ValueError("Trusted actor and role are required")
            bindings.append({"credential_hash": digest, "actor": item["actor"],
                "role": item["role"], "tenant": item.get("tenant", "team-a"),
                "step_up": item.get("step_up", False)})
        # Do not accidentally persist a configured bearer as identity metadata.
        metadata = [value for binding in bindings for key, value in binding.items()
                    if key != "credential_hash"] + list(administrators) + [namespace]
        if any(token in str(value) for token in raw_tokens for value in metadata):
            raise ValueError("Credential material must not appear in identity metadata")
        self._digests = frozenset(digests)
        self._token_lengths = frozenset(lengths)
        self.namespace = namespace
        self._registry = SessionRegistry(path, administrator_ids=administrators, **registry_options)
        try:
            self._bindings = self._registry.configure_credentials(bindings, namespace=namespace)
        except BaseException:
            self._registry.close()
            raise
        self._sessions = frozenset(self._bindings.values())

    def _safe_reason(self, value: str) -> str:
        if not isinstance(value, str) or len(value) > 4096:
            raise ValueError("Provide a short review reason without credentials")
        # Redact known configured credential substrings without retaining their
        # plaintext. This also handles punctuation around an opaque bearer.
        ranges = []
        for size in self._token_lengths:
            if size > len(value):
                continue
            for start in range(len(value) - size + 1):
                if _credential_digest(value[start:start + size]) in self._digests:
                    ranges.append((start, start + size))
        if not ranges:
            return value
        merged = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        pieces, previous = [], 0
        for start, end in merged:
            pieces.extend((value[previous:start], "[redacted-configured-token]"))
            previous = end
        pieces.append(value[previous:])
        return "".join(pieces)

    def _configured_operation(self, operation):
        session = getattr(operation, "session", None)
        if not isinstance(session, str) or session not in self._sessions:
            raise SessionDenied("unconfigured_session", "Operation is outside this credential configuration")

    def resolve(self, token):
        digest = _credential_digest(token)
        if digest not in self._digests:
            return None
        return self._registry.resolve_credential(digest, namespace=self.namespace)

    def __call__(self, token):
        return self.resolve(token)

    def authorize_operation(self, operation):
        self._configured_operation(operation)
        return self._registry.authorize_operation(operation)

    @contextmanager
    def release_guard(self, operation):
        self._configured_operation(operation)
        with self._registry.release_guard(operation) as identity:
            yield identity

    def revoke_session(self, session: str, reason: str, **scope):
        return self._registry.revoke_session(session, self._safe_reason(reason), **scope)

    def quarantine_actor(self, actor: str, reason: str, *, tenant: str = "team-a"):
        return self._registry.quarantine_actor(actor, self._safe_reason(reason), tenant=tenant)

    def restore_actor(self, actor: str, administrator: str, review_note: str, *, tenant: str = "team-a"):
        return self._registry.restore_actor(actor, administrator, self._safe_reason(review_note), tenant=tenant)

    def sanitize_review_note(self, value: str):
        return self._registry.sanitize_review_note(self._safe_reason(value))

    def begin_restoration(self, actor: str, administrator: str, review_note: str, *, tenant: str = "team-a"):
        return self._registry.begin_restoration(actor, administrator, self._safe_reason(review_note), tenant=tenant)

    def complete_restoration(self, ticket: str):
        return self._registry.complete_restoration(ticket)

    def actor_status(self, actor: str, *, tenant: str = "team-a"):
        return self._registry.actor_status(actor, tenant=tenant)

    def is_quarantined(self, actor: str, *, tenant: str = "team-a"):
        return self._registry.is_quarantined(actor, tenant=tenant)

    def summary(self):
        return {**self._registry.summary(), "configured_credentials": len(self._digests),
                "binding_namespace": self.namespace}

    def events(self, limit: int = 100):
        return self._registry.events(limit)

    def verify_events(self):
        return self._registry.verify_events()

    def close(self):
        self._registry.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
