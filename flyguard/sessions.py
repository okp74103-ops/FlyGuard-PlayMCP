"""Persistent session authority for explicitly connected applications.

Only a trusted authentication adapter may issue sessions or call response /
administration methods. Public request claims must never be passed to ``issue``.
The authority stores token hashes, not bearer tokens. It changes its own local
session authority; an external provider is changed only by a configured response
hook that actually acknowledges the action.

``release_guard(operation)`` revalidates the trusted session claims and holds a
SQLite write transaction throughout the actual data-emitting callback. Revoke /
quarantine calls on other registry instances therefore serialize with release:
once revocation returns successfully, a later guarded release cannot begin.
An already authorized, in-flight release finishes before revocation is applied.
Use bounded transports and acquire the application/audit lock BEFORE this guard.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, ContextManager, Iterable, Protocol


_TOKEN = re.compile(r"fg1_[A-Za-z0-9_-]{43}")
_SESSION = re.compile(r"ses_[0-9a-f]{32}\Z")
_RESTORATION_TICKET = re.compile(r"fgr1_[A-Za-z0-9_-]{43}")
_AUTHORITY_ID = re.compile(r"auth_[0-9a-f]{32}\Z")
_PLANE_ID = re.compile(r"plane_[0-9a-f]{32}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class AuthorityUnavailable(RuntimeError):
    """Authority state cannot be checked; callers must refuse release."""


class AuthorityConflict(RuntimeError):
    """An unsafe reentrant change was attempted during guarded delivery."""


class SessionReleaseUncertain(AuthorityUnavailable):
    """Authority completion failed after the guarded body could emit data."""


class SessionDenied(PermissionError):
    def __init__(self, code: str, reason: str):
        self.code = code
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class SessionIdentity:
    actor: str
    session: str
    role: str
    tenant: str = "team-a"
    step_up: bool = False
    issued_at: float = 0.0
    expires_at: float = 0.0
    generation: int = 0


class ReleaseAuthority(Protocol):
    """Contract for an application's own or external-provider authority adapter.

    Implementations must recheck the *current* identity at delivery and serialize
    revocation with that delivery, not merely inspect an old cached principal.
    """

    def authorize_operation(self, operation: Any) -> SessionIdentity: ...
    def release_guard(self, operation: Any) -> ContextManager[SessionIdentity]: ...


def _identifier(value: str, label: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 160
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or _TOKEN.search(value) or _RESTORATION_TICKET.search(value)):
        raise ValueError(f"Invalid {label}")
    try:
        value.encode("utf-8")
    except UnicodeError as error:
        raise ValueError(f"Invalid {label}") from error
    return value


def _reason(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("A review / response reason is required")
    clean = " ".join(_RESTORATION_TICKET.sub("[redacted-restoration-ticket]",
        _TOKEN.sub("[redacted-session-token]", value)).split())
    if not clean or len(clean) > 480:
        raise ValueError("Provide a short response reason without credentials")
    return clean


def sanitize_review_note(value: str) -> str:
    """Validate a short review and redact local bearer/restoration capabilities."""
    return _reason(value)


class SessionRegistry:
    """SQLite-backed, tenant-separated local session authority.

    ``administrator_ids`` is an allowlist of already authenticated, trusted
    operator identifiers. It is not an authentication mechanism; do not expose
    management methods to a caller that can merely claim an identifier.

    ``response_hook`` receives only action / identity metadata after the local
    transaction commits. Return exactly True only after an external identity
    provider acknowledges its own revocation. Failure never undoes local denial.
    """

    def __init__(self, path: str | Path = ":memory:", *,
                 administrator_ids: Iterable[str] = (),
                 default_ttl_seconds: float = 3600.0,
                 busy_timeout_seconds: float = 5.0,
                 clock: Callable[[], float] = time.time,
                 response_hook: Callable[[dict], bool] | None = None):
        if (not math.isfinite(default_ttl_seconds) or default_ttl_seconds <= 0
                or not math.isfinite(busy_timeout_seconds) or busy_timeout_seconds <= 0):
            raise ValueError("Session lifetime and lock timeout must be positive")
        self.path = str(path)
        self._persistent = self.path != ":memory:"
        canonical = os.path.normcase(str(Path(self.path).resolve())) if self._persistent else ":memory:"
        self._path_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        self._containment_binding = None
        self._containment_pin = None
        self.administrators = frozenset(_identifier(item, "administrator") for item in administrator_ids)
        self.default_ttl_seconds = float(default_ttl_seconds)
        self.clock = clock
        self.response_hook = response_hook
        self.lock = threading.RLock()
        self._local = threading.local()
        self._closed = False
        if self.path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=busy_timeout_seconds,
                                  check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute(f"PRAGMA busy_timeout={int(busy_timeout_seconds * 1000)}")
            version = self.db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, 2):
                raise AuthorityUnavailable("Unrecognized session authority schema")
            if version in (0, 1):
                namespace_exists = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='authority_namespace'").fetchone() is not None
                self.db.executescript("""BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS authority_actors (
                    tenant TEXT NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 0,
                    quarantined INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL DEFAULT '', changed_at REAL NOT NULL,
                    PRIMARY KEY(tenant, actor)
                );
                CREATE TABLE IF NOT EXISTS authority_sessions (
                    token_hash TEXT PRIMARY KEY, session TEXT UNIQUE NOT NULL,
                    tenant TEXT NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL,
                    step_up INTEGER NOT NULL, generation INTEGER NOT NULL,
                    issued_at REAL NOT NULL, expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL DEFAULT '', revoked_at REAL,
                    FOREIGN KEY(tenant,actor) REFERENCES authority_actors(tenant,actor)
                );
                CREATE INDEX IF NOT EXISTS authority_session_actor
                    ON authority_sessions(tenant,actor);
                CREATE TABLE IF NOT EXISTS authority_bindings (
                    namespace TEXT NOT NULL, credential_hash TEXT NOT NULL,
                    session TEXT NOT NULL, claims TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY(namespace,credential_hash),
                    UNIQUE(namespace,session),
                    FOREIGN KEY(session) REFERENCES authority_sessions(session)
                );
                CREATE TABLE IF NOT EXISTS authority_restorations (
                    ticket_hash TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL, actor TEXT NOT NULL,
                    expected_generation INTEGER NOT NULL,
                    administrator TEXT NOT NULL, review_note TEXT NOT NULL,
                    created_at REAL NOT NULL, completed_at REAL,
                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK(status IN ('pending','completed','superseded','cancelled')),
                    FOREIGN KEY(tenant,actor) REFERENCES authority_actors(tenant,actor)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS authority_restoration_pending
                    ON authority_restorations(tenant,actor) WHERE status='pending';
                CREATE TABLE IF NOT EXISTS authority_meta (
                    key TEXT PRIMARY KEY, value REAL NOT NULL
                );
                INSERT OR IGNORE INTO authority_meta VALUES('clock_floor',0);
                CREATE TABLE IF NOT EXISTS authority_events (
                    id INTEGER PRIMARY KEY, body TEXT NOT NULL,
                    previous TEXT NOT NULL, digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS authority_namespace (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    body TEXT NOT NULL, digest TEXT NOT NULL
                );
            """)
                current_version = self.db.execute("PRAGMA user_version").fetchone()[0]
                if current_version in (0, 1):
                    genesis, enrollment = self._namespace_anchors()
                    if (namespace_exists or genesis is not None or enrollment is not None
                            or self.db.execute("SELECT 1 FROM authority_namespace").fetchone()):
                        raise AuthorityUnavailable("Session authority migration was refused") from None
                    created = {"authority_id": "auth_" + secrets.token_hex(16),
                        "path_sha256": self._path_sha256, "plane_id": None,
                        "plane_path_sha256": None}
                    self._write_namespace(created, insert=True)
                    self._event(self.db, "authority_namespace_created", time.time(),
                        authority_id=created["authority_id"], path_sha256=created["path_sha256"])
                    self.db.execute("PRAGMA user_version=2")
                elif current_version != 2:
                    raise AuthorityUnavailable("Unrecognized session authority schema") from None
                record = self._read_namespace()
                self.db.commit()
            else:
                record = self._read_namespace()
            self._containment_binding = {name: record[name] for name in ("authority_id", "path_sha256")}
            if record["plane_id"] is not None:
                self._containment_pin = (record["plane_id"], record["plane_path_sha256"])
            self.verify_events()
        except Exception:
            self.db.close()
            self._closed = True
            raise

    @property
    def persistent(self) -> bool:
        return self._persistent

    @property
    def containment_binding(self) -> dict:
        # Cached, immutable namespace metadata: management can durably publish
        # intent without waiting for a Registry lease held by network I/O.
        return dict(self._containment_binding)

    def _read_namespace(self):
        invalid = False
        record = None
        try:
            if self.db.execute("PRAGMA user_version").fetchone()[0] != 2:
                raise ValueError
            rows = self.db.execute("SELECT singleton,body,digest FROM authority_namespace").fetchall()
            if len(rows) != 1 or rows[0]["singleton"] != 1:
                raise ValueError
            body, digest = rows[0]["body"], rows[0]["digest"]
            if type(body) is not str or type(digest) is not str or _DIGEST.fullmatch(digest) is None:
                raise ValueError
            record = json.loads(body)
            if (type(record) is not dict or set(record) != {
                    "authority_id", "path_sha256", "plane_id", "plane_path_sha256"}
                    or json.dumps(record, sort_keys=True, separators=(",", ":")) != body
                    or hashlib.sha256(body.encode("utf-8")).hexdigest() != digest
                    or type(record["authority_id"]) is not str
                    or _AUTHORITY_ID.fullmatch(record["authority_id"]) is None
                    or record["path_sha256"] != self._path_sha256):
                raise ValueError
            plane, path_hash = record["plane_id"], record["plane_path_sha256"]
            if not ((plane is None and path_hash is None) or (
                    type(plane) is str and _PLANE_ID.fullmatch(plane) is not None
                    and type(path_hash) is str and _DIGEST.fullmatch(path_hash) is not None)):
                raise ValueError
            if self._containment_binding is not None and any(
                    record[name] != value for name, value in self._containment_binding.items()):
                raise ValueError
            if self._containment_pin is not None and (plane, path_hash) != self._containment_pin:
                raise ValueError
            genesis, enrollment = self._namespace_anchors()
            if (genesis is None or (genesis["authority_id"], genesis["path_sha256"]) != (
                    record["authority_id"], record["path_sha256"])):
                raise ValueError
            if plane is None:
                if enrollment is not None:
                    raise ValueError
            elif (enrollment is None or (enrollment["plane_id"], enrollment["path_sha256"]) != (plane, path_hash)):
                raise ValueError
        except Exception:
            invalid = True
        if invalid:
            raise AuthorityUnavailable("Session authority namespace is unavailable") from None
        return record

    def _namespace_anchors(self):
        """Bind mutable namespace metadata to the existing immutable ledger.

        A row checksum alone cannot stop a partial row rewrite on restart. The
        unique creation and enrollment records are checked with the entire
        ledger chain, including their order and fixed metadata shapes.
        """
        previous, genesis, enrollment = "0" * 64, None, None
        invalid = False
        try:
            for row in self.db.execute("SELECT body,previous,digest FROM authority_events ORDER BY id"):
                body = row["body"]
                if (type(body) is not str or row["previous"] != previous
                        or row["digest"] != hashlib.sha256((previous + body).encode("utf-8")).hexdigest()):
                    raise ValueError
                previous = row["digest"]
                event = json.loads(body)
                if type(event) is not dict:
                    raise ValueError
                if event.get("kind") in {"authority_namespace_created", "containment_plane_enrolled"}:
                    if (json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")) != body
                            or type(event.get("timestamp")) not in (int, float)
                            or not math.isfinite(event["timestamp"])):
                        raise ValueError
                if event.get("kind") == "authority_namespace_created":
                    if (genesis is not None or enrollment is not None
                            or set(event) != {"kind", "timestamp", "authority_id", "path_sha256"}
                            or type(event["authority_id"]) is not str
                            or _AUTHORITY_ID.fullmatch(event["authority_id"]) is None
                            or type(event["path_sha256"]) is not str
                            or _DIGEST.fullmatch(event["path_sha256"]) is None):
                        raise ValueError
                    genesis = event
                elif event.get("kind") == "containment_plane_enrolled":
                    if (enrollment is not None or genesis is None
                            or set(event) != {"kind", "timestamp", "plane_id", "path_sha256"}
                            or type(event["plane_id"]) is not str or _PLANE_ID.fullmatch(event["plane_id"]) is None
                            or type(event["path_sha256"]) is not str or _DIGEST.fullmatch(event["path_sha256"]) is None):
                        raise ValueError
                    enrollment = event
        except Exception:
            invalid = True
        if invalid:
            raise AuthorityUnavailable("Session authority namespace evidence is unavailable") from None
        return genesis, enrollment

    def _write_namespace(self, record, *, insert=False):
        body = json.dumps(record, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if insert:
            self.db.execute("INSERT INTO authority_namespace VALUES(1,?,?)", (body, digest))
        else:
            self.db.execute("UPDATE authority_namespace SET body=?,digest=? WHERE singleton=1", (body, digest))

    def enroll_containment(self, plane_id, path_sha256, *, enroll=False):
        if (type(enroll) is not bool or type(plane_id) is not str
                or _PLANE_ID.fullmatch(plane_id) is None or type(path_sha256) is not str
                or _DIGEST.fullmatch(path_sha256) is None):
            raise AuthorityUnavailable("Containment plane binding was refused") from None
        with self._transaction() as db:
            record = self._read_namespace()
            pin = (record["plane_id"], record["plane_path_sha256"])
            if pin == (None, None) and enroll:
                record.update(plane_id=plane_id, plane_path_sha256=path_sha256)
                self._write_namespace(record)
                self._event(db, "containment_plane_enrolled", self._now(db),
                            plane_id=plane_id, path_sha256=path_sha256)
            elif pin != (plane_id, path_sha256):
                raise AuthorityUnavailable("Containment plane binding was refused") from None
        self._containment_pin = (plane_id, path_sha256)

    def assert_containment_pin(self, plane_id, path_sha256):
        with self._transaction():
            record = self._read_namespace()
            if (record["plane_id"], record["plane_path_sha256"]) != (plane_id, path_sha256):
                raise AuthorityUnavailable("Containment plane binding was refused") from None

    def _bootstrap_containment_pin(self, plane_id, path_sha256):
        """Check an existing enrollment in an owned read snapshot, never enroll.

        Cold controllers on independent connections can read WAL while a
        registered transport holds the ordinary write/release lease.
        """
        if (type(plane_id) is not str or _PLANE_ID.fullmatch(plane_id) is None
                or type(path_sha256) is not str or _DIGEST.fullmatch(path_sha256) is None):
            raise AuthorityUnavailable("Containment plane binding was refused") from None
        with self.lock:
            if self._closed:
                raise AuthorityUnavailable("Session authority is closed") from None
            if self.db.in_transaction:
                raise AuthorityConflict("Bootstrap requires its own committed snapshot") from None
            with self._read_transaction():
                record = self._read_namespace()
                if (record['plane_id'], record['plane_path_sha256']) != (plane_id, path_sha256):
                    raise AuthorityUnavailable("Containment plane binding was refused") from None
            # Do not retain an enrollment from a caller's uncommitted state.
            self._containment_pin = (plane_id, path_sha256)

    @contextmanager
    def _read_transaction(self):
        with self.lock:
            if self._closed:
                raise AuthorityUnavailable("Session authority is closed") from None
            depth = getattr(self._local, 'read_depth', 0)
            owned = not depth and not getattr(self._local, 'transaction_depth', 0)
            if owned and self.db.in_transaction:
                raise AuthorityConflict("Read verification requires its own committed snapshot") from None
            if not owned and not self.db.in_transaction:
                raise AuthorityUnavailable("Authority snapshot is unavailable") from None
            try:
                if owned: self.db.execute('BEGIN')
                self._local.read_depth = depth + 1
                self._read_namespace()
                yield self.db
                self._read_namespace()
                if owned: self.db.commit()
            except BaseException as error:
                if owned:
                    try: self.db.rollback()
                    except Exception: pass
                if isinstance(error, sqlite3.Error):
                    raise AuthorityUnavailable("Authority read verification failed") from None
                raise
            finally:
                self._local.read_depth = depth

    @contextmanager
    def _transaction(self):
        with self.lock:
            if self._closed:
                raise AuthorityUnavailable("Session authority is closed")
            if getattr(self._local, 'read_depth', 0):
                raise AuthorityConflict("Write authority operations cannot enter a read snapshot") from None
            outer = getattr(self._local, "transaction_depth", 0) == 0
            try:
                if outer:
                    self.db.execute("BEGIN IMMEDIATE")
                self._local.transaction_depth = getattr(self._local, "transaction_depth", 0) + 1
                try:
                    self._read_namespace()
                    yield self.db
                    self._read_namespace()
                    if outer:
                        self.db.commit()
                except BaseException:
                    if outer:
                        self.db.rollback()
                    raise
                finally:
                    self._local.transaction_depth -= 1
            except sqlite3.Error as error:
                if outer and self.db.in_transaction:
                    self.db.rollback()
                raise AuthorityUnavailable("Session authority transaction failed") from error

    def _changing(self):
        if getattr(self._local, "release_depth", 0):
            raise AuthorityConflict("Choose a response before entering the final release guard")
        if getattr(self._local, 'read_depth', 0):
            raise AuthorityConflict("Choose a response outside read-only verification") from None

    @staticmethod
    def sanitize_review_note(value: str) -> str:
        return sanitize_review_note(value)

    def _now(self, db) -> float:
        observed = float(self.clock())
        if not math.isfinite(observed) or observed < 0:
            raise AuthorityUnavailable("Invalid authority clock")
        floor = db.execute("SELECT value FROM authority_meta WHERE key='clock_floor'").fetchone()[0]
        effective = max(observed, floor)
        if effective > floor:
            db.execute("UPDATE authority_meta SET value=? WHERE key='clock_floor'", (effective,))
        return effective

    def _event(self, db, kind: str, now: float, **details) -> dict:
        record = {"kind": kind, "timestamp": now, **details}
        body = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        row = db.execute("SELECT digest FROM authority_events ORDER BY id DESC LIMIT 1").fetchone()
        previous = row[0] if row else "0" * 64
        digest = hashlib.sha256((previous + body).encode()).hexdigest()
        cursor = db.execute("INSERT INTO authority_events(body,previous,digest) VALUES(?,?,?)", (body, previous, digest))
        return {"id": cursor.lastrowid, **record, "digest": digest}

    @staticmethod
    def _digest(token: str) -> str | None:
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            return None
        return hashlib.sha256(b"FlyGuard bearer v1\x00" + token.encode("ascii")).hexdigest()

    def issue(self, actor: str, role: str = "analyst", *, tenant: str = "team-a",
              step_up: bool = False, ttl_seconds: float | None = None) -> str:
        """Trusted authentication boundary only. Return the raw token once."""
        self._changing()
        actor, role, tenant = (_identifier(actor, "actor"), _identifier(role, "role"),
                               _identifier(tenant, "tenant"))
        if type(step_up) is not bool:
            raise ValueError("Step-up must come from a trusted boolean assertion")
        ttl = self.default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("Session lifetime must be positive")
        with self._transaction() as db:
            now = self._now(db)
            actor_row = db.execute("SELECT * FROM authority_actors WHERE tenant=? AND actor=?", (tenant, actor)).fetchone()
            if actor_row and actor_row["quarantined"]:
                raise SessionDenied("actor_quarantined", "Actor is quarantined in this tenant")
            if actor_row and actor_row["role"] != role:
                raise SessionDenied("identity_conflict", "Issuing another session cannot change the actor's role")
            if not actor_row:
                db.execute("INSERT INTO authority_actors(tenant,actor,role,changed_at) VALUES(?,?,?,?)", (tenant, actor, role, now))
            generation = actor_row["generation"] if actor_row else 0
            token = "fg1_" + secrets.token_urlsafe(32)
            session = "ses_" + secrets.token_hex(16)
            db.execute("INSERT INTO authority_sessions(token_hash,session,tenant,actor,role,step_up,generation,issued_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
                       (self._digest(token), session, tenant, actor, role, int(step_up), generation, now, now + ttl))
            self._event(db, "session_issued", now, actor=actor, tenant=tenant, session=session,
                        role=role, step_up=step_up, expires_at=now + ttl)
            return token

    @staticmethod
    def _identity(row) -> SessionIdentity:
        return SessionIdentity(row["actor"], row["session"], row["role"], row["tenant"],
            bool(row["step_up"]), row["issued_at"], row["expires_at"], row["generation"])

    def _checked_session(self, db, session: str, now: float) -> SessionIdentity:
        row = db.execute("""SELECT s.*, a.quarantined, a.generation AS actor_generation,
            a.role AS actor_role FROM authority_sessions AS s
            JOIN authority_actors AS a ON a.tenant=s.tenant AND a.actor=s.actor
            WHERE s.session=?""", (session,)).fetchone()
        if row is None:
            raise SessionDenied("unknown_session", "Session is not registered")
        if row["quarantined"]:
            raise SessionDenied("actor_quarantined", "Actor is quarantined in this tenant")
        if row["revoked"] or row["generation"] != row["actor_generation"]:
            raise SessionDenied("session_revoked", "Session has been revoked")
        if now >= row["expires_at"]:
            raise SessionDenied("session_expired", "Session has expired")
        if row["role"] != row["actor_role"]:
            raise SessionDenied("identity_conflict", "Actor role no longer matches the session")
        return self._identity(row)

    def resolve(self, token: str) -> SessionIdentity | None:
        digest = self._digest(token)
        if digest is None:
            return None
        with self._transaction() as db:
            now = self._now(db)
            row = db.execute("SELECT session FROM authority_sessions WHERE token_hash=?", (digest,)).fetchone()
            if not row:
                return None
            try:
                return self._checked_session(db, row[0], now)
            except SessionDenied:
                return None  # Commit the observed clock floor even for expired tokens.

    def __call__(self, token: str) -> SessionIdentity | None:
        return self.resolve(token)

    def configure_credentials(self, bindings: Iterable[dict], *,
                              namespace: str = "configured-bearer-v1") -> dict[str, str]:
        """Atomically bind trusted opaque credential hashes to persistent sessions.

        The manifest is authoritative for this namespace in this database. A
        removed binding revokes its session across running registry instances.
        Reintroducing a revoked/expired credential does NOT issue a fresh session.
        Claims attached to an existing credential hash can never be rewritten.
        Raw external credentials must be hashed before calling this method.
        """
        self._changing()
        namespace = _identifier(namespace, "credential namespace")
        prepared = []
        seen = set()
        for binding in bindings:
            digest = binding.get("credential_hash")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("A SHA256 credential digest is required")
            if digest in seen:
                raise ValueError("Duplicate credential digest in trusted manifest")
            seen.add(digest)
            claims = {name: _identifier(binding[name], name) for name in ("actor", "role", "tenant")}
            step_up = binding.get("step_up", False)
            if type(step_up) is not bool:
                raise ValueError("Step-up must come from a trusted boolean assertion")
            claims["step_up"] = step_up
            prepared.append((digest, claims, json.dumps(claims, sort_keys=True, separators=(",", ":"))))
        mapping = {}
        with self._transaction() as db:
            now = self._now(db)
            # Validate all immutable existing claims before creating new sessions.
            for digest, claims, serialized in prepared:
                existing = db.execute("SELECT session,claims FROM authority_bindings WHERE namespace=? AND credential_hash=?", (namespace, digest)).fetchone()
                if existing and existing["claims"] != serialized:
                    raise SessionDenied("credential_claims_changed", "A configured credential cannot change its bound identity")
            for digest, claims, serialized in prepared:
                existing = db.execute("SELECT session FROM authority_bindings WHERE namespace=? AND credential_hash=?", (namespace, digest)).fetchone()
                if existing:
                    row = db.execute("SELECT * FROM authority_sessions WHERE session=?", (existing["session"],)).fetchone()
                    if not row or any(row[name] != value for name, value in claims.items()):
                        raise AuthorityUnavailable("Credential binding identity is inconsistent")
                    session = existing["session"]
                    db.execute("UPDATE authority_bindings SET enabled=1 WHERE namespace=? AND credential_hash=?", (namespace, digest))
                else:
                    internal_token = self.issue(claims["actor"], claims["role"],
                        tenant=claims["tenant"], step_up=claims["step_up"])
                    session = db.execute("SELECT session FROM authority_sessions WHERE token_hash=?", (self._digest(internal_token),)).fetchone()[0]
                    db.execute("INSERT INTO authority_bindings(namespace,credential_hash,session,claims) VALUES(?,?,?,?)", (namespace, digest, session, serialized))
                    self._event(db, "credential_bound", now, namespace=namespace,
                        actor=claims["actor"], tenant=claims["tenant"], session=session)
                mapping[digest] = session
            for existing in db.execute("SELECT b.credential_hash,b.session,s.actor,s.tenant FROM authority_bindings b JOIN authority_sessions s ON s.session=b.session WHERE b.namespace=? AND b.enabled=1", (namespace,)).fetchall():
                if existing["credential_hash"] not in seen:
                    db.execute("UPDATE authority_bindings SET enabled=0 WHERE namespace=? AND credential_hash=?", (namespace, existing["credential_hash"]))
                    db.execute("UPDATE authority_sessions SET revoked=1,reason=?,revoked_at=? WHERE session=? AND revoked=0", ("configured credential removed", now, existing["session"]))
                    self._event(db, "configured_credential_removed", now, namespace=namespace,
                        actor=existing["actor"], tenant=existing["tenant"], session=existing["session"])
        return mapping

    def resolve_credential(self, credential_hash: str, *,
                           namespace: str = "configured-bearer-v1") -> SessionIdentity | None:
        """Resolve an opaque credential digest without refreshing its session."""
        if not isinstance(credential_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", credential_hash):
            return None
        with self._transaction() as db:
            now = self._now(db)
            binding = db.execute("SELECT session,claims FROM authority_bindings WHERE namespace=? AND credential_hash=? AND enabled=1", (namespace, credential_hash)).fetchone()
            if not binding:
                return None
            try:
                identity = self._checked_session(db, binding["session"], now)
            except SessionDenied:
                return None
            if any(getattr(identity, name) != value for name, value in json.loads(binding["claims"]).items()):
                raise AuthorityUnavailable("Credential binding claims are inconsistent")
            return identity

    def _checked_operation(self, db, operation, now: float) -> SessionIdentity:
        try:
            claims = {name: getattr(operation, name) for name in ("actor", "session", "role", "tenant", "step_up")}
        except (AttributeError, TypeError) as error:
            raise SessionDenied("invalid_identity", "Trusted operation identity is incomplete") from error
        if (any(not isinstance(claims[name], str) for name in ("actor", "session", "role", "tenant"))
                or type(claims["step_up"]) is not bool or not _SESSION.fullmatch(claims["session"])):
            raise SessionDenied("invalid_identity", "Trusted operation identity is invalid")
        identity = self._checked_session(db, claims["session"], now)
        if any(getattr(identity, name) != value for name, value in claims.items()):
            raise SessionDenied("identity_mismatch", "Operation claims do not match the registered session")
        return identity

    def authorize_operation(self, operation) -> SessionIdentity:
        failure = None
        identity = None
        with self._transaction() as db:
            try:
                identity = self._checked_operation(db, operation, self._now(db))
            except SessionDenied as error:
                failure = error
        if failure:
            raise failure
        return identity

    @contextmanager
    def release_guard(self, operation):
        """Hold final authorization through the actual bounded delivery.

        No response/issue/restore call may be made reentrantly inside this guard.
        Do those decisions first, then use the guard only for final delivery.
        """
        failure = None
        entered = False
        try:
            with self._transaction() as db:
                try:
                    identity = self._checked_operation(db, operation, self._now(db))
                except SessionDenied as error:
                    failure = error
                if failure is None:
                    self._local.release_depth = getattr(self._local, "release_depth", 0) + 1
                    try:
                        entered = True
                        yield identity
                    finally:
                        self._local.release_depth -= 1
        except AuthorityUnavailable as error:
            if entered:
                raise SessionReleaseUncertain("Authority completion failed after guarded delivery began") from error
            raise
        if failure:
            raise failure

    def _external_response(self, event: dict) -> dict:
        result = {**event, "local_applied": True, "external_applied": None,
                  "external_error": None}
        if self.response_hook is None:
            return result
        try:
            result["external_applied"] = self.response_hook(dict(event)) is True
        except Exception as error:
            result["external_applied"] = False
            result["external_error"] = type(error).__name__
        with self._transaction() as db:
            self._event(db, "external_response_result", self._now(db),
                source_event=event["id"], actor=event.get("actor"), tenant=event.get("tenant"),
                acknowledged=result["external_applied"], error_type=result["external_error"])
        return result

    @staticmethod
    def _admit_response(admission_check):
        if admission_check is None:
            return
        admitted = False
        try:
            admitted = callable(admission_check) and admission_check() is True
        except BaseException:
            pass
        if not admitted:
            raise AuthorityUnavailable("Session authority response admission was refused") from None

    @contextmanager
    def confirmation_guard(self, target):
        """Hold a write lease while a trusted reviewer confirms a prior intent.

        Active authority is never enough to clear a durable containment intent.
        Unknown targets or mismatching explicit filters are bounded known
        rejections; a matching target must already be explicitly denied.
        """
        self._changing()
        valid = False
        try:
            if type(target) is not dict:
                raise ValueError
            if target.get("kind") == "session" and set(target) == {"kind", "session", "actor", "tenant"}:
                if type(target["session"]) is not str or _SESSION.fullmatch(target["session"]) is None:
                    raise ValueError
                for name in ("actor", "tenant"):
                    if target[name] is not None:
                        if type(target[name]) is not str:
                            raise ValueError
                        _identifier(target[name], name)
                valid = True
            elif target.get("kind") == "actor" and set(target) == {"kind", "actor", "tenant"}:
                for name in ("actor", "tenant"):
                    if type(target[name]) is not str:
                        raise ValueError
                    _identifier(target[name], name)
                valid = True
        except BaseException:
            pass
        if not valid:
            raise AuthorityUnavailable("Containment confirmation target was refused") from None
        with self._transaction() as db:
            if target["kind"] == "session":
                row = db.execute("SELECT s.*,a.quarantined FROM authority_sessions s "
                    "JOIN authority_actors a ON a.tenant=s.tenant AND a.actor=s.actor "
                    "WHERE s.session=?", (target["session"],)).fetchone()
                if row is None:
                    confirmation = {"confirmation": "rejected", "code": "unknown_session"}
                elif any(target[name] is not None and target[name] != row[name] for name in ("actor", "tenant")):
                    confirmation = {"confirmation": "rejected", "code": "identity_mismatch"}
                elif row["revoked"] == 1 or row["quarantined"] == 1:
                    confirmation = {"confirmation": "denied", "code": "session_revoked"}
                else:
                    raise AuthorityUnavailable("Active authority cannot confirm containment") from None
            else:
                row = db.execute("SELECT quarantined FROM authority_actors WHERE tenant=? AND actor=?",
                    (target["tenant"], target["actor"])).fetchone()
                if row is None:
                    confirmation = {"confirmation": "rejected", "code": "unknown_actor"}
                elif row["quarantined"] == 1:
                    confirmation = {"confirmation": "denied", "code": "actor_quarantined"}
                else:
                    raise AuthorityUnavailable("Active authority cannot confirm containment") from None
            yield confirmation

    def revoke_session(self, session: str, reason: str, *,
                       actor: str | None = None, tenant: str | None = None,
                       admission_check=None) -> dict:
        self._changing()
        reason = _reason(reason)
        with self._transaction() as db:
            row = db.execute("SELECT * FROM authority_sessions WHERE session=?", (session,)).fetchone()
            if not row:
                raise SessionDenied("unknown_session", "Session is not registered")
            if (actor is not None and actor != row["actor"]) or (tenant is not None and tenant != row["tenant"]):
                raise SessionDenied("identity_mismatch", "Response target does not match the registered session")
            self._admit_response(admission_check)
            now = self._now(db)
            if row["revoked"]:
                return {"local_applied": True, "already_revoked": True, "session": session,
                        "actor": row["actor"], "tenant": row["tenant"], "external_applied": None}
            db.execute("UPDATE authority_sessions SET revoked=1,reason=?,revoked_at=? WHERE session=?", (reason, now, session))
            event = self._event(db, "session_revoked", now, session=session,
                actor=row["actor"], tenant=row["tenant"], reason=reason)
        return self._external_response(event)

    def quarantine_actor(self, actor: str, reason: str, *, tenant: str = "team-a",
                         admission_check=None) -> dict:
        self._changing()
        actor, tenant, reason = _identifier(actor, "actor"), _identifier(tenant, "tenant"), _reason(reason)
        with self._transaction() as db:
            row = db.execute("SELECT * FROM authority_actors WHERE tenant=? AND actor=?", (tenant, actor)).fetchone()
            if not row:
                raise SessionDenied("unknown_actor", "Actor is not registered in this tenant")
            self._admit_response(admission_check)
            now = self._now(db)
            cancelled = db.execute("""UPDATE authority_restorations SET status='cancelled',completed_at=?
                WHERE tenant=? AND actor=? AND status='pending'""", (now, tenant, actor)).rowcount
            if cancelled:
                self._event(db, "restoration_cancelled", now, actor=actor, tenant=tenant,
                    reason=reason, cancelled_reviews=cancelled)
            if row["quarantined"]:
                return {"local_applied": True, "already_quarantined": True,
                        "actor": actor, "tenant": tenant, "sessions_revoked": 0,
                        "generation": row["generation"], "external_applied": None}
            generation = row["generation"] + 1
            db.execute("UPDATE authority_actors SET quarantined=1,generation=?,reason=?,changed_at=? WHERE tenant=? AND actor=?", (generation, reason, now, tenant, actor))
            count = db.execute("UPDATE authority_sessions SET revoked=1,reason=?,revoked_at=? WHERE tenant=? AND actor=? AND revoked=0", (reason, now, tenant, actor)).rowcount
            event = self._event(db, "actor_quarantined", now, actor=actor, tenant=tenant,
                reason=reason, sessions_revoked=count, generation=generation)
        return self._external_response(event)

    def begin_restoration(self, actor: str, administrator: str, review_note: str, *,
                          tenant: str = "team-a") -> dict:
        """Durably record reviewed intent while keeping the actor quarantined.

        The caller must commit its own recovery review and reset guarded state
        BEFORE passing the returned opaque ticket to ``complete_restoration``.
        The ticket is an administration capability: never return it to a public
        request or put its plaintext in application logs. Only its hash is saved.
        A new review supersedes a previous pending ticket for this actor.
        """
        self._changing()
        actor, tenant = _identifier(actor, "actor"), _identifier(tenant, "tenant")
        if administrator not in self.administrators:
            raise PermissionError("An independently authenticated, allowlisted administrator is required")
        review_note = _reason(review_note)
        with self._transaction() as db:
            now = self._now(db)
            row = db.execute("SELECT * FROM authority_actors WHERE tenant=? AND actor=?", (tenant, actor)).fetchone()
            if not row:
                raise SessionDenied("unknown_actor", "Actor is not registered in this tenant")
            if not row["quarantined"]:
                raise ValueError("Actor is not quarantined")
            db.execute("""UPDATE authority_restorations SET status='superseded',completed_at=?
                WHERE tenant=? AND actor=? AND status='pending'""", (now, tenant, actor))
            ticket = "fgr1_" + secrets.token_urlsafe(32)
            digest = hashlib.sha256(ticket.encode("ascii")).hexdigest()
            db.execute("""INSERT INTO authority_restorations
                (ticket_hash,tenant,actor,expected_generation,administrator,review_note,created_at)
                VALUES(?,?,?,?,?,?,?)""", (digest, tenant, actor, row["generation"],
                    administrator, review_note, now))
            self._event(db, "restoration_review_started", now, actor=actor, tenant=tenant,
                administrator=administrator, reason=review_note, restoration_id=digest,
                expected_generation=row["generation"])
            return {"ticket": ticket, "restoration_id": digest, "actor": actor,
                "tenant": tenant, "administrator": administrator,
                "review_note": review_note,
                "expected_generation": row["generation"],
                "restoration_pending": True, "local_applied": False}

    def complete_restoration(self, ticket: str) -> dict:
        """Complete a one-use pending review after the application's audit commit.

        Intermediate failures, process termination and newer quarantine/review
        requests leave the actor denied. A ticket and a new authentication are
        both required; completing a review never reactivates old bearer tokens.
        """
        self._changing()
        if not isinstance(ticket, str) or not _RESTORATION_TICKET.fullmatch(ticket):
            raise SessionDenied("invalid_restoration", "Restoration ticket is invalid or no longer current")
        digest = hashlib.sha256(ticket.encode("ascii")).hexdigest()
        with self._transaction() as db:
            now = self._now(db)
            pending = db.execute("SELECT * FROM authority_restorations WHERE ticket_hash=?", (digest,)).fetchone()
            if pending is None or pending["status"] != "pending":
                raise SessionDenied("invalid_restoration", "Restoration ticket is invalid or no longer current")
            if pending["administrator"] not in self.administrators:
                raise PermissionError("The reviewing administrator is no longer allowlisted")
            actor, tenant = pending["actor"], pending["tenant"]
            row = db.execute("SELECT * FROM authority_actors WHERE tenant=? AND actor=?", (tenant, actor)).fetchone()
            if not row or not row["quarantined"] or row["generation"] != pending["expected_generation"]:
                raise SessionDenied("stale_restoration", "Actor state changed after the independent review")
            generation = row["generation"] + 1
            # Old tokens remain tombstoned even after a reviewed restoration.
            db.execute("UPDATE authority_sessions SET revoked=1,reason=?,revoked_at=? WHERE tenant=? AND actor=? AND revoked=0", ("restoration rotated sessions", now, tenant, actor))
            db.execute("UPDATE authority_actors SET quarantined=0,generation=?,reason=?,changed_at=? WHERE tenant=? AND actor=?", (generation, pending["review_note"], now, tenant, actor))
            db.execute("UPDATE authority_restorations SET status='completed',completed_at=? WHERE ticket_hash=?", (now, digest))
            event = self._event(db, "actor_restored", now, actor=actor, tenant=tenant,
                administrator=pending["administrator"], reason=pending["review_note"],
                generation=generation, restoration_id=digest)
        return {**self._external_response(event), "new_authentication_required": True}

    def restore_actor(self, actor: str, administrator: str, review_note: str, *,
                      tenant: str = "team-a") -> dict:
        """Standalone recovery using the authority's own durable review ledger.

        Applications maintaining a separate decision/audit DB must use the two
        phase API so its durable review precedes removal of the quarantine.
        """
        pending = self.begin_restoration(actor, administrator, review_note, tenant=tenant)
        return self.complete_restoration(pending["ticket"])

    def actor_status(self, actor: str, *, tenant: str = "team-a") -> dict | None:
        with self._transaction() as db:
            row = db.execute("SELECT * FROM authority_actors WHERE tenant=? AND actor=?", (tenant, actor)).fetchone()
            return dict(row) if row else None

    def is_quarantined(self, actor: str, *, tenant: str = "team-a") -> bool:
        row = self.actor_status(actor, tenant=tenant)
        return bool(row and row["quarantined"])

    def summary(self) -> dict:
        with self._transaction() as db:
            now = self._now(db)
            active = db.execute("""SELECT COUNT(*) FROM authority_sessions s JOIN authority_actors a
                ON s.tenant=a.tenant AND s.actor=a.actor WHERE s.revoked=0 AND a.quarantined=0
                AND s.generation=a.generation AND s.expires_at>?""", (now,)).fetchone()[0]
            return {"active_sessions": active,
                    "revoked_sessions": db.execute("SELECT COUNT(*) FROM authority_sessions WHERE revoked=1").fetchone()[0],
                    "quarantined_actors": [dict(row) for row in db.execute("SELECT tenant,actor,generation,reason,changed_at FROM authority_actors WHERE quarantined=1 ORDER BY changed_at DESC")],
                    "pending_restorations": [dict(row) for row in db.execute("SELECT tenant,actor,expected_generation,created_at FROM authority_restorations WHERE status='pending' ORDER BY created_at")],
                    "external_response_configured": self.response_hook is not None}

    def events(self, limit: int = 100) -> list[dict]:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Event limit must be between 1 and 1000")
        with self._transaction() as db:
            return [{"id": row["id"], **json.loads(row["body"]), "digest": row["digest"]}
                    for row in db.execute("SELECT id,body,digest FROM authority_events ORDER BY id DESC LIMIT ?", (limit,))]

    def verify_events(self) -> bool:
        with self._read_transaction() as db:
            previous = "0" * 64
            for row in db.execute("SELECT id,body,previous,digest FROM authority_events ORDER BY id"):
                computed = hashlib.sha256((previous + row["body"]).encode()).hexdigest()
                if row["previous"] != previous or row["digest"] != computed:
                    raise AuthorityUnavailable("Session authority evidence chain is inconsistent")
                previous = row["digest"]
            return True

    def close(self):
        self._changing()
        with self.lock:
            if not self._closed:
                self.db.close()
                self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
