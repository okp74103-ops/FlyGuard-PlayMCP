from __future__ import annotations

import hashlib
from contextlib import contextmanager
from dataclasses import dataclass, field
import json
from pathlib import Path
import sqlite3
import threading
import time

from .sessions import sanitize_review_note


class AuditError(RuntimeError):
    pass


class PolicyMismatch(AuditError):
    """A worker's policy differs from the durable binding or cannot be checked."""


@dataclass
class _CountsTransaction:
    base_tag: tuple[int, int, int] | None
    expected_changes: int = 0
    delta: dict = field(default_factory=dict)


class AuditLog:
    """Durable pre-release decisions and budget reservations, with hash chaining.

    Hash chaining detects accidental/unsophisticated edits, not a host admin
    who rewrites the whole database and chain. No payload or bearer token is logged.
    """

    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        # This cache serves UI statistics only, never enforcement or verification.
        self._counts_cache: dict | None = None
        self._counts_cache_tag: tuple[int, int, int] | None = None
        self._counts_transaction: _CountsTransaction | None = None
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, body TEXT NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS reservations (token TEXT PRIMARY KEY, actor TEXT NOT NULL, resource TEXT NOT NULL, ts REAL NOT NULL, amount INTEGER NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS actor_state (actor TEXT PRIMARY KEY, body TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS guard_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            with self.atomic():
                if self.db.execute("SELECT value FROM guard_metadata WHERE key='policy_version'").fetchone() is None:
                    if self.db.execute("SELECT 1 FROM guard_metadata WHERE key IN ('policy_descriptor','policy_fingerprint') LIMIT 1").fetchone():
                        raise PolicyMismatch("Bound policy version is missing; release refused")
                    self.db.execute("INSERT INTO guard_metadata VALUES('policy_version', '1')")
            self.db.execute("CREATE INDEX IF NOT EXISTS reservations_scope ON reservations(actor,resource,ts)")
            self.db.execute("CREATE INDEX IF NOT EXISTS reservations_actor_window ON reservations(actor,ts)")
            self.db.commit()
            self.verify()
            self.policy_version()
            self.bound_policy()
        except Exception:
            self.db.close()
            raise

    def verify(self) -> bool:
        with self.lock:
            previous = "0" * 64
            for event_id, stamp, body, recorded_previous, digest in self.db.execute("SELECT * FROM events ORDER BY id"):
                computed = hashlib.sha256((previous + body).encode()).hexdigest()
                if previous != recorded_previous or digest != computed:
                    raise AuditError(f"Audit chain mismatch at event {event_id}")
                previous = digest
            return True

    @contextmanager
    def atomic(self):
        """Serialize state inspection/reservation/release across DB connections.

        An outer transaction owns the SQLite write lock until the actual sender
        has returned. Nested append calls cannot accidentally commit that lock.
        """
        with self.lock:
            outer = not self.db.in_transaction
            try:
                if outer:
                    self.db.execute("BEGIN IMMEDIATE")
                    self._counts_transaction = self._begin_counts_transaction()
                yield self
                if outer:
                    self.db.commit()
                    self._commit_counts_transaction()
            except sqlite3.Error as error:
                self._invalidate_counts()
                if outer:
                    self.db.rollback()
                raise AuditError("Audit transaction failed; release refused") from error
            except BaseException:
                self._invalidate_counts()
                if outer:
                    self.db.rollback()
                raise
            finally:
                if outer:
                    self._counts_transaction = None

    def _counts_tag(self) -> tuple[int, int, int]:
        return (self.db.execute("PRAGMA data_version").fetchone()[0],
            self.db.execute("PRAGMA schema_version").fetchone()[0], self.db.total_changes)

    def _invalidate_counts(self):
        self._counts_cache = None
        self._counts_cache_tag = None

    def _begin_counts_transaction(self) -> _CountsTransaction:
        if self._counts_cache is not None:
            try:
                tag = self._counts_tag()
                if tag == self._counts_cache_tag:
                    return _CountsTransaction(tag)
            except sqlite3.Error:
                pass  # Optional UI bookkeeping must not prevent an authorized transaction.
        self._invalidate_counts()
        return _CountsTransaction(None)

    def _track_counts_write(self):
        if self._counts_transaction is not None:
            self._counts_transaction.expected_changes += 1

    def _track_counts_append(self, item: dict, encoded: str):
        self._track_counts_write()
        transaction = self._counts_transaction
        if (transaction is None or transaction.base_tag is None
                or self._counts_cache is None or item.get("phase") != "decision"):
            return
        try:
            # Match a later JSON scan, including missing or nonstandard actions.
            action = json.loads(encoded).get("action", "error")
            transaction.delta["total"] = transaction.delta.get("total", 0) + 1
            transaction.delta[action] = transaction.delta.get(action, 0) + 1
        except (TypeError, ValueError):
            # Preserve append's behavior for malformed historical/UI-only data;
            # counts() will perform its original scan and raise if appropriate.
            self._invalidate_counts()

    def _commit_counts_transaction(self):
        transaction = self._counts_transaction
        if (transaction is None or transaction.base_tag is None
                or self._counts_cache is None or self._counts_cache_tag != transaction.base_tag):
            self._invalidate_counts()
            return
        try:
            tag = self._counts_tag()
        except sqlite3.Error:
            self._invalidate_counts()
            return
        if (tag[:2] != transaction.base_tag[:2]
                or tag[2] - transaction.base_tag[2] != transaction.expected_changes):
            # External commits, raw DML/DDL, metadata writes and extra trigger
            # writes invalidate the append-only assumption.
            self._invalidate_counts()
            return
        updated = dict(self._counts_cache)
        for action, amount in transaction.delta.items():
            updated[action] = updated.get(action, 0) + amount
        self._counts_cache = updated
        self._counts_cache_tag = tag

    def append(self, body: dict, reservation: tuple | None = None,
               actor_state: tuple[str, dict] | None = None) -> int:
        if reservation is not None:
            _, _, _, _, amount = reservation
            if type(amount) is not int or not 0 <= amount <= 2**63 - 1:
                raise ValueError("Reservation bytes must be a nonnegative signed 64-bit integer")
        with self.atomic():
            stamp = time.time()
            item = {**body, "timestamp": stamp}
            encoded = json.dumps(item, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            last = self.db.execute("SELECT digest FROM events ORDER BY id DESC LIMIT 1").fetchone()
            previous = last[0] if last else "0" * 64
            digest = hashlib.sha256((previous + encoded).encode()).hexdigest()
            cursor = self.db.execute("INSERT INTO events(ts,body,previous,digest) VALUES(?,?,?,?)", (stamp, encoded, previous, digest))
            self._track_counts_append(item, encoded)
            if reservation:
                self.db.execute("INSERT INTO reservations VALUES(?,?,?,?,?)", reservation)
                self._track_counts_write()
            if actor_state:
                actor, state = actor_state
                self.db.execute("INSERT INTO actor_state VALUES(?,?) ON CONFLICT(actor) DO UPDATE SET body=excluded.body", (actor, json.dumps(state)))
                self._track_counts_write()
            return cursor.lastrowid

    def state(self, actor_key: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT body FROM actor_state WHERE actor=?", (actor_key,)).fetchone()
            return json.loads(row[0]) if row else None

    def denial_history(self, actor: str, tenant: str) -> dict:
        """Reconstruct reviewed-epoch denial evidence for a legacy actor counter.

        Quota refusals and derived attack-chain blocks are distinguished from
        independent security violations. Uncertain historical identity / scope
        / decision metadata sets ``ambiguous`` rather than justifying a weaker
        counter. A trusted recovery review or completed recovery starts a new
        epoch. Call within ``atomic()`` when comparing with persisted actor state.
        """
        if not isinstance(actor, str) or not actor or not isinstance(tenant, str) or not tenant:
            raise ValueError("Actor and tenant identifiers are required")
        result = {"total": 0, "security_denials": 0, "quota_denials": 0,
            "derived_denials": 0, "ambiguous": False, "last_event": None}
        recovery_phases = {"actor_recovery_review", "actor_restored"}

        def pairs(items):
            value = {}
            for key, child in items:
                if key in value:
                    raise ValueError("Duplicate historical event key")
                value[key] = child
            return value

        def mark_ambiguous(event_id):
            result["ambiguous"] = True
            result["last_event"] = event_id

        with self.lock:
            for event_id, body in self.db.execute("SELECT id,body FROM events ORDER BY id"):
                try:
                    event = json.loads(body, object_pairs_hook=pairs)
                    if not isinstance(event, dict):
                        raise ValueError("Historical event must be an object")
                except (TypeError, ValueError, UnicodeError, RecursionError):
                    # An unreadable record cannot prove that this actor was absent.
                    mark_ambiguous(event_id)
                    continue
                if event.get("identity_verified", True) is False:
                    continue
                phase = event.get("phase")
                if not isinstance(phase, str) or not phase:
                    if event.get("actor") == actor and event.get("action") == "block":
                        recorded_tenant = event.get("tenant")
                        if not isinstance(recorded_tenant, str) or recorded_tenant == tenant:
                            mark_ambiguous(event_id)
                    continue
                if phase not in recovery_phases and phase != "decision":
                    continue
                recorded_tenant = event.get("tenant")
                if isinstance(recorded_tenant, str) and recorded_tenant and recorded_tenant != tenant:
                    continue  # Explicitly different tenants never change this history.
                recorded_actor = event.get("actor")
                if recorded_actor != actor:
                    if (not isinstance(recorded_actor, str) or not recorded_actor) and event.get("action") == "block":
                        mark_ambiguous(event_id)
                    continue
                verified = event.get("identity_verified", True)
                if verified is False:
                    continue
                if type(verified) is not bool:
                    mark_ambiguous(event_id)
                    continue
                if not isinstance(recorded_tenant, str) or not recorded_tenant:
                    mark_ambiguous(event_id)
                    continue
                if phase in recovery_phases:
                    result.update(total=0, security_denials=0, quota_denials=0,
                        derived_denials=0, ambiguous=False, last_event=event_id)
                    continue
                action = event.get("action")
                if action in ("allow", "hold"):
                    continue
                if action != "block":
                    mark_ambiguous(event_id)
                    continue
                result["total"] += 1
                result["last_event"] = event_id
                code = event.get("code")
                if code in ("release_budget", "actor_release_budget"):
                    result["quota_denials"] += 1
                elif code == "attack_chain":
                    if (result["derived_denials"] == 0
                            and result["security_denials"] + result["quota_denials"] < 3):
                        # Legacy attack_chain required three earlier independent
                        # blocks. Later records cannot fill a hole in that order.
                        mark_ambiguous(event_id)
                    result["derived_denials"] += 1
                else:
                    result["security_denials"] += 1
                    if not isinstance(code, str) or not code.strip():
                        mark_ambiguous(event_id)
            return result

    def policy_version(self) -> int:
        with self.lock:
            row = self.db.execute("SELECT value FROM guard_metadata WHERE key='policy_version'").fetchone()
            try:
                version = int(row[0]) if row is not None else 0
            except (TypeError, ValueError, OverflowError) as error:
                raise AuditError("Stored policy version is invalid; release refused") from error
            if row is None or version < 1 or str(version) != row[0]:
                raise AuditError("Stored policy version is invalid; release refused")
            return version

    def advance_policy(self, minimum: int | None = None) -> int:
        if minimum is not None and (type(minimum) is not int or minimum < 1):
            raise ValueError("Policy version minimum must be a positive integer")
        with self.atomic():
            version = max(self.policy_version() + 1, minimum or 1)
            self.db.execute("UPDATE guard_metadata SET value=? WHERE key='policy_version'", (str(version),))
            return version

    @staticmethod
    def _encode_policy(descriptor: dict) -> tuple[str, str]:
        def validate(value):
            if isinstance(value, dict):
                if not all(isinstance(key, str) for key in value):
                    raise ValueError("Policy object keys must be strings")
                for child in value.values():
                    validate(child)
            elif isinstance(value, list):
                for child in value:
                    validate(child)
            elif value is not None and type(value) not in (str, bool, int, float):
                raise ValueError("Policy descriptor must contain JSON values")
        if not isinstance(descriptor, dict):
            raise ValueError("Policy descriptor must be a JSON object")
        try:
            validate(descriptor)
            encoded = json.dumps(descriptor, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False)
            fingerprint = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        except (TypeError, ValueError, UnicodeError, RecursionError, RuntimeError) as error:
            raise ValueError("Policy descriptor must be a finite, valid UTF-8 JSON object") from error
        return encoded, fingerprint

    def bound_policy(self) -> dict | None:
        """Read one consistent policy/version snapshot, rejecting damaged metadata."""
        with self.atomic():
            stored = dict(self.db.execute("SELECT key,value FROM guard_metadata WHERE key IN ('policy_descriptor','policy_fingerprint')"))
            if not stored:
                return None
            if set(stored) != {"policy_descriptor", "policy_fingerprint"}:
                raise PolicyMismatch("Stored policy binding is incomplete; release refused")
            def pairs(items):
                value = {}
                for key, child in items:
                    if key in value:
                        raise ValueError("Duplicate policy object key")
                    value[key] = child
                return value
            try:
                descriptor = json.loads(stored["policy_descriptor"], object_pairs_hook=pairs)
                encoded, fingerprint = self._encode_policy(descriptor)
                if encoded != stored["policy_descriptor"] or fingerprint != stored["policy_fingerprint"]:
                    raise ValueError("Stored policy fingerprint does not match canonical JSON")
                version = self.policy_version()
            except (TypeError, ValueError, UnicodeError, RecursionError, AuditError) as error:
                raise PolicyMismatch("Stored policy binding is invalid; release refused") from error
            return {"descriptor": descriptor, "fingerprint": fingerprint, "policy_version": version}

    def bind_policy(self, descriptor: dict) -> str:
        """Atomically establish a policy once; other workers must bind identically."""
        encoded, fingerprint = self._encode_policy(descriptor)
        with self.atomic():
            bound = self.bound_policy()
            if bound is not None:
                if bound["fingerprint"] != fingerprint:
                    raise PolicyMismatch("Worker policy differs from the shared binding; release refused")
                return fingerprint
            self.db.executemany("INSERT INTO guard_metadata(key,value) VALUES(?,?)", (
                ("policy_descriptor", encoded), ("policy_fingerprint", fingerprint)))
            version = self.advance_policy()
            self.append({"phase": "policy_bound", "fingerprint": fingerprint,
                "descriptor": json.loads(encoded), "policy_version": version})
            return fingerprint

    def assert_policy(self, fingerprint: str) -> None:
        """Refuse an unbound, damaged or different policy; call within release atomic()."""
        with self.atomic():
            bound = self.bound_policy()
            if bound is None or not isinstance(fingerprint, str) or bound["fingerprint"] != fingerprint:
                raise PolicyMismatch("Current policy binding does not authorize this worker")

    def replace_policy(self, descriptor: dict, administrator: str, review_note: str) -> dict:
        """Commit a reviewed policy and epoch together, for trusted SDK/CLI callers.

        ``administrator`` must be an already authenticated operator identity.
        This method validates its format; it does not authenticate a claimed name.
        Public request metadata must never be forwarded to this management API.
        """
        encoded, fingerprint = self._encode_policy(descriptor)
        if (not isinstance(administrator, str) or not 1 <= len(administrator) <= 160
                or any(ord(char) < 32 or ord(char) == 127 for char in administrator)
                or sanitize_review_note(administrator) != administrator):
            raise ValueError("An independently authenticated administrator identity is required")
        try:
            administrator.encode("utf-8")
        except UnicodeError as error:
            raise ValueError("Invalid administrator identity") from error
        review_note = sanitize_review_note(review_note)
        with self.atomic():
            bound = self.bound_policy()
            if bound is None:
                raise PolicyMismatch("An existing policy binding is required for reviewed replacement")
            old_guard, new_guard = bound['descriptor'].get('guard'), descriptor.get('guard')
            if (isinstance(old_guard, dict) and old_guard.get('enable_review_revocation') is True
                    and (not isinstance(new_guard, dict) or new_guard.get('enable_review_revocation') is not True)):
                raise PolicyMismatch('Review withdrawal policy cannot be downgraded') from None
            self.db.executemany("UPDATE guard_metadata SET value=? WHERE key=?", (
                (encoded, "policy_descriptor"), (fingerprint, "policy_fingerprint")))
            version = self.advance_policy()
            event_id = self.append({"phase": "policy_changed", "administrator": administrator,
                "review_note": review_note, "previous_fingerprint": bound["fingerprint"],
                "fingerprint": fingerprint, "descriptor": json.loads(encoded), "policy_version": version})
            return {"local_applied": True, "previous_fingerprint": bound["fingerprint"],
                "fingerprint": fingerprint, "policy_version": version, "event_id": event_id,
                "administrator": administrator, "review_note": review_note}

    def used(self, actor: str, resource: str, since: float) -> int:
        with self.lock:
            return self.db.execute("SELECT COALESCE(SUM(amount),0) FROM reservations WHERE actor=? AND resource=? AND ts>=?", (actor, resource, since)).fetchone()[0]

    def used_actor(self, actor_key: str, since: float) -> int:
        """Count every resource reservation for this tenant-qualified actor.

        Python integers keep the exact total even when several individually
        valid SQLite INTEGER amounts exceed SQLite SUM's signed 64-bit range.
        No separate aggregate is needed, so pre-existing reservations and
        committed reservations from other workers are included automatically.
        Call while holding ``atomic()`` when checking a new release budget.
        """
        with self.lock:
            total = 0
            for (amount,) in self.db.execute(
                    "SELECT amount FROM reservations WHERE actor=? AND ts>=?", (actor_key, since)):
                if type(amount) is not int or not 0 <= amount <= 2**63 - 1:
                    raise AuditError("Invalid stored reservation bytes; release refused")
                total += amount
            return total

    def states(self) -> dict:
        with self.lock:
            return {actor: json.loads(body) for actor, body in self.db.execute("SELECT actor,body FROM actor_state")}

    def get(self, event_id: int) -> dict:
        with self.lock:
            row = self.db.execute("SELECT body FROM events WHERE id=?", (event_id,)).fetchone()
            if not row:
                raise ValueError("Audit event not found")
            return json.loads(row[0])

    def confirmed_patterns(self) -> list[dict]:
        with self.lock:
            return [entry['features'] for entry in self.review_history()['active']
                    if entry['phase'] == 'confirmed_normal']

    def controller_memories(self) -> list[dict]:
        with self.lock:
            return [entry for entry in self.review_history()['active']
                    if entry['phase'] == 'controller_training']

    def review_history(self) -> dict:
        from .review_lifecycle import read_review_history, ReviewHistoryError
        with self.lock:
            try:
                return read_review_history(self.db)
            except ReviewHistoryError:
                raise AuditError('Reviewed experience history is unavailable') from None

    def recent(self, limit: int = 100) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT id,body,digest FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [{"id": event_id, **json.loads(body), "audit_hash": digest[:16]} for event_id, body, digest in rows]

    def _scan_counts(self) -> dict:
        result = {"total": 0, "allow": 0, "block": 0, "hold": 0, "error": 0}
        for body, in self.db.execute("SELECT body FROM events"):
            entry = json.loads(body)
            if entry.get("phase") == "decision":
                result["total"] += 1
                action = entry.get("action", "error")
                result[action] = result.get(action, 0) + 1
        return result

    def counts(self) -> dict:
        """Return exact UI counters, reusing only a verified committed snapshot."""
        with self.lock:
            if self.db.in_transaction:
                return self._scan_counts()
            tag = self._counts_tag()
            if self._counts_cache is not None and self._counts_cache_tag == tag:
                return dict(self._counts_cache)
            self._invalidate_counts()
            result = self._scan_counts()
            after = self._counts_tag()
            if after == tag:
                self._counts_cache = dict(result)
                self._counts_cache_tag = after
            return dict(result)

    def close(self):
        with self.lock:
            self.db.close()

    def file_attempts(self, *, limit=20, before_event_id=None, attempt_id=None, max_events=20000):
        """Read a committed, validated snapshot; never authorize or repair data."""
        from .file_attempts import read_file_attempts
        return read_file_attempts(self, limit=limit, before_event_id=before_event_id,
            attempt_id=attempt_id, max_events=max_events)
