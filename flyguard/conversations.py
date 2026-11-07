"""Durable monotone conversation metadata for explicitly connected AI tools.

Context IDs are nonsecret references, not credentials. The trusted host must
authenticate with its current SessionRegistry as well as this authority. It
must classify every initial/imported input and route every output through the
guard. No document bodies, model output or bearer credentials belong here.

Lock order: application/audit -> conversation write lease -> session authority.
A release admitted before expiry may finish while holding its lease; later
label/close/expiry observations serialize behind it. Bound readers/transports.
Hash chains/checksums detect damage, not a host administrator rewriting the DB.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import math
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time


_LABELS = {"public": 0, "internal": 1, "restricted": 2}
_CLAIMS = ("actor", "session", "role", "tenant", "step_up")
_CONTEXT = re.compile(r"ctx_[0-9a-f]{32}\Z")
_LOCAL_CREDENTIAL = re.compile(r"(?:fg1_|fgr1_)[A-Za-z0-9_-]{43}")
_SCHEMA = "flyguard-conversations-v1"
_MAX_INTEGER = 2**63 - 1
_MAX_REFS = 4096
_UNSET = object()
_CODES = frozenset({"invalid_context", "missing_context", "invalid_identity", "identity_mismatch",
    "invalid_metadata", "invalid_ttl", "context_expired", "context_closed", "capacity",
    "invalid_operation", "classification_mismatch", "tenant_boundary", "reference_limit"})


class ConversationDenied(PermissionError):
    def __init__(self, code="invalid_context"):
        self.code = code if type(code) is str and code in _CODES else "invalid_context"
        super().__init__("Conversation authority did not authorize this operation.")


class ConversationUnavailable(RuntimeError):
    """Conversation metadata cannot be trusted; release must be refused."""


class ConversationReleaseUncertain(ConversationUnavailable):
    """Conversation persistence failed after the guarded emitter was admitted."""


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(encoded):
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _parse(encoded):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate metadata key")
            result[key] = value
        return result
    value = json.loads(encoded, object_pairs_hook=pairs)
    if type(encoded) is not str or _json(value) != encoded:
        raise ValueError("Noncanonical metadata")
    return value


def _identifier(value):
    if (type(value) is not str or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or _LOCAL_CREDENTIAL.search(value)):
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeError:
        return False


def _identity(value):
    try:
        if type(value) is dict:
            if set(value) != set(_CLAIMS):
                raise ValueError
            claims = dict(value)
        else:
            claims = {name: getattr(value, name) for name in _CLAIMS}
        if (any(not _identifier(claims[name]) for name in _CLAIMS[:-1])
                or type(claims["step_up"]) is not bool):
            raise ValueError
        return claims
    except Exception:
        raise ConversationDenied("invalid_identity") from None


def _references(values):
    if type(values) not in (tuple, list, set, frozenset) or len(values) > _MAX_REFS:
        raise ConversationDenied("invalid_metadata")
    if any(not _identifier(value) for value in values):
        raise ConversationDenied("invalid_metadata")
    return sorted(set(values))


class ConversationRegistry:
    """SQLite-backed context labels bound exactly to five authenticated claims.

    The first opener binds max_active for the DB. Workers must use the same cap.
    Closure and expiry leave permanent tombstones; an absent/invalid context is
    never replaced with a fresh public record. Mutation inside an emitter lease
    is prohibited. Load/authorize return independent metadata snapshots.
    """

    def __init__(self, path, *, clock=time.time, max_active=256):
        if type(max_active) is not int or not 1 <= max_active <= _MAX_INTEGER or not callable(clock):
            raise ValueError("Conversation capacity and trusted clock are required")
        self.path = str(path)
        self.clock, self.max_active = clock, max_active
        self.lock = threading.RLock()
        self._local = threading.local()
        self._closed = False
        self._observed_floor = 0.0
        if self.path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=5, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA busy_timeout=5000")
            with self._transaction(check_schema=False) as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
                        raise ConversationUnavailable("Unrecognized conversation schema")
                    db.execute("CREATE TABLE conversation_contexts(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL)")
                    db.execute("CREATE TABLE conversation_events(id INTEGER PRIMARY KEY,body TEXT NOT NULL,previous TEXT NOT NULL,digest TEXT NOT NULL)")
                    db.execute("CREATE TABLE conversation_metadata(singleton INTEGER PRIMARY KEY,schema TEXT NOT NULL,clock_floor REAL NOT NULL,max_active INTEGER NOT NULL,digest TEXT NOT NULL)")
                    meta = {"schema": _SCHEMA, "clock_floor": 0.0, "max_active": max_active}
                    db.execute("INSERT INTO conversation_metadata VALUES(1,?,?,?,?)", (_SCHEMA, 0.0, max_active, _digest(_json(meta))))
                    db.execute("PRAGMA user_version=1")
                self._check_schema(db)
                self._verify_events(db)
                now = self._now(db)
                self._expire_all(db, now)
        except Exception as error:
            self.db.close()
            self._closed = True
            if isinstance(error, (ConversationDenied, ConversationUnavailable)):
                raise
            raise ConversationUnavailable("Conversation storage could not be initialized") from None

    def _check_schema(self, db):
        expected = {"conversation_contexts": (("id", "TEXT", 0, 1), ("body", "TEXT", 1, 0), ("digest", "TEXT", 1, 0)),
            "conversation_events": (("id", "INTEGER", 0, 1), ("body", "TEXT", 1, 0),
                ("previous", "TEXT", 1, 0), ("digest", "TEXT", 1, 0)),
            "conversation_metadata": (("singleton", "INTEGER", 0, 1), ("schema", "TEXT", 1, 0),
                ("clock_floor", "REAL", 1, 0), ("max_active", "INTEGER", 1, 0), ("digest", "TEXT", 1, 0))}
        if db.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise ConversationUnavailable("Unrecognized conversation schema")
        for table, columns in expected.items():
            if tuple((row["name"], row["type"], row["notnull"], row["pk"])
                    for row in db.execute("PRAGMA table_info(" + table + ")")) != columns:
                raise ConversationUnavailable("Conversation schema is inconsistent")

    @contextmanager
    def _transaction(self, *, check_schema=True):
        with self.lock:
            if self._closed:
                raise ConversationUnavailable("Conversation authority is closed")
            outer = getattr(self._local, "depth", 0) == 0
            try:
                if outer:
                    self.db.execute("BEGIN IMMEDIATE")
                    if check_schema:
                        self._check_schema(self.db)
                self._local.depth = getattr(self._local, "depth", 0) + 1
                try:
                    yield self.db
                    if outer:
                        self.db.commit()
                except BaseException:
                    if outer:
                        self.db.rollback()
                    raise
                finally:
                    self._local.depth -= 1
            except sqlite3.Error:
                if outer and self.db.in_transaction:
                    self.db.rollback()
                raise ConversationUnavailable("Conversation transaction failed") from None
            except BaseException:
                if outer and self.db.in_transaction:
                    self.db.rollback()
                raise

    def _changing(self):
        if getattr(self._local, "release_depth", 0):
            raise ConversationUnavailable("Conversation changes are forbidden during guarded delivery")

    def _meta(self, db):
        rows = db.execute("SELECT * FROM conversation_metadata").fetchall()
        if len(rows) != 1:
            raise ConversationUnavailable("Conversation metadata is incomplete")
        row = rows[0]
        try:
            if (row["singleton"] != 1 or row["schema"] != _SCHEMA
                    or type(row["max_active"]) is not int or row["max_active"] != self.max_active
                    or type(row["clock_floor"]) not in (int, float)
                    or not math.isfinite(row["clock_floor"]) or row["clock_floor"] < 0):
                raise ValueError
            meta = {"schema": row["schema"], "clock_floor": float(row["clock_floor"]), "max_active": row["max_active"]}
            if _digest(_json(meta)) != row["digest"]:
                raise ValueError
            return meta
        except (TypeError, ValueError, UnicodeError):
            raise ConversationUnavailable("Conversation metadata is inconsistent") from None

    def _now(self, db):
        meta = self._meta(db)
        try:
            observed = self.clock()
            if type(observed) not in (int, float) or not math.isfinite(observed) or observed < 0:
                raise ValueError
            now = max(float(observed), meta["clock_floor"], self._observed_floor)
        except Exception:
            raise ConversationUnavailable("Trusted conversation clock is invalid") from None
        self._observed_floor = now
        if now != meta["clock_floor"]:
            meta["clock_floor"] = now
            db.execute("UPDATE conversation_metadata SET clock_floor=?,digest=? WHERE singleton=1", (now, _digest(_json(meta))))
        return now

    def _decode(self, row):
        try:
            if row is None or type(row["body"]) is not str or _digest(row["body"]) != row["digest"]:
                raise ValueError
            value = _parse(row["body"])
            expected = {"id", "identity", "classification", "source_ids", "source_tenants",
                "protected_tenants", "issued_at", "expires_at", "closed", "closed_reason", "version"}
            if (type(value) is not dict or set(value) != expected or value["id"] != row["id"]
                    or type(value["id"]) is not str or not _CONTEXT.fullmatch(value["id"])
                    or _identity(value["identity"]) != value["identity"]
                    or type(value["classification"]) is not str or value["classification"] not in _LABELS
                    or type(value["closed"]) is not bool
                    or value["closed_reason"] not in ("", "closed", "expired")
                    or value["closed"] != bool(value["closed_reason"])
                    or type(value["version"]) is not int or not 1 <= value["version"] <= _MAX_INTEGER):
                raise ValueError
            for key in ("issued_at", "expires_at"):
                if type(value[key]) is not float or not math.isfinite(value[key]) or value[key] < 0:
                    raise ValueError
            if value["expires_at"] <= value["issued_at"]:
                raise ValueError
            for key in ("source_ids", "source_tenants", "protected_tenants"):
                if type(value[key]) is not list or _references(value[key]) != value[key]:
                    raise ValueError
            if value["classification"] == "public" and value["protected_tenants"]:
                raise ValueError
            return value
        except (KeyError, TypeError, ValueError, UnicodeError, RecursionError, ConversationDenied):
            raise ConversationUnavailable("Stored conversation record is inconsistent") from None

    def _event(self, db, kind, value, now):
        event = {"kind": kind, "timestamp": now, "context": value}
        encoded = _json(event)
        row = db.execute("SELECT digest FROM conversation_events ORDER BY id DESC LIMIT 1").fetchone()
        previous = row[0] if row else "0" * 64
        db.execute("INSERT INTO conversation_events(body,previous,digest) VALUES(?,?,?)", (encoded, previous, _digest(previous + encoded)))

    def _write(self, db, value, now, kind):
        encoded = _json(value)
        if kind == "context_created":
            db.execute("INSERT INTO conversation_contexts VALUES(?,?,?)", (value["id"], encoded, _digest(encoded)))
        else:
            cursor = db.execute("UPDATE conversation_contexts SET body=?,digest=? WHERE id=?",
                (encoded, _digest(encoded), value["id"]))
            if cursor.rowcount != 1:
                raise ConversationUnavailable("Conversation update target is missing")
        self._event(db, kind, value, now)

    def _close_record(self, db, value, now, reason):
        if not value["closed"]:
            if value["version"] == _MAX_INTEGER:
                raise ConversationUnavailable("Conversation version cannot advance")
            value.update(closed=True, closed_reason=reason, version=value["version"] + 1)
            self._write(db, value, now, "context_" + reason)
        return value

    def _expire_all(self, db, now):
        active = 0
        for row in db.execute("SELECT * FROM conversation_contexts ORDER BY id").fetchall():
            value = self._decode(row)
            if not value["closed"] and now >= value["expires_at"]:
                self._close_record(db, value, now, "expired")
            if not value["closed"]:
                active += 1
        return active

    @staticmethod
    def _record(value, now):
        result = json.loads(_json(value))
        result["effective_now"] = float(now)
        return result

    def _checked(self, db, context_id, claims, now, *, allow_closed=False):
        row = db.execute("SELECT * FROM conversation_contexts WHERE id=?", (context_id,)).fetchone()
        if row is None:
            raise ConversationDenied("missing_context")
        value = self._decode(row)
        if not value["closed"] and now >= value["expires_at"]:
            self._close_record(db, value, now, "expired")
        if value["identity"] != claims:
            raise ConversationDenied("identity_mismatch")
        if value["closed"] and not allow_closed:
            raise ConversationDenied("context_expired" if value["closed_reason"] == "expired" else "context_closed")
        return value

    def _access(self, context_id, identity, callback=None, *, allow_closed=False):
        if type(context_id) is not str or not _CONTEXT.fullmatch(context_id):
            raise ConversationDenied("invalid_context")
        claims = _identity(identity)
        result = failure = None
        with self._transaction() as db:
            now = self._now(db)
            try:
                value = self._checked(db, context_id, claims, now, allow_closed=allow_closed)
                if callback is not None:
                    value = callback(db, value, now)
                result = self._record(value, now)
            except ConversationDenied as error:
                failure = error
        if failure is not None:
            raise failure from None
        return result

    def create(self, identity, *, classification, ttl_seconds):
        self._changing()
        claims = _identity(identity)
        if type(classification) is not str or classification not in _LABELS:
            raise ConversationDenied("invalid_metadata")
        try:
            valid_ttl = type(ttl_seconds) in (int, float) and math.isfinite(ttl_seconds) and ttl_seconds > 0
        except (TypeError, ValueError, OverflowError):
            valid_ttl = False
        if not valid_ttl:
            raise ConversationDenied("invalid_ttl")
        failure = result = None
        with self._transaction() as db:
            now = self._now(db)
            expires = now + ttl_seconds
            if not math.isfinite(expires) or expires <= now:
                failure = ConversationDenied("invalid_ttl")
            elif self._expire_all(db, now) >= self.max_active:
                failure = ConversationDenied("capacity")
            else:
                value = {"id": "ctx_" + secrets.token_hex(16), "identity": claims,
                    "classification": classification, "source_ids": [], "source_tenants": [],
                    "protected_tenants": [claims["tenant"]] if classification != "public" else [],
                    "issued_at": float(now), "expires_at": float(expires), "closed": False,
                    "closed_reason": "", "version": 1}
                self._write(db, value, now, "context_created")
                result = self._record(value, now)
        if failure is not None:
            raise failure from None
        return result

    def load(self, context_id, identity):
        return self._access(context_id, identity)

    def raise_label(self, context_id, identity, *, classification, source_ids=(), source_tenants=(), protected_tenants=()):
        self._changing()
        if type(classification) is not str or classification not in _LABELS:
            raise ConversationDenied("invalid_metadata")
        additions = {"source_ids": _references(source_ids), "source_tenants": _references(source_tenants),
            "protected_tenants": _references(protected_tenants)}
        def update(db, value, now):
            changed = False
            if _LABELS[classification] > _LABELS[value["classification"]]:
                value["classification"], changed = classification, True
            for key, references in additions.items():
                merged = sorted(set(value[key]) | set(references))
                if len(merged) > _MAX_REFS:
                    raise ConversationDenied("reference_limit")
                if merged != value[key]:
                    value[key], changed = merged, True
            if value["classification"] == "public" and value["protected_tenants"]:
                raise ConversationDenied("invalid_metadata")
            if changed:
                if value["version"] == _MAX_INTEGER:
                    raise ConversationUnavailable("Conversation version cannot advance")
                value["version"] += 1
                self._write(db, value, now, "context_raised")
            return value
        return self._access(context_id, identity, update)

    def _operation(self, op):
        try:
            context_id = getattr(op, "context_id")
            claims = _identity(op)
            action = getattr(op, "action")
            if action not in ("read", "export"):
                raise ValueError
        except ConversationDenied:
            raise
        except Exception:
            raise ConversationDenied("invalid_operation") from None
        return context_id, claims, action

    @staticmethod
    def _check_export(value, op, action):
        if action == "export":
            label = getattr(op, "classification", None)
            if type(label) is not str or label not in _LABELS or _LABELS[label] < _LABELS[value["classification"]]:
                raise ConversationDenied("classification_mismatch")
            if set(value["protected_tenants"]) - {value["identity"]["tenant"]}:
                raise ConversationDenied("tenant_boundary")

    def authorize_operation(self, op):
        context_id, claims, action = self._operation(op)
        def validate(db, value, now):
            self._check_export(value, op, action)
            return value
        return self._access(context_id, claims, validate)

    @contextmanager
    def release_guard(self, op):
        context_id, claims, action = self._operation(op)
        if type(context_id) is not str or not _CONTEXT.fullmatch(context_id):
            raise ConversationDenied("invalid_context")
        failure = None
        entered = False
        try:
            with self._transaction() as db:
                now = self._now(db)
                try:
                    value = self._checked(db, context_id, claims, now)
                    self._check_export(value, op, action)
                except ConversationDenied as error:
                    failure = error
                if failure is None:
                    self._local.release_depth = getattr(self._local, "release_depth", 0) + 1
                    try:
                        entered = True
                        yield self._record(value, now)
                    finally:
                        self._local.release_depth -= 1
        except ConversationUnavailable:
            if entered:
                raise ConversationReleaseUncertain("Conversation completion failed after guarded delivery began") from None
            raise
        if failure is not None:
            raise failure from None

    def close(self, context_id=_UNSET, identity=_UNSET):
        if context_id is _UNSET and identity is _UNSET:
            return self.shutdown()
        self._changing()
        if context_id is _UNSET or identity is _UNSET:
            raise ConversationDenied("invalid_context")
        return self._access(context_id, identity,
            lambda db, value, now: self._close_record(db, value, now, "closed"), allow_closed=True)

    def _verify_events(self, db):
        previous = "0" * 64
        for row in db.execute("SELECT * FROM conversation_events ORDER BY id"):
            try:
                event = _parse(row["body"])
                if (type(row["id"]) is not int or row["id"] <= 0
                        or row["previous"] != previous or row["digest"] != _digest(previous + row["body"])
                        or type(event) is not dict or set(event) != {"kind", "timestamp", "context"}
                        or event["kind"] not in {"context_created", "context_raised", "context_expired", "context_closed"}
                        or type(event["timestamp"]) not in (int, float) or not math.isfinite(event["timestamp"])
                        or event["timestamp"] < 0):
                    raise ValueError
                encoded_context = _json(event["context"])
                self._decode({"id": event["context"]["id"], "body": encoded_context, "digest": _digest(encoded_context)})
                previous = row["digest"]
            except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
                raise ConversationUnavailable("Conversation evidence chain is inconsistent") from None
        return True

    def verify_events(self):
        with self._transaction() as db:
            self._meta(db)
            return self._verify_events(db)

    def events(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Conversation event limit must be 1 through 1000")
        with self._transaction() as db:
            self._meta(db)
            self._verify_events(db)
            return [{"id": row["id"], **_parse(row["body"]), "digest": row["digest"]}
                for row in db.execute("SELECT id,body,digest FROM conversation_events ORDER BY id DESC LIMIT ?", (limit,))]

    def summary(self):
        with self._transaction() as db:
            now = self._now(db)
            active = self._expire_all(db, now)
            return {"active_contexts": active, "closed_contexts": db.execute("SELECT COUNT(*) FROM conversation_contexts").fetchone()[0] - active,
                "max_active": self.max_active, "effective_now": float(now)}

    def shutdown(self):
        self._changing()
        with self.lock:
            if not self._closed:
                self.db.close()
                self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.shutdown()
