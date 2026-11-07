"""Explicitly provisioned, shared SQLite containment intent metadata.

This control database is separate from the session database. Trusted management
code commits begin() BEFORE waiting for the session write lease. Pending/failed
commands survive restart. A completed/rejected command still advances its exact
target's last-begin revision, so an older observer cannot miss a short intent.

Only host administration may call begin/finish/reconcile. In particular reconcile
must run inside the matching SessionRegistry confirmation guard, after that guard
has proved current denial or a known rejected target. The store never calls that
registry, a transport, or a cancellation callback while holding its transaction.
An original command capability is not needed for reconciliation after a crash.

Checksums and the event chain detect damaged, missing or inconsistently modified
metadata, not an administrator rewriting the entire database and its hashes.
Registry enrollment must independently pin this store's plane ID and path hash.
No reason, bearer credential or document/model payload belongs in this database.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading


_MAX_INTEGER = 2**63 - 1
_UNSET = object()
_ZERO = "0" * 64
_APP_ID = 0x46474350
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_AUTHORITY = re.compile(r"auth_[0-9a-f]{32}\Z")
_PLANE = re.compile(r"plane_[0-9a-f]{32}\Z")
_SESSION = re.compile(r"ses_[0-9a-f]{32}\Z")
_CREDENTIAL = re.compile(r"(?:fg1_|fgr1_)[A-Za-z0-9_-]{43}")
_STATUSES = frozenset({"pending", "failed", "completed", "rejected", "resolved"})
_UNRESOLVED = frozenset({"pending", "failed"})
_META_KEYS = frozenset({"schema", "plane_id", "path_sha256", "authority_binding",
    "max_pending", "revision", "epoch", "ticket_count", "target_count",
    "event_count", "event_head", "state_digest", "meta_digest"})
_CODES = frozenset({"blocked", "invalid_scope", "invalid_target", "invalid_observation",
    "stale_observation", "inactive_ticket", "capacity"})
_SCHEMA = {
    "containment_meta": "CREATE TABLE containment_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "containment_tickets": "CREATE TABLE containment_tickets (ticket_hash TEXT PRIMARY KEY, revision INTEGER UNIQUE NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL, digest TEXT NOT NULL)",
    "containment_targets": "CREATE TABLE containment_targets (target TEXT PRIMARY KEY, last_begin_revision INTEGER NOT NULL, digest TEXT NOT NULL)",
    "containment_events": "CREATE TABLE containment_events (id INTEGER PRIMARY KEY, body TEXT NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL)",
    "containment_ticket_target": "CREATE INDEX containment_ticket_target ON containment_tickets(target,revision)",
}


class ContainmentUnavailable(RuntimeError):
    def __init__(self, _ignored=None):
        super().__init__("Containment intent storage is unavailable")


class ContainmentBlocked(PermissionError):
    def __init__(self, code="blocked"):
        self.code = code if type(code) is str and code in _CODES else "blocked"
        super().__init__("Containment intent did not authorize this operation")


class ContainmentTicket:
    """An issuing command's private, nonserializable control capability."""
    __slots__ = ("_plane_id", "_nonce")

    def __init__(self):
        raise TypeError("Containment tickets are issued by their store") from None

    def __setattr__(self, _name, _value):
        raise TypeError("Containment tickets are immutable") from None

    def __repr__(self):
        return "ContainmentTicket(<private-control>)"

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError("Containment tickets cannot be serialized") from None

    def __copy__(self):
        raise TypeError("Containment tickets cannot be copied") from None

    def __deepcopy__(self, _memo):
        raise TypeError("Containment tickets cannot be copied") from None


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _parse(encoded):
    if type(encoded) is not str or len(encoded) > 1024 * 1024:
        raise ValueError
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result
    result = json.loads(encoded, object_pairs_hook=pairs)
    if _json(result) != encoded:
        raise ValueError
    return result


def _integer(value, *, minimum=0):
    return type(value) is int and minimum <= value <= _MAX_INTEGER


def _identifier(value):
    if (type(value) is not str or not value.strip() or len(value) > 160
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or _CREDENTIAL.search(value)):
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeError:
        return False


def canonical_path_sha256(path) -> str:
    """Canonical local path hash shared with SessionRegistry's enrollment."""
    invalid, result = False, None
    try:
        result = _digest(os.path.normcase(str(Path(path).resolve())))
    except BaseException:
        invalid = True
    if invalid:
        raise ContainmentUnavailable() from None
    return result


def _binding(value):
    if type(value) is not dict or len(value) != 2:
        raise ValueError
    value = dict(value)
    if (set(value) != {"authority_id", "path_sha256"}
            or type(value["authority_id"]) is not str or not _AUTHORITY.fullmatch(value["authority_id"])
            or type(value["path_sha256"]) is not str or not _HASH.fullmatch(value["path_sha256"])):
        raise ValueError
    return dict(value)


def _target(value):
    if type(value) is not dict:
        raise ValueError
    if value.get("kind") == "session":
        if (not {"kind", "session"}.issubset(value)
                or not set(value).issubset({"kind", "session", "actor", "tenant"})
                or type(value["session"]) is not str or not _SESSION.fullmatch(value["session"])
                or any(value.get(name) is not None and not _identifier(value[name]) for name in ("actor", "tenant"))):
            raise ValueError
        return {"kind": "session", "session": value["session"],
                "actor": value.get("actor"), "tenant": value.get("tenant")}
    elif value.get("kind") == "actor":
        if set(value) != {"kind", "actor", "tenant"} or not all(_identifier(value[name]) for name in ("actor", "tenant")):
            raise ValueError
    else:
        raise ValueError
    return dict(value)


def _scope(value):
    invalid, result = False, None
    try:
        if type(value) is dict:
            if set(value) != {"session", "actor", "tenant"}:
                raise ValueError
            result = dict(value)
        else:
            result = {name: getattr(value, name) for name in ("session", "actor", "tenant")}
        if (type(result["session"]) is not str or not _SESSION.fullmatch(result["session"])
                or not _identifier(result["actor"]) or not _identifier(result["tenant"])):
            raise ValueError
    except BaseException:
        invalid = True
    if invalid:
        raise ContainmentBlocked("invalid_scope") from None
    return result


def _matches(target, scope):
    return ((target.get("session") is None or target["session"] == scope["session"])
            and (target.get("actor") is None or target["actor"] == scope["actor"])
            and (target.get("tenant") is None or target["tenant"] == scope["tenant"]))


def _scope_keys(scope):
    """Exactly five canonical targets can match one validated scope.

    Actor targets always specify actor+tenant. Session targets specify the
    session and either a wildcard or the exact value for actor and tenant.
    Keys are derived per transaction request, never cached authorization.
    """
    return (_json({"kind": "actor", "actor": scope["actor"], "tenant": scope["tenant"]}),
        *(_json({"kind": "session", "session": scope["session"], "actor": actor, "tenant": tenant})
          for actor in (None, scope["actor"]) for tenant in (None, scope["tenant"])))


def _selected_targets(db, keys):
    """Use the existing primary key; bound each query to 128 parameters."""
    keys = sorted(set(keys))
    found = {}
    for offset in range(0, len(keys), 128):
        chunk = keys[offset:offset + 128]
        placeholders = ",".join("?" for _ in chunk)
        for row in db.execute("SELECT target,last_begin_revision FROM containment_targets WHERE target IN ("
                + placeholders + ")", chunk):
            found[row["target"]] = row["last_begin_revision"]
    return found


def _review(reviewer, note_hash):
    if reviewer is None and note_hash is None:
        return None
    if (not _identifier(reviewer) or type(note_hash) is not str
            or not _HASH.fullmatch(note_hash)):
        raise ValueError
    return {"administrator": reviewer, "note_sha256": note_hash}


class ContainmentStore:
    """Finite unresolved-command capacity, with permanent revision tombstones.

    ``create=True`` explicitly provisions a new file and refuses an existing
    file, including an empty one. Default open never creates or repairs a file.
    In-memory instances require create=True and are for unit checks only.
    """
    def __init__(self, path, *, authority_binding, create=False, max_pending=256):
        self._lock = threading.RLock()
        self._closed = True
        self.db = None
        invalid = False
        try:
            if type(create) is not bool or not _integer(max_pending, minimum=1):
                raise ValueError
            self._authority_binding = _binding(authority_binding)
            self._max_pending = max_pending
            self.path = str(path)
            self._persistent = self.path != ":memory:"
            self._path_hash = canonical_path_sha256(self.path) if self._persistent else _digest(":memory:")
            if self._persistent and self._path_hash == self._authority_binding["path_sha256"]:
                raise ValueError
            if not self._persistent:
                if not create:
                    raise ValueError
                connection_path, uri = ":memory:", False
            else:
                self.path = str(Path(path).resolve())
                candidate = Path(self.path)
                if create:
                    candidate.parent.mkdir(parents=True, exist_ok=True)
                    descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.close(descriptor)
                elif not candidate.is_file() or candidate.stat().st_size == 0:
                    raise ValueError
                self._file_identity = (candidate.stat().st_dev, candidate.stat().st_ino)
                connection_path, uri = candidate.as_uri() + "?mode=rw", True
            self.db = sqlite3.connect(connection_path, uri=uri, timeout=1.0,
                check_same_thread=False, isolation_level=None)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA busy_timeout=1000")
            if create:
                self.db.execute("PRAGMA journal_mode=WAL")
            elif self._persistent and self.db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                raise ValueError
            self.db.execute("PRAGMA synchronous=FULL")
            if create:
                self._provision()
            else:
                row = self.db.execute("SELECT value FROM containment_meta WHERE key='plane_id'").fetchone()
                self._plane_id = _parse(row[0]) if row else None
            self._closed = False
            self.verify()
        except BaseException:
            invalid = True
            if self.db is not None:
                try:
                    self.db.close()
                except BaseException:
                    pass
            self._closed = True
        if invalid:
            raise ContainmentUnavailable() from None

    @property
    def persistent(self):
        return self._persistent

    def __repr__(self):
        return "ContainmentStore(<host-control>)"

    __str__ = __repr__

    def _provision(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for sql in _SCHEMA.values():
                self.db.execute(sql)
            self.db.execute("PRAGMA user_version=1")
            self.db.execute(f"PRAGMA application_id={_APP_ID}")
            self._plane_id = "plane_" + secrets.token_hex(16)
            meta = {"schema": 1, "plane_id": self._plane_id, "path_sha256": self._path_hash,
                "authority_binding": dict(self._authority_binding), "max_pending": self._max_pending,
                "revision": 0, "epoch": 0, "ticket_count": 0, "target_count": 0,
                "event_count": 0, "event_head": _ZERO, "state_digest": _ZERO, "meta_digest": _ZERO}
            for key, value in meta.items():
                self.db.execute("INSERT INTO containment_meta VALUES(?,?)", (key, _json(value)))
            self._write_event(self.db, meta, "provision", binding=self._public_binding())
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def _public_binding(self):
        return {"plane_id": self._plane_id, "path_sha256": self._path_hash,
            "authority_binding": dict(self._authority_binding), "max_pending": self._max_pending}

    def _assert_file(self):
        if self._persistent:
            value = Path(self.path).stat()
            if value.st_size == 0 or (value.st_dev, value.st_ino) != self._file_identity:
                raise ValueError

    @contextmanager
    def _transaction(self, *, write=False):
        failed, blocked = False, None
        with self._lock:
            if self._closed:
                raise ContainmentUnavailable() from None
            try:
                self._assert_file()
                if self.db.in_transaction:
                    raise ValueError
                self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                meta = self._validate(self.db)
                yield self.db, meta
                self.db.commit()
            except ContainmentBlocked as error:
                blocked = error.code
                try:
                    if self.db.in_transaction:
                        self.db.rollback()
                except BaseException:
                    failed, blocked = True, None
            except BaseException:
                try:
                    if self.db.in_transaction:
                        self.db.rollback()
                except BaseException:
                    pass
                failed = True
        if failed:
            raise ContainmentUnavailable() from None
        if blocked is not None:
            raise ContainmentBlocked(blocked) from None

    @staticmethod
    def _state(db):
        return {"tickets": [dict(row) for row in db.execute("SELECT * FROM containment_tickets ORDER BY ticket_hash")],
                "targets": [dict(row) for row in db.execute("SELECT * FROM containment_targets ORDER BY target")]}

    def _write_event(self, db, meta, kind, **fields):
        if meta["epoch"] >= _MAX_INTEGER:
            raise ValueError
        event = {"kind": kind, "epoch": meta["epoch"] + 1, "revision": meta["revision"], **fields}
        body = _json(event)
        digest = _digest(meta["event_head"] + body)
        db.execute("INSERT INTO containment_events VALUES(?,?,?,?)",
            (event["epoch"], body, meta["event_head"], digest))
        state = self._state(db)
        meta.update(epoch=event["epoch"], event_count=event["epoch"], event_head=digest,
            ticket_count=len(state["tickets"]), target_count=len(state["targets"]),
            state_digest=_digest(_json(state)))
        meta["meta_digest"] = _digest(_json({key: value for key, value in meta.items() if key != "meta_digest"}))
        for key, value in meta.items():
            db.execute("UPDATE containment_meta SET value=? WHERE key=?", (_json(value), key))

    def _validate(self, db):
        if (db.execute("PRAGMA user_version").fetchone()[0] != 1
                or db.execute("PRAGMA application_id").fetchone()[0] != _APP_ID
                or db.execute("PRAGMA synchronous").fetchone()[0] != 2
                or db.execute("PRAGMA foreign_keys").fetchone()[0] != 1
                or (self._persistent and db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal")):
            raise ValueError
        schema = {row["name"]: row["sql"] for row in db.execute("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL")}
        if schema != _SCHEMA:
            raise ValueError
        meta = {row["key"]: _parse(row["value"]) for row in db.execute("SELECT * FROM containment_meta")}
        if set(meta) != _META_KEYS:
            raise ValueError
        if (type(meta["schema"]) is not int or meta["schema"] != 1
                or meta["plane_id"] != self._plane_id or type(self._plane_id) is not str or not _PLANE.fullmatch(self._plane_id)
                or meta["path_sha256"] != self._path_hash or meta["authority_binding"] != self._authority_binding
                or meta["max_pending"] != self._max_pending or type(meta["max_pending"]) is not int
                or any(not _integer(meta[key]) for key in ("revision", "epoch", "ticket_count", "target_count", "event_count"))
                or any(type(meta[key]) is not str or not _HASH.fullmatch(meta[key]) for key in ("event_head", "state_digest", "meta_digest"))
                or meta["meta_digest"] != _digest(_json({key: value for key, value in meta.items() if key != "meta_digest"}))):
            raise ValueError
        state = self._state(db)
        if (len(state["tickets"]) != meta["ticket_count"] or len(state["targets"]) != meta["target_count"]
                or _digest(_json(state)) != meta["state_digest"]):
            raise ValueError
        expected_tickets, expected_targets = {}, {}
        previous, revision, epoch = _ZERO, 0, 0
        for row in db.execute("SELECT * FROM containment_events ORDER BY id"):
            epoch += 1
            if (type(row["id"]) is not int or row["id"] != epoch or row["previous"] != previous
                    or type(row["body"]) is not str or row["digest"] != _digest(previous + row["body"])):
                raise ValueError
            event = _parse(row["body"])
            if (type(event) is not dict or type(event.get("epoch")) is not int or event["epoch"] != epoch
                    or not _integer(event.get("revision"))):
                raise ValueError
            kind = event.get("kind")
            if epoch == 1:
                if (set(event) != {"kind", "epoch", "revision", "binding"} or kind != "provision"
                        or event["revision"] != 0 or event["binding"] != self._public_binding()):
                    raise ValueError
            elif kind == "begin":
                if set(event) != {"kind", "epoch", "revision", "target", "ticket_hash"} or event["revision"] != revision + 1:
                    raise ValueError
                target = _json(_target(event["target"]))
                ticket_hash = event["ticket_hash"]
                if type(ticket_hash) is not str or not _HASH.fullmatch(ticket_hash) or ticket_hash in expected_tickets:
                    raise ValueError
                revision = event["revision"]
                expected_tickets[ticket_hash] = {"ticket_hash": ticket_hash, "revision": revision, "target": target, "status": "pending"}
                expected_targets[target] = revision
            elif kind == "finish":
                if (set(event) != {"kind", "epoch", "revision", "ticket_hash", "outcome"}
                        or event["revision"] != revision or event["ticket_hash"] not in expected_tickets
                        or event["outcome"] not in {"completed", "rejected", "failed"}
                        or expected_tickets[event["ticket_hash"]]["status"] != "pending"):
                    raise ValueError
                expected_tickets[event["ticket_hash"]]["status"] = event["outcome"]
            elif kind == "reconcile":
                if (set(event) != {"kind", "epoch", "revision", "target", "up_to_revision", "confirmation", "ticket_hashes", "review"}
                        or event["revision"] != revision or not _integer(event["up_to_revision"])
                        or event["up_to_revision"] > revision or event["confirmation"] not in {"denied", "rejected"}):
                    raise ValueError
                review = event["review"]
                if review is not None:
                    if (type(review) is not dict or set(review) != {"administrator", "note_sha256"}
                            or _review(review["administrator"], review["note_sha256"]) != review):
                        raise ValueError
                target = _json(_target(event["target"]))
                eligible = sorted(key for key, ticket in expected_tickets.items() if ticket["target"] == target
                    and ticket["revision"] <= event["up_to_revision"] and ticket["status"] in _UNRESOLVED)
                if not eligible or event["ticket_hashes"] != eligible:
                    raise ValueError
                for key in eligible:
                    expected_tickets[key]["status"] = "resolved"
            else:
                raise ValueError
            previous = row["digest"]
        if (epoch < 1 or meta["epoch"] != epoch or meta["event_count"] != epoch
                or meta["revision"] != revision or meta["event_head"] != previous):
            raise ValueError
        tickets = {}
        for row in state["tickets"]:
            body = {key: value for key, value in row.items() if key != "digest"}
            if row["digest"] != _digest(_json(body)):
                raise ValueError
            tickets[row["ticket_hash"]] = body
        targets = {}
        for row in state["targets"]:
            body = {key: value for key, value in row.items() if key != "digest"}
            if row["digest"] != _digest(_json(body)):
                raise ValueError
            targets[row["target"]] = row["last_begin_revision"]
        if (tickets != expected_tickets or targets != expected_targets
                or sum(ticket["status"] in _UNRESOLVED for ticket in tickets.values()) > self._max_pending):
            raise ValueError
        return meta

    def binding(self):
        with self._transaction():
            result = self._public_binding()
        return result

    @staticmethod
    def _validated_target(target):
        invalid, result = False, None
        try:
            result = _target(target)
        except BaseException:
            invalid = True
        if invalid:
            raise ContainmentBlocked("invalid_target") from None
        return result

    def _ticket_hash(self, ticket):
        invalid, result = False, None
        try:
            if (type(ticket) is not ContainmentTicket or ticket._plane_id != self._plane_id
                    or type(ticket._nonce) is not bytes or len(ticket._nonce) != 32):
                raise ValueError
            result = hashlib.sha256(b"FlyGuard containment command v1\x00" + ticket._plane_id.encode("ascii") + ticket._nonce).hexdigest()
        except BaseException:
            invalid = True
        if invalid:
            raise ContainmentBlocked("inactive_ticket") from None
        return result

    def begin(self, target):
        target = self._validated_target(target)
        key = _json(target)
        ticket = object.__new__(ContainmentTicket)
        object.__setattr__(ticket, "_plane_id", self._plane_id)
        object.__setattr__(ticket, "_nonce", secrets.token_bytes(32))
        ticket_hash = self._ticket_hash(ticket)
        with self._transaction(write=True) as (db, meta):
            count = db.execute("SELECT COUNT(*) FROM containment_tickets WHERE status IN ('pending','failed')").fetchone()[0]
            if count >= self._max_pending:
                raise ContainmentBlocked("capacity")
            if meta["revision"] >= _MAX_INTEGER:
                raise ValueError
            revision = meta["revision"] + 1
            row = {"ticket_hash": ticket_hash, "revision": revision, "target": key, "status": "pending"}
            db.execute("INSERT INTO containment_tickets VALUES(?,?,?,?,?)", (*row.values(), _digest(_json(row))))
            target_row = {"target": key, "last_begin_revision": revision}
            db.execute("INSERT INTO containment_targets VALUES(?,?,?) ON CONFLICT(target) DO UPDATE SET last_begin_revision=excluded.last_begin_revision,digest=excluded.digest",
                (*target_row.values(), _digest(_json(target_row))))
            meta["revision"] = revision
            self._write_event(db, meta, "begin", target=target, ticket_hash=ticket_hash)
            self._validate(db)
        return {"ticket": ticket, "revision": revision}

    @staticmethod
    def _set_status(db, row, status):
        body = {"ticket_hash": row["ticket_hash"], "revision": row["revision"], "target": row["target"], "status": status}
        db.execute("UPDATE containment_tickets SET status=?,digest=? WHERE ticket_hash=?",
            (status, _digest(_json(body)), row["ticket_hash"]))

    def finish(self, ticket, outcome):
        ticket_hash = self._ticket_hash(ticket)
        if type(outcome) is not str or outcome not in {"completed", "rejected", "failed"}:
            raise ContainmentBlocked("inactive_ticket") from None
        with self._transaction(write=True) as (db, meta):
            row = db.execute("SELECT * FROM containment_tickets WHERE ticket_hash=?", (ticket_hash,)).fetchone()
            if row is None:
                raise ContainmentBlocked("inactive_ticket")
            if row["status"] == "pending":
                self._set_status(db, row, outcome)
                self._write_event(db, meta, "finish", ticket_hash=ticket_hash, outcome=outcome)
                self._validate(db)

    @staticmethod
    def _check_rows(db, scope, revision=_UNSET, current=None):
        if revision is not _UNSET and (not _integer(revision) or revision > current):
            raise ContainmentBlocked("invalid_observation")
        for target, last_begin in _selected_targets(db, _scope_keys(scope)).items():
            if revision is not _UNSET and last_begin > revision:
                raise ContainmentBlocked("stale_observation")
            if db.execute("SELECT 1 FROM containment_tickets WHERE target=? AND status IN ('pending','failed') LIMIT 1", (target,)).fetchone():
                raise ContainmentBlocked()

    def observe(self, scope):
        scope = _scope(scope)
        with self._transaction() as (db, meta):
            self._check_rows(db, scope)
            revision = meta["revision"]
        return revision

    def check_observation(self, scope, revision):
        scope = _scope(scope)
        with self._transaction() as (db, meta):
            self._check_rows(db, scope, revision, meta["revision"])

    def check_observations(self, observations, *, expected_binding):
        """Check 1..256 observations against one current, fully verified view.

        Results preserve input order and duplicates. True means the observation
        is still current for its exact scope. A future revision, unresolved
        intent, or newer matching begin produces False. Malformed inputs or a
        different plane binding fail the entire batch with a static error.
        This is a fresh read transaction, with no TTL or integrity cache.
        """
        invalid, normalized, binding = False, [], None
        try:
            if (type(observations) not in (list, tuple)
                    or not 1 <= len(observations) <= 256
                    or type(expected_binding) is not dict or len(expected_binding) != 4):
                raise ValueError
            # Slice first so even a caller-owned list changing concurrently
            # cannot make the snapshot copy an unbounded observer collection.
            observations = tuple(observations[:257])
            expected_binding = dict(expected_binding)
            if (not 1 <= len(observations) <= 256
                    or set(expected_binding) != {"plane_id", "path_sha256", "authority_binding", "max_pending"}
                    or type(expected_binding["plane_id"]) is not str
                    or not _PLANE.fullmatch(expected_binding["plane_id"])
                    or type(expected_binding["path_sha256"]) is not str
                    or not _HASH.fullmatch(expected_binding["path_sha256"])
                    or not _integer(expected_binding["max_pending"], minimum=1)):
                raise ValueError
            binding = {"plane_id": expected_binding["plane_id"],
                "path_sha256": expected_binding["path_sha256"],
                "authority_binding": _binding(expected_binding["authority_binding"]),
                "max_pending": expected_binding["max_pending"]}
            for observation in observations:
                if type(observation) is not dict or len(observation) != 2:
                    raise ValueError
                observation = dict(observation)
                if (set(observation) != {"scope", "revision"}
                        or type(observation["revision"]) is not int or observation["revision"] < 0):
                    raise ValueError
                if type(observation["scope"]) is dict and len(observation["scope"]) != 3:
                    raise ValueError
                normalized.append((_scope(observation["scope"]), observation["revision"]))
        except BaseException:
            invalid = True
        if invalid:
            raise ContainmentUnavailable() from None
        with self._transaction() as (db, meta):
            if binding != self._public_binding():
                raise ValueError
            if meta["target_count"] == 0:
                return tuple(revision <= meta["revision"] for _scope, revision in normalized)
            unresolved = {row[0] for row in db.execute(
                "SELECT DISTINCT target FROM containment_tickets WHERE status IN ('pending','failed')")}
            # The full ledger/state validation above remains mandatory. Only
            # matching changes: select the finite canonical keys in this SAME
            # read snapshot, rather than targets x observers comparisons.
            derived, candidates = {}, []
            for scope, _revision in normalized:
                identity = (scope["session"], scope["actor"], scope["tenant"])
                if identity not in derived:
                    derived[identity] = _scope_keys(scope)
                candidates.append(derived[identity])
            targets = _selected_targets(db, (key for keys in candidates for key in keys))
            results = tuple(revision <= meta["revision"] and not any(
                key in unresolved or targets.get(key, 0) > revision for key in keys)
                for keys, (_scope, revision) in zip(candidates, normalized))
        return results

    def seal(self, scope, revision):
        scope = _scope(scope)
        with self._transaction(write=True) as (db, meta):
            self._check_rows(db, scope, revision, meta["revision"])

    def assert_executable(self, ticket):
        ticket_hash = self._ticket_hash(ticket)
        with self._transaction() as (db, _meta):
            row = db.execute("SELECT status FROM containment_tickets WHERE ticket_hash=?", (ticket_hash,)).fetchone()
            if row is None or row["status"] != "pending":
                raise ContainmentBlocked("inactive_ticket")

    def snapshot(self, target):
        key = _json(self._validated_target(target))
        with self._transaction() as (db, meta):
            result = {"up_to_revision": meta["revision"], "tickets": [dict(row) for row in db.execute(
                "SELECT ticket_hash,revision,status FROM containment_tickets WHERE target=? AND status IN ('pending','failed') ORDER BY revision", (key,))]}
        return result

    def reconcile(self, target, up_to_revision, *, confirmation,
                  reviewer=None, review_note_sha256=None):
        """Trusted-host only; caller must hold its Registry confirmation guard.

        Actual reviewed clears are audited with the optional reviewer/note hash.
        An empty eligible set returns resolved=0 without a new event.
        """
        target = self._validated_target(target)
        key = _json(target)
        if (not _integer(up_to_revision) or type(confirmation) is not str
                or confirmation not in {"denied", "rejected"}):
            raise ContainmentBlocked("invalid_observation") from None
        invalid, review = False, None
        try:
            review = _review(reviewer, review_note_sha256)
        except BaseException:
            invalid = True
        if invalid:
            raise ContainmentBlocked("invalid_observation") from None
        with self._transaction(write=True) as (db, meta):
            if up_to_revision > meta["revision"]:
                raise ContainmentBlocked("invalid_observation")
            rows = db.execute("SELECT * FROM containment_tickets WHERE target=? AND revision<=? AND status IN ('pending','failed') ORDER BY ticket_hash",
                (key, up_to_revision)).fetchall()
            for row in rows:
                self._set_status(db, row, "resolved")
            if rows:
                self._write_event(db, meta, "reconcile", target=target, up_to_revision=up_to_revision,
                    confirmation=confirmation, ticket_hashes=[row["ticket_hash"] for row in rows], review=review)
                self._validate(db)
            result = {"resolved": len(rows), "up_to_revision": up_to_revision}
        return result

    def summary(self):
        with self._transaction() as (db, meta):
            counts = {status: 0 for status in _STATUSES}
            for row in db.execute("SELECT status,COUNT(*) AS n FROM containment_tickets GROUP BY status"):
                counts[row["status"]] = row["n"]
            result = {**counts, "unresolved": counts["pending"] + counts["failed"],
                "targets": meta["target_count"], "revision": meta["revision"], "epoch": meta["epoch"]}
        return result

    def verify(self):
        with self._transaction() as (db, _meta):
            if [row[0] for row in db.execute("PRAGMA quick_check")] != ["ok"]:
                raise ValueError
        return True

    def close(self):
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self.db.close()
                except BaseException:
                    pass

    def __enter__(self):
        with self._lock:
            if self._closed:
                raise ContainmentUnavailable() from None
        return self

    def __exit__(self, *_):
        self.close()
