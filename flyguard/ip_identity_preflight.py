"""Committed identity hints for initial IP controls, never release authority.

The original Registry resolve and guarded Engine delivery must still run before
data release. This reader can observe the last committed identity while another
thread/process holds a Registry writer lease for registered I/O. It does not
persist a clock floor, repair authority state, cache identities or store tokens.
"""
from contextlib import closing, contextmanager
import hashlib
import math
import os
from pathlib import Path
import sqlite3
import threading

from .sessions import (AuthorityUnavailable, SessionDenied, SessionIdentity,
                       SessionRegistry)


class IPIdentityPreflightUnavailable(AuthorityUnavailable):
    def __init__(self):
        super().__init__('IP identity preflight is unavailable.')


def _time(value):
    if type(value) not in (int, float) or value < 0 or not math.isfinite(value):
        raise ValueError
    return float(value)


class _ReadStatements:
    """Close even cursors retained by a reused base reader's error frame."""
    __slots__ = ('_connection', '_cursors')

    def __init__(self, connection):
        self._connection, self._cursors = connection, []

    def execute(self, *args, **kwargs):
        cursor = self._connection.execute(*args, **kwargs)
        self._cursors.append(cursor)
        return cursor

    def close(self):
        for cursor in reversed(self._cursors):
            try:
                cursor.close()
            except Exception:
                pass
        self._cursors.clear()


class IPIdentityPreflight:
    """An initial-only reader pinned to one exact persistent host Registry."""
    def __init__(self, authority):
        try:
            if type(authority) is not SessionRegistry or authority.persistent is not True:
                raise ValueError
            self._owner = authority
            self._lock = threading.RLock()
            self._closed = False
            with authority.lock:
                if (authority._closed is not False or authority.db.in_transaction
                        or any(getattr(authority._local, name, 0) for name in
                            ('transaction_depth', 'release_depth', 'read_depth'))
                        or type(authority.path) is not str or authority.path == ':memory:'
                        or not callable(authority.clock)):
                    raise ValueError
                location = Path(authority.path).resolve()
                canonical = os.path.normcase(str(location))
                path_hash = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
                if path_hash != authority._path_sha256:
                    raise ValueError
                self._path = authority.path
                self._uri = location.as_uri() + '?mode=ro'
                self._path_sha256 = path_hash
                self._binding = dict(authority._containment_binding)
                self._pin = authority._containment_pin
                # This owns only the new reader, not the parent's connection.
                # No host clock is called under the Registry lock.
                with self._snapshot() as (reader, statements):
                    namespace = reader._read_namespace()
                    floor = self._floor(statements)
                    if reader._read_namespace() != namespace:
                        raise ValueError
                    self._namespace = namespace.copy()
                    self._clock_floor = floor
        except Exception:
            raise IPIdentityPreflightUnavailable() from None

    @property
    def authority(self):
        return self._owner

    def _check_owner(self):
        owner = self._owner
        # Do not acquire the parent's lock or inspect its connection. A raw
        # caller transaction is invisible to the independent committed reader.
        if (self._closed or type(owner) is not SessionRegistry or owner._closed is not False
                or owner._persistent is not True or owner.path != self._path
                or owner._path_sha256 != self._path_sha256
                or owner._containment_binding != self._binding or owner._containment_pin != self._pin
                or owner.lock._is_owned()
                or any(getattr(owner._local, name, 0) for name in
                    ('transaction_depth', 'release_depth', 'read_depth'))):
            raise ValueError

    @contextmanager
    def _snapshot(self):
        with closing(sqlite3.connect(self._uri, uri=True, timeout=0,
                                    isolation_level=None)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute('PRAGMA query_only=ON').close()
            connection.execute('BEGIN').close()
            statements = _ReadStatements(connection)
            reader = object.__new__(SessionRegistry)
            reader.db = statements
            reader._path_sha256 = self._path_sha256
            reader._containment_binding = self._binding.copy()
            reader._containment_pin = self._pin
            try:
                yield reader, statements
            finally:
                statements.close()

    @staticmethod
    def _floor(statements):
        rows = statements.execute("SELECT value FROM authority_meta WHERE key='clock_floor' LIMIT 2").fetchall()
        if len(rows) != 1:
            raise ValueError
        return _time(rows[0][0])

    def resolve(self, token):
        """Return a committed identity hint; it cannot authorize data release."""
        try:
            try:
                digest = SessionRegistry._digest(token) if type(token) is str else None
            finally:
                del token
            # Neither this instance nor retained storage error frames retain a
            # bearer token. Only its domain-separated digest reaches SQLite.
            with self._lock:
                self._check_owner()
            if digest is None:
                return None
            clock = self._owner.clock
            if not callable(clock):
                raise ValueError
            observed = _time(clock())  # Outside every helper/Registry/DB lock.
            with self._lock:
                self._check_owner()
            with self._snapshot() as (reader, statements):
                if reader._read_namespace() != self._namespace:
                    raise ValueError
                committed_floor = self._floor(statements)
                with self._lock:
                    self._check_owner()
                    effective = max(observed, committed_floor, self._clock_floor)
                    rows = statements.execute('SELECT session FROM authority_sessions WHERE token_hash=? LIMIT 2',
                                              (digest,)).fetchall()
                    if len(rows) > 1:
                        raise ValueError
                    identity = None
                    if rows:
                        try:
                            identity = reader._checked_session(statements, rows[0][0], effective)
                        except SessionDenied:
                            pass
                    if identity is not None and type(identity) is not SessionIdentity:
                        raise ValueError
                    if reader._read_namespace() != self._namespace:
                        raise ValueError
                    self._check_owner()
                    self._clock_floor = effective
                    return identity
        except Exception:
            raise IPIdentityPreflightUnavailable() from None

    def close(self):
        with self._lock:
            self._closed = True
        return True
