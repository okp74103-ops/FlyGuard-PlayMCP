"""Bounded process-local peers of a separately committed IP stop plane.

This is cooperative cancellation, not a distributed authority fence. A peer
may already have received data. Poll/final checks never consult the main audit.
"""
from dataclasses import dataclass
import math
import threading
import weakref

from .cancellation import CancellationToken
from .ip_admission import IPAdmissionHeld
from .ip_peer_stops import IPPeerStopStore, IPPeerCancellationUnavailable, _scope


class IPPeerTicket:
    """An opaque identity handle owned by exactly one live hub."""
    __slots__ = ('__weakref__',)

    def __new__(cls):
        raise TypeError('IPPeerTicket cannot be constructed') from None

    def __repr__(self):
        return 'IPPeerTicket(<host-local>)'

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError('IPPeerTicket cannot be serialized') from None

    def __copy__(self):
        raise TypeError('IPPeerTicket cannot be copied') from None

    def __deepcopy__(self, _memo):
        raise TypeError('IPPeerTicket cannot be copied') from None


@dataclass(slots=True)
class _PeerRecord:
    scope: tuple
    epoch: int
    token: CancellationToken
    blocked: tuple | None = None
    failed: bool = False


class IPPeerCancellation:
    def __init__(self, admission, state, path, poll_interval_seconds=.05):
        self._store = None
        try:
            if (type(poll_interval_seconds) not in (int,float)
                    or not math.isfinite(poll_interval_seconds)
                    or not .001 <= poll_interval_seconds <= 5.):
                raise ValueError
            self.store = self._store = IPPeerStopStore(admission,state,path)
            self.path = self.store.path
            self.admission, self.state = admission, state
            self._interval = float(poll_interval_seconds)
            self._lock = threading.RLock()
            self._records = {}
            self._finished = weakref.WeakSet()
            self._closed = False
            self._available = True
            self._polls = 0
            self._stop = threading.Event()
            self._done = threading.Event()
            self._thread = threading.Thread(target=self._monitor, name='FlyGuard-IP-peer', daemon=True)
            self._thread.start()
        except Exception:
            if self._store is not None:
                self._store.close()
            raise IPPeerCancellationUnavailable() from None

    def _record_locked(self, ticket):
        if type(ticket) is not IPPeerTicket or self._closed:
            raise IPPeerCancellationUnavailable() from None
        record = self._records.get(ticket)
        if record is None:
            raise IPPeerCancellationUnavailable() from None
        return record

    def begin(self, scope):
        try:
            scope = _scope(scope)
            with self._lock:
                if self._closed or len(self._records) >= self.store.config.max_active:
                    raise ValueError
            epoch = self.store.begin(scope)
            with self._lock:
                if self._closed or len(self._records) >= self.store.config.max_active:
                    raise ValueError
                ticket = object.__new__(IPPeerTicket)
                self._records[ticket] = _PeerRecord(scope,epoch,CancellationToken())
                return ticket
        except IPAdmissionHeld:
            raise
        except Exception:
            raise IPPeerCancellationUnavailable() from None

    def token(self, ticket):
        with self._lock:
            return self._record_locked(ticket).token

    def check(self, ticket):
        """Read only committed control state; never call cancellation callbacks."""
        with self._lock:
            record = self._record_locked(ticket)
            if record.failed:
                raise IPPeerCancellationUnavailable() from None
            if record.blocked is not None:
                evidence,checkpoint = record.blocked
                raise IPAdmissionHeld(evidence.code,evidence,checkpoint) from None
            scope,epoch = record.scope,record.epoch
        rows = self.store.read_many((scope,))
        row = rows[scope]
        # A concurrent finish invalidates this handle, even if the snapshot was clean.
        with self._lock:
            if self._record_locked(ticket) is not record or record.failed:
                raise IPPeerCancellationUnavailable() from None
            blocked = record.blocked
        if blocked is None and row is not None and row[0] > epoch:
            blocked = row[1:]
        if blocked is not None:
            evidence,checkpoint = blocked
            raise IPAdmissionHeld(evidence.code,evidence,checkpoint) from None
        return True

    def finish(self, ticket):
        """Clock-free cleanup. Completion of a handle is not receipt evidence."""
        with self._lock:
            if type(ticket) is not IPPeerTicket:
                raise IPPeerCancellationUnavailable() from None
            if ticket in self._finished:
                return True
            if ticket not in self._records:
                raise IPPeerCancellationUnavailable() from None
            del self._records[ticket]
            self._finished.add(ticket)
            return True

    def publish_local(self, evidence, checkpoint, *, expected_generation=None, fence_generation=False):
        with self._lock:
            if self._closed:
                raise IPPeerCancellationUnavailable() from None
        if type(fence_generation) is not bool:
            raise IPPeerCancellationUnavailable() from None
        if fence_generation:
            return self.store.publish_local(evidence,checkpoint,
                expected_generation=expected_generation,fence_generation=True)
        if expected_generation is None:
            return self.store.publish_local(evidence,checkpoint)
        return self.store.publish_local(evidence,checkpoint,expected_generation=expected_generation)

    def _poll_once(self):
        with self._lock:
            snapshot = tuple(self._records.items())
        if not snapshot:
            return
        scopes = tuple(dict.fromkeys(record.scope for _,record in snapshot))
        try:
            rows = self.store.read_many(scopes)
            failed = False
        except Exception:
            rows,failed = {},True
        cancel = []
        with self._lock:
            self._available = not failed
            self._polls += 1
            # Mark the complete snapshot before invoking even the first callback.
            for ticket,record in snapshot:
                if self._records.get(ticket) is not record:
                    continue
                if failed:
                    record.failed = True
                else:
                    row = rows[record.scope]
                    if row is not None and row[0] > record.epoch and record.blocked is None:
                        record.blocked = row[1:]
                if record.failed or record.blocked is not None:
                    cancel.append(record.token)
        for token in cancel:
            try:
                token.cancel()
            except Exception:
                # A broken host hook must not skip the remaining marked peers.
                pass

    def _monitor(self):
        try:
            while not self._stop.wait(self._interval):
                self._poll_once()
        finally:
            # Shutdown callbacks also run on this independent thread, never on
            # a close caller that might own an unrelated authority/main lease.
            with self._lock:
                tokens = []
                for record in self._records.values():
                    record.failed = True
                    tokens.append(record.token)
            for token in tokens:
                try:
                    token.cancel()
                except Exception:
                    pass
            self._done.set()

    def status(self):
        with self._lock:
            if self._closed:
                return {'enabled':True,'available':False,'closed':True,'registered_requests':0}
            count,available,polls = len(self._records),self._available,self._polls
        try:
            status = self.store.status()
            status.update(available=available,closed=False,registered_requests=count,monitor_polls=polls)
            return status
        except Exception:
            return {'enabled':True,'available':False,'closed':False,'registered_requests':count,'monitor_polls':polls}

    def close(self):
        with self._lock:
            if self._closed:
                return True
            self._closed = True
            self._stop.set()
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=1.)
        self.store.close()
        return True
