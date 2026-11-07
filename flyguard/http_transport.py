"""Finite registered plain HTTP with an absolute, per-call I/O deadline.

Connection setup runs after preparation, outside engine/session release leases.
Platform DNS/connect code may outlive the deadline; late completion cannot emit HTTP. Active
socket/header/body waits are aborted, including a response-owned socket. This
supports host-local cancellation and explicitly registered cancellation
authorities. This does not add TLS or an OS-wide network guard.
"""
from __future__ import annotations

import http.client
import math
import socket
import sys
import time

from .cancellable_authority import CancellableAuthority
from .cancellation import CancellationToken
from .durable_authority import DurableCancellableAuthority
from .engine import GuardUnavailable, ReleaseUncertain
from .secure_transport import _TransportDeadline
from .transport_evidence import record_transport_intent, record_transport_ready


class _DeadlineHttpSocket(socket.socket):
    """Keep short read polls below SocketIO so buffered HTTP stays usable.

    Windows may leave an existing makefile read waiting after cross-thread
    shutdown. Only this private connection polls; no process-wide socket change.
    """
    _transport_deadline = None

    def recv_into(self, buffer, nbytes=0, flags=0):
        deadline = self._transport_deadline
        if deadline is None:
            return super().recv_into(buffer, nbytes, flags)
        original_timeout = self.gettimeout()
        try:
            while True:
                self.settimeout(min(.05, deadline.remaining()))
                try:
                    return super().recv_into(buffer, nbytes, flags)
                except TimeoutError:
                    deadline.check()
        finally:
            try:
                self.settimeout(original_timeout)
            except Exception:
                pass


def _watch_read_socket(connection, deadline):
    raw = connection.sock
    family, kind, protocol = raw.family, raw.type, raw.proto
    descriptor = raw.detach()
    if descriptor < 0:
        raise OSError('Registered HTTP socket was closed before adoption') from None
    try:
        active = _DeadlineHttpSocket(family, kind, protocol, fileno=descriptor)
    except BaseException:
        socket.close(descriptor)
        raise
    connection.sock = active
    active._transport_deadline = deadline
    deadline.watch(connection)


def http_timeout(value):
    try:
        valid = type(value) in (int, float) and math.isfinite(value) and 0 < value <= 30
    except (OverflowError, TypeError, ValueError):
        valid = False
    if not valid:
        raise ValueError('HTTP deadline must be a finite number in (0, 30] seconds') from None
    return float(value)


def _check_cancellation(cancellation):
    if cancellation is not None and cancellation.is_cancelled:
        raise GuardUnavailable('Registered HTTP request was cancelled') from None


def _withheld(engine, decision, code):
    try:
        engine.audit.append({'phase': 'transport_result_withheld', 'decision_id': decision.event_id,
                             'transport': 'http', 'code': code})
    except Exception:
        pass


def request_registered_http(engine, op, payload, *, host, port, path, response_limit, timeout_seconds,
                            cancellation=None, before_emit=None):
    if before_emit is not None and not callable(before_emit):
        raise ValueError('Use a trusted final admission callback') from None
    if cancellation is not None and type(cancellation) is not CancellationToken:
        raise ValueError('Use a host-local cancellation token') from None
    _check_cancellation(cancellation)
    options = dict(host=host, port=port, path=path, response_limit=response_limit,
                   timeout_seconds=timeout_seconds, before_emit=before_emit)
    authority = getattr(engine, 'authority', None)
    if type(authority) not in (CancellableAuthority, DurableCancellableAuthority):
        return _request_registered(engine, op, payload, cancellation=cancellation, **options)

    # Register before prepare; the authority seals completion against its intent
    # fence. Its internal token is independent of any shared caller token.
    entered = False
    try:
        guard = authority.transport_guard(op, cancellation=cancellation)
        effective = guard.__enter__()
        entered = True
    except Exception:
        pass
    if not entered:
        raise GuardUnavailable('Registered HTTP authority refused transport') from None
    try:
        if type(effective) is not CancellationToken:
            raise GuardUnavailable('Registered HTTP authority control was unavailable') from None
        outcome = _request_registered(engine, op, payload, cancellation=effective, **options)
    except BaseException:
        failure = sys.exc_info()
        try:
            guard.__exit__(*failure)
        except BaseException:
            pass
        raise
    sealed = False
    try:
        guard.__exit__(None, None, None)
        sealed = True
    except Exception:
        pass
    if not sealed:
        if outcome[0].allowed:
            _withheld(engine, outcome[0], 'authority_seal_failed')
            raise ReleaseUncertain('Registered HTTP authority did not seal the response') from None
        raise GuardUnavailable('Registered HTTP authority refused transport') from None
    return outcome


def _request_registered(engine, op, payload, *, host, port, path, response_limit, timeout_seconds,
                        cancellation, before_emit=None):
    _check_cancellation(cancellation)
    decision, permit = engine.prepare(op, payload)
    if permit is None:
        return decision, None
    connection, deadline, unsubscribe = None, None, None
    try:
        _check_cancellation(cancellation)
        intent_event_id = record_transport_intent(engine, decision, op, payload, 'http', host, port, path)
        _check_cancellation(cancellation)
        connected = False
        try:
            deadline = _TransportDeadline(timeout_seconds)
            deadline.start()
            if cancellation is not None:
                unsubscribe = cancellation._subscribe(deadline._expire)
            _check_cancellation(cancellation)
            connection = http.client.HTTPConnection(host, port, timeout=deadline.remaining())
            connection.set_debuglevel(0)
            connection.auto_open = 0
            deadline.watch(connection)
            connection.connect()
            deadline.watch(connection)
            _watch_read_socket(connection, deadline)
            connection.sock.settimeout(deadline.remaining())
            deadline.check()
            _check_cancellation(cancellation)
            connected = True
        except Exception:
            pass
        if not connected:
            raise GuardUnavailable('Registered HTTP connection did not complete safely') from None

        _check_cancellation(cancellation)
        deadline.check()
        record_transport_ready(engine, decision, op, payload, 'http', host, port, path,
                               intent_event_id=intent_event_id)
        _check_cancellation(cancellation)
        deadline.check()

        def final_admission():
            # Admission only; socket interruption belongs to the deadline timer.
            _check_cancellation(cancellation)
            if before_emit is not None:
                before_emit()
            _check_cancellation(cancellation)
            if deadline.expired.is_set() or time.monotonic() >= deadline.deadline or connection.sock is None:
                raise GuardUnavailable('Registered HTTP deadline expired before release') from None

        def deliver(data):
            response, body, failed = None, None, False
            try:
                connection.request('POST', path, body=data, headers={'Content-Type':'application/octet-stream'})
                response = connection.getresponse()
                if response.status != 200:
                    raise OSError('Registered HTTP response was not accepted')
                body = response.read(response_limit + 1)
                deadline.check()
                _check_cancellation(cancellation)
                if type(body) is not bytes or len(body) > response_limit or response.length not in (None, 0):
                    raise OSError('Registered HTTP response was incomplete or exceeded its bound')
            except Exception:
                failed = True
            finally:
                try:
                    try:
                        if response is not None:
                            response.close()
                    finally:
                        connection.close()
                except Exception:
                    failed = True
            try:
                deadline.check()
                _check_cancellation(cancellation)
            except Exception:
                failed = True
            if failed:
                raise OSError('Registered HTTP exchange did not complete safely') from None
            return body

        result = engine.commit(permit, op, payload, deliver, before_emit=final_admission)
        if cancellation is not None and cancellation.is_cancelled:
            _withheld(engine, decision, 'cancelled_after_commit')
            raise ReleaseUncertain('Registered HTTP response was cancelled after release') from None
        return decision, result
    finally:
        if deadline is not None:
            try:
                deadline.cancel()
            except Exception:
                pass
        if unsubscribe is not None:
            try:
                unsubscribe()
            except Exception:
                pass
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
        try:
            engine.cancel(permit)
        except Exception:
            pass
