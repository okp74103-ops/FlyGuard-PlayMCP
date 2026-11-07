"""Host-local, one-way cooperative cancellation for registered transports.

Tokens are control signals, not authentication or model tool arguments. A
cancelled token cannot be reset; create a new token for independent work. Abort
callbacks are private SDK plumbing and always run outside the token's lock.
Ordinary callback errors are isolated so cleanup cannot replace an I/O outcome.
"""
from __future__ import annotations

import threading


class CancellationToken:
    __slots__ = ("_lock", "_cancelled", "_callbacks")

    def __init__(self):
        self._lock = threading.Lock()
        self._cancelled = False
        self._callbacks = {}

    def __repr__(self):
        return "CancellationToken(<host-local>)"

    __str__ = __repr__

    def __reduce_ex__(self, _protocol):
        raise TypeError("CancellationToken cannot be serialized")

    def __copy__(self):
        raise TypeError("CancellationToken cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("CancellationToken cannot be copied")

    @property
    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    @staticmethod
    def _notify(callback):
        try:
            callback()
        except Exception:
            pass

    def cancel(self) -> bool:
        """Signal once and abort current subscribers; repeated calls return False."""
        with self._lock:
            if self._cancelled:
                return False
            self._cancelled = True
            callbacks = tuple(self._callbacks.values())
            self._callbacks.clear()
        for callback in callbacks:
            self._notify(callback)
        return True

    def _subscribe(self, callback):
        """Private transport hook; return an idempotent unsubscribe function.

        A subscription racing with cancellation is either in that cancellation's
        snapshot or is notified immediately. An already-running callback can
        still finish after unsubscribe, so its own transport must guard cleanup.
        """
        if not callable(callback):
            raise TypeError("Cancellation callback must be callable") from None
        key = object()
        with self._lock:
            cancelled = self._cancelled
            if not cancelled:
                self._callbacks[key] = callback
        if cancelled:
            self._notify(callback)

        def unsubscribe():
            with self._lock:
                self._callbacks.pop(key, None)

        return unsubscribe
