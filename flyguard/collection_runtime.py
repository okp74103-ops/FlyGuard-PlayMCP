"""Explicit source-checkout runner for an already assembled collection plane.

Only local listener settings belong in this configuration. Catalogs, identities,
normal reviews, routes, policy and databases remain caller-owned objects. This
module neither bootstraps a plane nor modifies the existing serve/protect CLI.
One trusted caller owns the runtime's lifecycle and exclusively lends the sampler
run until close_safe. A timeout retains ownership; it never closes borrowed DBs.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import threading

from .collection_host import CollectionSendHost


_CONFIG_LIMIT = 4096
_SETTINGS = frozenset({"enabled", "operator_control_enabled", "port",
    "task_ttl_seconds", "conversation_ttl_seconds", "max_active_requests",
    "close_timeout_seconds"})


class CollectionRuntimeRejected(ValueError):
    def __init__(self):
        super().__init__("Use explicit local collection runtime settings and the same borrowed plane.")


def _number(value, lower, upper=None, *, inclusive=True):
    try:
        return (type(value) in (int, float) and math.isfinite(value)
            and (value >= lower if inclusive else value > lower)
            and (upper is None or value <= upper))
    except (OverflowError, TypeError, ValueError):
        return False


@dataclass(frozen=True)
class CollectionRuntimeSettings:
    enabled: bool = False
    operator_control_enabled: bool = False
    port: int = 0
    task_ttl_seconds: float = 60
    conversation_ttl_seconds: float = 60
    max_active_requests: int = 32
    close_timeout_seconds: float = 2.0

    def __post_init__(self):
        if (type(self.enabled) is not bool or type(self.operator_control_enabled) is not bool
                or (self.operator_control_enabled and not self.enabled)
                or type(self.port) is not int or not 0 <= self.port <= 65535
                or not _number(self.task_ttl_seconds, 0, inclusive=False)
                or not _number(self.conversation_ttl_seconds, 0, inclusive=False)
                or type(self.max_active_requests) is not int or not 1 <= self.max_active_requests <= 256
                or not _number(self.close_timeout_seconds, 0, 30)):
            raise CollectionRuntimeRejected() from None


def parse_collection_runtime_settings(value):
    """Accept only listener/lifetime settings; never identity or policy input."""
    if type(value) is not dict or not set(value) <= _SETTINGS:
        raise CollectionRuntimeRejected() from None
    return CollectionRuntimeSettings(**value)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CollectionRuntimeRejected() from None
        result[key] = value
    return result


def _nonfinite(_value):
    raise CollectionRuntimeRejected() from None


def load_collection_runtime_settings(path):
    """Read a bounded explicit local settings file, without exposing its input."""
    try:
        with Path(path).open("rb") as stream:
            body = stream.read(_CONFIG_LIMIT + 1)
        if not 0 < len(body) <= _CONFIG_LIMIT:
            raise CollectionRuntimeRejected()
        value = json.loads(body.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique, parse_constant=_nonfinite)
        return parse_collection_runtime_settings(value)
    except Exception:
        raise CollectionRuntimeRejected() from None


class CollectionSendRuntime:
    """Own one Host and optional command wrapper; borrow every plane service.

    Construction does not start a socket or sampler. The private command wrapper
    belongs exclusively to this runner's HTTP lifetime; callers keep ownership
    of authorization, Registry, Gate, sampler object and databases. This is not
    a context manager: surrounding finally blocks must not close those borrowed
    objects when close_safe is false. No retry or background cleanup is added.
    """
    __slots__ = ("_settings", "_host", "_commands", "_commands_closed", "_close_failure")

    def __init__(self, task_gate, sampler, routes, *, settings=None,
                 authorization=None, ip_control=None, ip_observation=None):
        if settings is None:
            settings = CollectionRuntimeSettings()
        if (type(settings) is not CollectionRuntimeSettings
                or (not settings.operator_control_enabled and authorization is not None)
                or (settings.operator_control_enabled and authorization is None)):
            raise CollectionRuntimeRejected() from None
        self._settings = settings
        self._commands = None
        self._commands_closed = True
        self._close_failure = None
        self._host = CollectionSendHost(task_gate, sampler, routes, enabled=settings.enabled,
            port=settings.port, task_ttl_seconds=settings.task_ttl_seconds,
            conversation_ttl_seconds=settings.conversation_ttl_seconds,
            max_active_requests=settings.max_active_requests,
            ip_control=ip_control, ip_observation=ip_observation)
        if settings.operator_control_enabled:
            try:
                from attacklab.exposure_shadow.authenticated_ip_control import AuthenticatedCollectionIPControl
                self._commands = AuthenticatedCollectionIPControl(authorization, self._host)
                self._commands_closed = False
                self._host.bind_operator_control(self._commands)
            except Exception:
                # Nothing has started. Still use the public close path and
                # never close any of the supplied authority/plane resources.
                self.close(timeout_seconds=0)
                raise CollectionRuntimeRejected() from None

    def __repr__(self):
        return "CollectionSendRuntime(<explicit-source-checkout-borrowed-plane>)"

    __str__ = __repr__

    def __copy__(self):
        raise TypeError("Collection runtimes cannot be copied.")

    def __deepcopy__(self, memo):
        raise TypeError("Collection runtimes cannot be copied.")

    def __reduce_ex__(self, protocol):
        raise TypeError("Collection runtimes cannot be serialized.")

    @property
    def host(self):
        return self._host

    def status(self):
        host = self._host.status()
        safe = host["close_safe"] is True and self._commands_closed
        return {"schema": "collection-send-runtime-v1", "settings": asdict(self._settings),
            "host": host, "owned_operator_service": self._commands is not None,
            "owned_operator_service_closed": self._commands_closed,
            "closed": safe, "close_safe": safe, "close_failure_code": self._close_failure,
            "borrowed_resources_closed": False,
            "close_safe_scope": "owned_host_and_command_wrapper_only",
            "source_checkout_only": True, "CLI_or_operational_deployment": False}

    def start(self):
        self._host.start()
        return self.status()

    def close(self, *, timeout_seconds=None):
        timeout = self._settings.close_timeout_seconds if timeout_seconds is None else timeout_seconds
        state = self._host.close(timeout_seconds=timeout)
        if state["close_safe"] and not self._commands_closed:
            try:
                self._commands.close()
            except Exception:
                self._close_failure = "operator_close_unavailable"
            else:
                self._commands_closed = True
                self._close_failure = None
        return self.status()

    def run(self, stop_event):
        """Use the caller's stop flag; signal handlers and threads stay external."""
        if type(stop_event) is not threading.Event:
            raise CollectionRuntimeRejected() from None
        try:
            if not stop_event.is_set():
                self.start()
                stop_event.wait()
        finally:
            state = self.close()
        return state


__all__ = ["CollectionRuntimeSettings", "CollectionRuntimeRejected", "CollectionSendRuntime",
    "parse_collection_runtime_settings", "load_collection_runtime_settings"]
