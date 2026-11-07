"""Enforcement wrappers for integrations that explicitly route releases here.

These wrappers do not install an OS-wide file/network driver. The hosting
application must prevent bypasses and supply authenticated metadata.
"""
from __future__ import annotations

import http.client
import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
import sys
from types import MappingProxyType
from typing import Callable

from .engine import GuardEngine, GuardUnavailable, MetadataRejected, PermitRejected, ReleaseUncertain
from .file_evidence import FileAdmissionEvidence, reader_identifier, require_owned_transaction
from .guarded_file import FileAccessRefused, RegisteredFileRoot, valid_limit
from .http_transport import http_timeout, request_registered_http
from .cancellation import CancellationToken
from .models import Decision, Operation


@dataclass(frozen=True)
class Destination:
    host: str
    port: int
    path: str = "/"
    trusted: bool = False

    def __post_init__(self):
        if type(self.trusted) is not bool:
            raise ValueError("Destination trust must be boolean")
        if not isinstance(self.host, str) or not self.host or any(ord(c) <= 32 for c in self.host):
            raise ValueError("A registered destination host is required")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("A valid registered destination port is required")
        if not isinstance(self.path, str) or not self.path.startswith("/") or any(ord(c) < 32 for c in self.path):
            raise ValueError("A canonical registered destination path is required")


class GuardedHttpSender:
    """POST with an absolute I/O budget and a complete, <=8192B acknowledgement."""
    def __init__(self, engine: GuardEngine, destinations: dict[str, Destination], *, timeout_seconds=2.0):
        self.engine = engine
        self.destinations = dict(destinations)
        self._timeout_seconds = http_timeout(timeout_seconds)

    def send(self, op: Operation, payload: bytes, *, cancellation: CancellationToken | None = None,
             before_emit=None):
        if op.action != "export" or op.destination not in self.destinations:
            raise ValueError("Export requires a server-registered destination")
        destination = self.destinations[op.destination]
        host, port, path = destination.host, destination.port, destination.path
        op = replace(op, destination_trusted=destination.trusted)

        decision, _ = request_registered_http(self.engine, op, payload, host=host, port=port, path=path,
            response_limit=8192, timeout_seconds=self._timeout_seconds, cancellation=cancellation,
            before_emit=before_emit)
        return decision, {"receiver_status":200,"bytes_sent":len(payload)} if decision.allowed else None


class GuardedHttpExchange:
    """Guard a fixed POST and return a bounded response from a registered peer.

    Destination settings are captured at construction. This adapter accepts no
    caller URL, HTTP method, headers or redirect target. The request payload is
    authorized by the existing engine immediately before transport; the host
    must classify that payload for the receiving peer, including model services.
    A default 2-second absolute I/O budget covers connection/request/response.
    Platform DNS/connect code can finish later, but cannot emit late HTTP.
    A response/transport failure after sending may follow actual data receipt
    and propagates through the engine as ReleaseUncertain. Response bodies and
    original request bytes are never written to the audit log by this adapter.
    """

    def __init__(self, engine: GuardEngine, destinations: dict[str, Destination], *,
                 max_response_bytes: int = 1024 * 1024, timeout_seconds=2.0):
        if (type(max_response_bytes) is not int
                or not 1 <= max_response_bytes < sys.maxsize):
            raise ValueError("Response bound must be a positive exact integer supported by this runtime")
        if type(destinations) is not dict:
            raise ValueError("Use a server-registered destination dictionary")
        registered = dict(destinations)
        if any(type(name) is not str or not name or len(name) > 256
                or any(ord(char) < 32 or ord(char) == 127 for char in name)
                or type(destination) is not Destination
                for name, destination in registered.items()):
            raise ValueError("Use registered destination IDs and Destination objects")
        self.engine = engine
        self._max_response_bytes = max_response_bytes
        self._timeout_seconds = http_timeout(timeout_seconds)
        self._destinations = MappingProxyType({name: Destination(destination.host,
            destination.port, destination.path, destination.trusted)
            for name, destination in registered.items()})

    def request(self, op: Operation, payload: bytes, *,
                cancellation: CancellationToken | None = None, before_emit=None) -> tuple[Decision, bytes | None]:
        if op.action != "export" or op.destination not in self._destinations:
            raise ValueError("Exchange requires export to a server-registered destination")
        destination = self._destinations[op.destination]
        host, port, path = destination.host, destination.port, destination.path
        op = replace(op, destination_trusted=destination.trusted)

        return request_registered_http(self.engine, op, payload, host=host, port=port, path=path,
            response_limit=self._max_response_bytes, timeout_seconds=self._timeout_seconds,
            cancellation=cancellation, before_emit=before_emit)


class GuardedFileReader:
    """Buffer a registered file, then authorize delivery of exactly those bytes."""
    def __init__(self, engine: GuardEngine, root: str | Path, max_bytes: int = 1024 * 1024):
        if not valid_limit(max_bytes):
            raise ValueError("File buffer bound must be a positive exact integer")
        self.engine = engine
        self._registered_root = RegisteredFileRoot(root)
        self._max_bytes = max_bytes
        self._evidence_id = reader_identifier()

    @property
    def root(self):
        return self._registered_root.root

    @property
    def max_bytes(self):
        return self._max_bytes

    def read(self, relative_path: str, op: Operation, deliver: Callable[[bytes], object]):
        if type(op) is not Operation or op.action != "read" or not callable(deliver):
            raise ValueError("FileReader requires a read operation")
        evidence = FileAdmissionEvidence(self.engine, self._evidence_id, op, relative_path)
        failure = None
        with self.engine.lock, self.engine.audit.lock:
            require_owned_transaction(self.engine)
            try:
                self.engine.preflight(op)
            except MetadataRejected:
                failure = 'metadata'
            except PermitRejected:
                failure = 'refused'
            except Exception:
                failure = 'unavailable'
            if failure == 'metadata':
                # Preserve existing fixed metadata-denial/actor semantics while
                # making clear that no source bytes have been buffered. Never
                # commit an unexpectedly allowed empty-payload permit.
                decision, permit = None, None
                try:
                    decision, permit = self.engine.prepare(op, b'')
                except Exception:
                    failure = 'unavailable'
                if decision is not None and permit is None and not decision.allowed:
                    evidence.record('preflight', 'refused', 'metadata_refused', decision_id=decision.event_id)
                    return decision, None
                if permit is not None:
                    try:
                        self.engine.cancel(permit)
                    except Exception:
                        pass
                failure = 'unavailable'
            if failure == 'refused':
                event_id = evidence.record('preflight', 'refused', 'identity_or_context_refused')
                decision = Decision('block', 'file_admission_denied',
                    '파일을 열기 전 현재 권한을 확인하지 못해 거부했습니다.', 0.0, 0.0, 'inspect',
                    ['등록 파일의 사전 권한 확인에서 거부'], event_id=event_id,
                    response_action='block', identity_verified=False)
                return decision, None
            if failure is None:
                evidence.record('preflight', 'admitted', 'preflight_admitted')
            else:
                evidence.record('preflight', 'unavailable', 'preflight_unavailable')
        if failure is not None:
            raise GuardUnavailable('File admission is unavailable before buffering') from None
        buffer_failed = False
        try:
            payload = self._registered_root.read(relative_path, self._max_bytes)
        except FileAccessRefused:
            buffer_failed = True
        if buffer_failed:
            event_id = evidence.record('buffer', 'refused', 'file_buffer_refused')
            raise FileAccessRefused(event_id) from None
        buffer_sha256 = hashlib.sha256(payload).hexdigest()
        with self.engine.lock, self.engine.audit.lock:
            require_owned_transaction(self.engine)
            decision, permit, failed = None, None, False
            try:
                decision, permit = self.engine.prepare(op, payload)
            except Exception:
                failed = True
            if failed:
                evidence.record('evaluation', 'unavailable', 'evaluation_unavailable',
                    buffered_bytes=len(payload), buffer_sha256=buffer_sha256)
                raise GuardUnavailable('File evaluation is unavailable before release') from None
            handoff_failed = False
            try:
                evidence.record('handoff', 'ready' if permit is not None else 'refused',
                    'handoff_ready' if permit is not None else 'evaluation_refused',
                    decision_id=decision.event_id, buffered_bytes=len(payload), buffer_sha256=buffer_sha256)
            except GuardUnavailable:
                handoff_failed = True
            if handoff_failed:
                if permit is not None:
                    try:
                        self.engine.cancel(permit)
                    except Exception:
                        pass
                raise GuardUnavailable('File handoff evidence is unavailable; release refused') from None
            if permit is None:
                return decision, None
            final_failed, result = False, None
            try:
                result = self.engine.commit(permit, op, payload, deliver)
            except ReleaseUncertain:
                raise
            except Exception:
                final_failed = True
            if final_failed:
                evidence.record('final', 'refused', 'final_refused',
                    decision_id=decision.event_id, buffered_bytes=len(payload), buffer_sha256=buffer_sha256)
                raise GuardUnavailable('File final admission refused release') from None
            return decision, result
