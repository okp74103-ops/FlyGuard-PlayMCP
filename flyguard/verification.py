from __future__ import annotations

from dataclasses import replace
import io
import json
from pathlib import Path
import platform
import time
import unittest

from .audit import AuditLog
from .engine import GuardEngine
from .models import GuardConfig, Operation


def ablation():
    """Small declared lab probe, not a real-world attack detection benchmark."""
    results = []
    for brain_enabled in (False, True):
        audit = AuditLog(":memory:")
        try:
            engine = GuardEngine(audit, GuardConfig(enable_brain=brain_enabled))
            samples = []
            for index, encoding in enumerate(("raw", "raw", "raw", "base64", "gzip")):
                op = Operation(f"ablation-{index}", "s", "analyst", "a", "r", "a", "internal",
                               "export", "approved", True, encoding)
                delivered = []
                decision, _ = engine.perform(op, b"sample" * 12, delivered.append)
                samples.append({"encoding": encoding, "action": decision.action,
                                "novelty": decision.novelty, "released_bytes": sum(map(len, delivered))})
            results.append({"brain_enabled": brain_enabled, "samples": samples,
                            "note": "추가검토용 낯선 형식과 정상 raw의 구분을 보는 소규모 시험입니다. 실제 공격 탐지율을 뜻하지 않습니다."})
        finally:
            audit.close()
    return results


def verify_all(report_path: Path):
    root = Path(__file__).resolve().parent.parent
    stream = io.StringIO()
    started = time.perf_counter()
    suite = unittest.defaultTestLoader.discover(str(root / "tests"), top_level_dir=str(root))
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    from tests.test_security import HTTPIntegrationTests
    report = {"passed": result.wasSuccessful(), "unit_integration_tests": result.testsRun,
              "failures": len(result.failures), "errors": len(result.errors),
              "duration_seconds": round(time.perf_counter() - started, 3),
              "environment": {"python": platform.python_version(), "system": platform.system()},
              "http_verification": HTTPIntegrationTests.last_report,
              "ablation": ablation(), "test_output": stream.getvalue(),
              "protection_scope": "Registered HTTP/HTTPS byte/opt-in JSON/finite buffered SSE and file/AI-tool adapters; opt-in pinned shared-local-SQLite durable containment and cooperative cross-process HTTPS cancellation on one host; server-authenticated metadata and synthetic loopback assets. Unwrapped/old workers and other machines are outside this plane. No received-request recovery, live fragment output, real model attack-rate benchmark, OS-wide driver or production deployment."}
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report
