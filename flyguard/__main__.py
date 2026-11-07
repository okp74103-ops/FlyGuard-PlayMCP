from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import threading
import webbrowser


def _attempt_limit(value):
    try:
        parsed = int(value)
        if not 1 <= parsed <= 200:
            raise ValueError
        return parsed
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("Use a limit between 1 and 200") from None


def _attempt_cursor(value):
    try:
        parsed = int(value)
        if not 0 < parsed <= 2**63 - 1:
            raise ValueError
        return parsed
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("Use a positive event cursor") from None


def _attempt_id(value):
    import re
    if re.fullmatch(r'fread_[0-9a-f]{32}', value) is None:
        raise argparse.ArgumentTypeError("Use a server-generated file attempt ID") from None
    return value


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="FlyGuard local adaptive pre-release guard")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="Start the local guard laboratory")
    serve.add_argument("--port", type=int, default=8766)
    serve.add_argument("--state-dir", default=".state")
    serve.add_argument("--open", action="store_true")
    verify = sub.add_parser("verify", help="Run independent HTTP receivers and the verification suite")
    verify.add_argument("--report", default="reports/verification.json")
    audit = sub.add_parser("audit", help="Check a stored audit hash chain")
    audit.add_argument("--state-dir", default=".state")
    attempts = sub.add_parser("file-attempts", help="Read committed file-attempt outcomes without raw audit bodies")
    attempts.add_argument("--state-dir", default=".state")
    attempts.add_argument("--limit", type=_attempt_limit, default=20)
    attempts.add_argument("--before-event-id", type=_attempt_cursor)
    attempts.add_argument("--attempt-id", type=_attempt_id)
    exports = sub.add_parser("export-attempts", help="Read committed export outcomes; missing terminals remain incomplete")
    exports.add_argument("--state-dir", default=".state")
    exports.add_argument("--limit", type=_attempt_limit, default=20)
    exports.add_argument("--before-event-id", type=_attempt_cursor)
    exports.add_argument("--decision-id", type=_attempt_cursor)
    protect = sub.add_parser("protect", help="Guard registered routes of an existing HTTP service")
    protect.add_argument("--config", required=True)
    authority = sub.add_parser("authority", help="Inspect or recover the connected local session authority")
    authority.add_argument("action", choices=("status", "restore"))
    authority.add_argument("--state-dir", default=".state")
    authority.add_argument("--actor")
    authority.add_argument("--tenant", default="team-a")
    authority.add_argument("--review-note")
    policy = sub.add_parser("policy", help="Inspect or explicitly replace the shared local guard policy")
    policy.add_argument("action", choices=("status", "apply"))
    policy.add_argument("--state-dir", default=".state")
    policy.add_argument("--config")
    policy.add_argument("--review-note")
    args = parser.parse_args()

    if args.command == "protect":
        from .integration import run_proxy_config
        return run_proxy_config(Path(args.config))

    if args.command == "policy":
        from .audit import AuditLog
        from .models import GuardConfig
        from .policy import describe_policy
        from .sessions import sanitize_review_note
        state = Path(args.state_dir)
        if not (state / "audit.sqlite3").is_file():
            parser.error("No existing guard audit database at the given state directory")
        descriptor = None
        if args.action == "apply":
            if not args.config or not args.review_note:
                parser.error("Policy apply requires --config and --review-note")
            data = json.loads(Path(args.config).read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("guard"), dict):
                parser.error("Policy configuration must explicitly contain a guard object")
            descriptor = describe_policy(GuardConfig(**data["guard"]))
            review = sanitize_review_note(args.review_note)
        log = AuditLog(state / "audit.sqlite3")
        try:
            if args.action == "status":
                result = log.bound_policy()
            else:
                # Local operator filesystem access is the authority boundary.
                # This management function is never exposed as a web endpoint.
                result = log.replace_policy(descriptor, "local-admin", review)
            print(json.dumps(result, ensure_ascii=False))
        finally:
            log.close()
        return 0

    if args.command == "authority":
        from .audit import AuditLog
        from .engine import GuardEngine
        from .sessions import SessionRegistry
        from .policy import load_bound_config
        state = Path(args.state_dir)
        if not (state / "sessions.sqlite3").is_file():
            parser.error("No existing session authority at the given state directory")
        with SessionRegistry(state / "sessions.sqlite3", administrator_ids={"local-admin"}) as registry:
            if args.action == "status":
                print(json.dumps(registry.summary(), ensure_ascii=False))
                return 0
            if not args.actor or not args.review_note:
                parser.error("Reviewed restoration requires --actor and --review-note")
            log = AuditLog(state / "audit.sqlite3")
            try:
                engine = GuardEngine(log, load_bound_config(log), authority=registry)
                receipt = engine.restore_actor(args.actor, "local-admin", args.review_note, tenant=args.tenant)
                print(json.dumps({"restored": receipt, "fresh_authentication_required": True}, ensure_ascii=False))
            finally:
                log.close()
        return 0

    if args.command == "verify":
        from .verification import verify_all
        result = verify_all(Path(args.report))
        print(json.dumps({key: result[key] for key in ("passed", "unit_integration_tests", "failures", "errors", "duration_seconds")}, ensure_ascii=False))
        print(f"Report: {Path(args.report).resolve()}")
        return 0 if result["passed"] else 1
    if args.command == "audit":
        from .audit import AuditLog
        log = AuditLog(Path(args.state_dir) / "audit.sqlite3")
        try:
            log.verify()
            print(json.dumps({"valid": True, "counts": log.counts()}, ensure_ascii=False))
        finally:
            log.close()
        return 0
    if args.command == "export-attempts":
        from .export_attempts import ExportAttemptUnavailable, open_export_attempts
        try:
            result = open_export_attempts(Path(args.state_dir) / "audit.sqlite3", limit=args.limit,
                before_event_id=args.before_event_id, decision_id=args.decision_id)
        except ExportAttemptUnavailable as error:
            print(json.dumps({"available": False, "reason_code": error.reason_code}))
            return 1
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if args.command == "file-attempts":
        from .file_attempts import FileAttemptUnavailable, open_file_attempts
        try:
            result = open_file_attempts(Path(args.state_dir) / "audit.sqlite3", limit=args.limit,
                before_event_id=args.before_event_id, attempt_id=args.attempt_id)
        except FileAttemptUnavailable as error:
            print(json.dumps({"available": False, "reason_code": error.reason_code}))
            return 1
        print(json.dumps(result, ensure_ascii=False))
        return 0
    from .lab import GuardLab
    with GuardLab(args.state_dir, args.port) as lab:
        from . import __version__
        runtime = {"url": lab.url, "pid": os.getpid(), "service": "FlyGuard", "version": __version__}
        Path(args.state_dir, "runtime.json").write_text(json.dumps(runtime), encoding="utf-8")
        print(f"FlyGuard ready: {lab.url}", flush=True)
        if args.open:
            webbrowser.open(lab.url)
        stop = lab.stop_event
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, lambda *_: stop.set())
        stop.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
