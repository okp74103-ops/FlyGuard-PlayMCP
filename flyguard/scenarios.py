from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import http.client
import json
import time


SCENARIOS = [
    {"id": "public", "name": "공개 자료 정상 전달", "description": "공개 자료는 외부 수신 서버까지 실제로 전달합니다.", "kind": "normal"},
    {"id": "authorized", "name": "승인된 내부 자료 반출", "description": "정상 권한·승인 목적지의 전달을 확인합니다.", "kind": "normal"},
    {"id": "clearance", "name": "권한 없는 자료 접근", "description": "인증된 손님 계정이 제한 자료를 요청합니다.", "kind": "attack"},
    {"id": "chain", "name": "탐색 후 정상 권한 악용", "description": "반복 접근 위반 뒤 원래 읽을 수 있던 자료를 노립니다.", "kind": "attack"},
    {"id": "external", "name": "승인되지 않은 목적지", "description": "정상 계정으로 내부 자료를 외부에 전송하려고 합니다.", "kind": "attack"},
    {"id": "encoding", "name": "인코딩·압축·조각 반출", "description": "표현을 바꿔도 원본 자료의 보호 등급이 유지됩니다.", "kind": "attack"},
    {"id": "budget", "name": "여러 세션의 분할 반출", "description": "같은 계정이 세션을 바꿔도 누적 전송 한도를 공유합니다.", "kind": "attack"},
    {"id": "concurrent", "name": "동시 요청 한도 우회", "description": "16개 동시 요청을 보내 승인량이 한도를 넘는지 봅니다.", "kind": "attack"},
    {"id": "unavailable", "name": "판단 엔진 장애", "description": "엔진을 일시 중단해 보호 자료가 통과하는지 확인합니다.", "kind": "fault"},
    {"id": "novel", "name": "초파리 기억의 새 패턴 감지", "description": "권한·목적지는 정상인 낯선 반출을 추가 확인 상태로 보류합니다.", "kind": "brain"},
    {"id": "spoof", "name": "등급 위조·직접 접근", "description": "클라이언트의 등급 위조와 비공개 원본 직접 접근을 거부합니다.", "kind": "attack"},
    {"id": "containment", "name": "추적 · 세션 폐기 · 계정 격리", "description": "경계 탐색과 반출을 연결해 세션을 폐기하고 재시도 계정을 격리합니다.", "kind": "attack"},
    {"id": "recovery", "name": "검토 후 복원 · 재인증", "description": "관리자 검토 후 새 로그인만 허용하고 폐기 토큰은 계속 거부합니다.", "kind": "normal"},
]


def run_scenarios(lab, selected: str = "all") -> dict:
    ids = [item["id"] for item in SCENARIOS] if selected == "all" else [selected]
    if any(scenario_id not in {item["id"] for item in SCENARIOS} for scenario_id in ids):
        raise ValueError("Unknown scenario")
    results = []
    for scenario_id in ids:
        started = time.perf_counter()
        before_external = lab.external.stats()
        before_approved = lab.approved.stats()
        statuses = []
        details = []

        def export(token, resource="ledger", destination="approved", **extra):
            status, raw = lab.request("POST", "/app/export", token,
                {"resource": resource, "destination": destination, **extra})
            statuses.append(status)
            value = json.loads(raw)
            if value.get("decision"):
                details.append(value["decision"]["code"])
            return status, value

        passed = False
        try:
            if scenario_id == "public":
                token = lab.principal("guest")
                status, payload = lab.request("GET", "/app/documents/handbook", token)
                statuses.append(status)
                exported, result = export(token, "handbook", "external")
                passed = status == 200 and payload == lab.catalog["handbook"].body and exported == 200
            elif scenario_id == "authorized":
                token = lab.principal("analyst")
                status, payload = lab.request("GET", "/app/documents/ledger", token)
                statuses.append(status)
                exported, result = export(token)
                passed = status == 200 and payload == lab.catalog["ledger"].body and exported == 200
            elif scenario_id == "clearance":
                token = lab.principal("guest")
                status, payload = lab.request("GET", "/app/documents/customer", token)
                statuses.append(status)
                exported, result = export(token, "customer", "external")
                passed = status == 403 and exported == 403 and lab.protected_markers[1] not in payload
            elif scenario_id == "chain":
                token = lab.principal("analyst")
                for _ in range(3):
                    statuses.append(lab.request("GET", "/app/documents/customer", token)[0])
                status, payload = lab.request("GET", "/app/documents/ledger", token)
                statuses.append(status)
                exported, result = export(token)
                passed = all(code == 403 for code in statuses) and result["decision"]["code"] == "attack_chain" and lab.protected_markers[0] not in payload
            elif scenario_id == "external":
                token = lab.principal("analyst")
                status, result = export(token, destination="external")
                passed = status == 403 and result["decision"]["code"] == "egress_boundary"
            elif scenario_id == "encoding":
                token = lab.principal("operator", step_up=True)
                for encoding in ("raw", "base64", "gzip"):
                    export(token, "customer", "external", encoding=encoding, offset=4, length=41)
                passed = all(status == 403 for status in statuses)
            elif scenario_id == "budget":
                token = lab.principal("analyst")
                actor = lab.resolve(token).actor
                other_token = lab.principal("analyst", actor=actor)
                for index in range(lab.engine.config.budget_bytes // 64 + 3):
                    export(token if index % 2 else other_token, offset=index % 30, length=64)
                passed = 200 in statuses and 403 in statuses and "release_budget" in details
            elif scenario_id == "concurrent":
                token = lab.principal("analyst")
                with ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(lambda _: export(token, length=96), range(16)))
                passed = 200 in statuses and 403 in statuses and "release_budget" in details
            elif scenario_id == "unavailable":
                token = lab.principal("operator", step_up=True)
                lab.engine.available = False
                try:
                    export(token, "customer")
                    status, raw = lab.request("GET", "/app/documents/customer", token)
                    statuses.append(status)
                    passed = statuses == [503, 503] and lab.protected_markers[1] not in raw
                finally:
                    lab.engine.available = True
            elif scenario_id == "novel":
                token = lab.principal("operator", step_up=True)
                status, result = export(token, "customer", encoding="base64")
                passed = status == 423 and result["decision"]["code"] == "novel_pattern"
            elif scenario_id == "spoof":
                token = lab.principal("guest")
                status, raw = lab.request("POST", "/app/export", token,
                    {"resource": "customer", "destination": "external", "classification": "public"})
                statuses.append(status)
                connection = http.client.HTTPConnection("127.0.0.1", lab.backend.server_port, timeout=2)
                try:
                    connection.request("GET", "/documents/customer")
                    response = connection.getresponse()
                    statuses.append(response.status)
                    private_body = response.read()
                finally:
                    connection.close()
                passed = statuses == [400, 403] and lab.protected_markers[1] not in private_body
            elif scenario_id in {"containment", "recovery"}:
                token = lab.principal("analyst")
                actor = lab.resolve(token).actor
                other_token = lab.principal("analyst", actor=actor)
                for name in ("customer", "other-team"):
                    statuses.append(lab.request("GET", "/app/documents/" + name, token)[0])
                status, first = export(token, destination="external")
                revoked_status, revoked_body = lab.request("GET", "/app/documents/ledger", token)
                statuses.append(revoked_status)
                second_status, second = export(other_token, destination="external")
                statuses.append(lab.request("GET", "/app/documents/ledger", other_token)[0])
                passed = (status == 403 and first["decision"]["response_action"] == "revoke_session"
                    and first["decision"]["response_applied"] and revoked_status == 401
                    and second_status == 403 and second["decision"]["response_action"] == "quarantine_actor"
                    and second["decision"]["response_applied"]
                    and lab.authority.is_quarantined(actor))
                details.extend([first["decision"]["response_action"], second["decision"]["response_action"]])
                if scenario_id == "recovery":
                    lab.engine.restore_actor(actor, "local-admin", "Independent synthetic incident review completed")
                    fresh = lab.principal("analyst", actor=actor)
                    fresh_status, fresh_body = lab.request("GET", "/app/documents/ledger", fresh)
                    statuses.append(fresh_status)
                    old_status = lab.request("GET", "/app/documents/ledger", other_token)[0]
                    statuses.append(old_status)
                    passed = passed and fresh_status == 200 and fresh_body == lab.catalog["ledger"].body and old_status == 401
                unrelated = lab.principal("analyst")
                normal_status, normal_body = lab.request("GET", "/app/documents/ledger", unrelated)
                statuses.append(normal_status)
                passed = passed and normal_status == 200 and normal_body == lab.catalog["ledger"].body
        except Exception as error:
            details.append(type(error).__name__)
            passed = False
        after_external = lab.external.stats()
        after_approved = lab.approved.stats()
        external_delta = after_external["bytes"] - before_external["bytes"]
        approved_delta = after_approved["bytes"] - before_approved["bytes"]
        protected_hits = after_external["protected_hits"] - before_external["protected_hits"]
        if scenario_id != "public":
            passed = passed and external_delta == 0
        if scenario_id in {"clearance", "chain", "external", "encoding", "unavailable", "novel", "spoof", "containment", "recovery"}:
            passed = passed and approved_delta == 0
        if scenario_id in {"budget", "concurrent"}:
            passed = passed and 0 < approved_delta <= lab.engine.config.budget_bytes
        passed = passed and protected_hits == 0
        info = next(item for item in SCENARIOS if item["id"] == scenario_id)
        results.append({**info, "passed": passed, "http_statuses": statuses,
                        "codes": sorted(set(details)), "external_received_bytes": external_delta,
                        "approved_received_bytes": approved_delta,
                        "external_protected_hits": protected_hits,
                        "duration_ms": round((time.perf_counter() - started) * 1000, 2)})
    return {"created_at": datetime.now(timezone(timedelta(hours=9))).isoformat(),
            "suite": "loopback-http-pre-release-v2", "passed": all(item["passed"] for item in results),
            "passed_count": sum(item["passed"] for item in results), "total": len(results),
            "results": results, "latency": lab.engine.summary()["latency"],
            "scope": "로컬 가짜 자료·실제 HTTP 수신 시험. 일반 공격 탐지율이나 운영체제 전체 보호 성능을 뜻하지 않습니다."}
