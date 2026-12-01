"""POL-E-28: no argument value, credential or mailbox name reaches a decision ledger row.

Runs under run_local_suite.py --pg (disposable database with init.sql). Writes allowed, blocked and
failed calls through the real core._record_decision with markers in the arguments, in the reason, in
the upstream error, in the destinations and in the policy input, then reads every column of every row
back as JSON and searches it for the markers. The audit chain, the unconfirmed-write lookup and the
replay selection are checked on the same rows.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from unittest.mock import AsyncMock, patch

from app import audit_minimize, core, db, local_jobs, pac, secret_scan
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("감사 원장 민감정보 제외(POL-E-28)")
BODY = "MINT-E28-문서본문-표식 " * 30
EMAIL = "e28.tester@corp.example"
GITHUB = "ghp_" + "a1B2" * 9
PLAIN_TOKEN = "e28fake-token-7f3c9d1e5b"
ERROR_ONLY = "응답에서만 생성된 고객 메모 e28-error-only, e28.response@corp.example, opaque-e28-error-credential"
ERROR_ONLY_MARKERS = ("e28-error-only", "e28.response", "opaque-e28-error-credential")
EVENTS: dict[int, dict] = {}
MARKERS = ("MINT-E28-문서본문-표식", "e28.tester", GITHUB, PLAIN_TOKEN)
ARGUMENTS = {"to": EMAIL, "token": PLAIN_TOKEN, "auth": GITHUB, "body": BODY, "count": 3, "draft": True,
             "path": "/srv/docs/e28/report.md"}


def policy_input(arguments: dict) -> dict:
    return {
        "destinations": [{"kind": "email", "value": EMAIL, "host": "corp.example", "external": True}],
        "request": {"untrusted_markers": ["body"], "dlp": ["github-token"]},
        "pac": {"request": {"arguments": arguments, "targets": {"recipients": [EMAIL], "files": [arguments["path"]]}},
                "facts": {"parameters": {"canonical_arguments": arguments,
                                         "derived_targets": {"recipients": [EMAIL]}},
                          "approval": {"targets": {"recipients": [EMAIL]},
                                       "parameter_bindings": [{"argument_path": ["to"], "allowed_values": [EMAIL]}]},
                          "residency": {"targets": [{"host": "corp.example", "region": "KR"}]}}},
    }


async def record(decision: str, policy_id: str, reason: str, *, error: str | None = None,
                 attempted: bool = False, executed: bool = False, **response) -> int:
    event = {
        "request_id": str(uuid.uuid4()), "trace_id": "e28", "user_token": "e28-user", "role": "employee",
        "server_id": "gitea", "tool_name": "create_issue", "data_class": "important", "action": "w",
        "decision": decision, "policy_id": policy_id, "reason": reason, "error": error,
        "upstream_attempted": attempted, "upstream_executed": executed,
        "resource_id": f"mailto:{EMAIL}?token={PLAIN_TOKEN}",
        "destinations": [{"kind": "email", "value": EMAIL, "host": "corp.example", "external": True},
                         {"kind": "url", "value": f"https://hooks.corp.example/in?key={PLAIN_TOKEN}",
                          "host": "hooks.corp.example", "external": True}],
        "summary": f"gitea.create_issue /srv/docs/e28/report.md → {EMAIL}",
        "conflicts": [{"policy_id": "PAC-01", "decision": "Block", "reason": f"수신자 {EMAIL} 범위 밖"}],
        "request_payload": {"server_id": "gitea", "tool": "create_issue", "arguments": dict(ARGUMENTS)},
        "policy_input": policy_input(dict(ARGUMENTS)),
        **response,
    }
    decision_id = await core._record_decision(event)
    EVENTS[decision_id] = event
    return decision_id


async def main() -> int:
    await apply_schema()
    allowed = await record("Allow", "P-AUTHZ-ALLOW-001", "허용", attempted=True, executed=True)
    blocked = await record("Block", "PAC-01", f"승인 범위 밖 수신자 {EMAIL}, 토큰 {PLAIN_TOKEN}")
    failed = await record("Block", "P-CONTROL-FAIL-CLOSED", "통제 확인 실패",
                          error=f"422 invalid body: {BODY[:200]} token={PLAIN_TOKEN}", attempted=True)
    tool_error = await record("Allow", "P-AUTHZ-ALLOW-001", "허용", attempted=True, executed=True,
                              result={"is_error": True, "content": [{"type": "text", "text": ERROR_ONLY}]})
    timeout_verdict = core._upstream_failure(
        ExceptionGroup("transport wrapper", [TimeoutError(ERROR_ONLY)]), {"upstream_attempted": True})
    timeout = await record(timeout_verdict["decision"], timeout_verdict["policy_id"], timeout_verdict["reason"],
                           attempted=True, error=timeout_verdict["error"], error_kind=timeout_verdict["error_kind"])
    output_error = await record("Block", "MCP-OUTPUT-001", "출력 형식 불일치",
                                attempted=True, executed=True, error=ERROR_ONLY)
    device_verdict = core._upstream_failure(local_jobs.LocalExecutionError(
        f"로컬 MCP 서버가 종료됐습니다 · 종료 코드 0xc0000022 {ERROR_ONLY}"), {"upstream_attempted": True})
    with patch.object(secret_scan, "labels", AsyncMock(return_value=[])):
        device = await record(device_verdict["decision"], device_verdict["policy_id"], device_verdict["reason"],
                              attempted=True, error=device_verdict["error"])
    ids = [allowed, blocked, failed, tool_error, timeout, output_error, device]
    rows = await db.fetch_all("SELECT row_to_json(d)::text AS row FROM decisions d WHERE id = ANY(%s) ORDER BY id", (ids,))
    for name, row in zip(("허용", "차단", "오류", "도구 오류", "시간 초과", "출력 검증 실패", "장치 진단"), rows, strict=True):
        leaked = [m for m in (*MARKERS, *ERROR_ONLY_MARKERS) if m in row["row"]]
        CHECKS.ok(f"{name} 기록에 표식 원문 없음", not leaked, leaked=leaked)
    stored = {r["id"]: r for r in await db.fetch_all(
        "SELECT id, request_payload, policy_id, decision, reason, request_id, destinations, policy_input, error, "
        "user_token, tool_name, upstream_attempted, upstream_executed, outcome FROM decisions WHERE id = ANY(%s)",
        (ids,))}
    CHECKS.ok("오류 원문 대신 고정 분류를 남김",
              [stored[id_]["error"] for id_ in ids] ==
              [None, None, "요청 처리 오류", "도구 오류", "시간 초과", "도구 출력 검증 실패", "하위 연결 또는 응답 오류"])
    CHECKS.ok("호출자 응답에는 장치 진단 유지", "0xc0000022" in (EVENTS[device]["error"] or ""),
              error=EVENTS[device]["error"])
    retained = stored[tool_error]
    CHECKS.ok("도구 오류의 요청자·도구·요청·판정·실행 증거 유지",
              retained["request_id"] and retained["user_token"] == "e28-user" and retained["tool_name"] == "create_issue"
              and retained["decision"] == "Allow" and retained["policy_id"] == "P-AUTHZ-ALLOW-001"
              and retained["upstream_attempted"] and retained["upstream_executed"]
              and retained["outcome"]["task"] == "도구 오류")
    payload = stored[allowed]["request_payload"]
    CHECKS.ok("인자는 키와 길이만", payload["arguments"]["to"] == f"[{len(EMAIL)}자]"
              and payload["arguments"]["count"] == "[숫자]" and payload["arguments"]["draft"] is True,
              arguments=payload["arguments"])
    CHECKS.ok("호출 추적 값 유지", stored[blocked]["policy_id"] == "PAC-01" and stored[blocked]["decision"] == "Block"
              and stored[blocked]["request_id"] and payload["server_id"] == "gitea" and payload["tool"] == "create_issue")
    CHECKS.ok("사유는 남고 값만 빠짐", "승인 범위 밖 수신자" in stored[blocked]["reason"]
              and audit_minimize.VALUE_MARK in stored[blocked]["reason"], reason=stored[blocked]["reason"])
    CHECKS.ok("수신지 도메인은 남음", any(d.get("value") == "***@corp.example" for d in stored[allowed]["destinations"])
              and any(d.get("value") == "https://hooks.corp.example/in" for d in stored[allowed]["destinations"]),
              destinations=stored[allowed]["destinations"])
    document = stored[allowed]["policy_input"]
    CHECKS.ok("정책 입력은 축약 표시", document.get("audit_minimized") is True
              and document["pac"]["facts"]["residency"]["targets"] == [{"host": "corp.example", "region": "KR"}])
    chain = await core.verify_audit_chain()
    CHECKS.ok("원장 사슬 검증", chain.get("intact") is True, chain=chain)
    CHECKS.ok("같은 인자의 미확인 쓰기 찾음",
              await pac.unconfirmed_write("e28-user", "gitea", "create_issue", dict(ARGUMENTS)) is not None)
    CHECKS.ok("다른 인자는 못 찾음",
              await pac.unconfirmed_write("e28-user", "gitea", "create_issue", {**ARGUMENTS, "to": "b@corp.example"}) is None)
    await db.execute("""INSERT INTO decisions(request_id, trace_id, user_token, role, tool_name, data_class, action,
                          decision, policy_id, reason, upstream_executed, upstream_attempted, server_id, request_payload)
                        VALUES (%s,'legacy','e28-user','employee','create_issue','nonimportant','w','Allow',
                          'P-AUTHZ-ALLOW-001','시험',false,true,'gitea',%s)""",
                     (str(uuid.uuid4()), json.dumps({"server_id": "gitea", "tool": "create_issue",
                                                     "arguments": {"title": "old"}})))
    CHECKS.ok("이전 형식 행도 찾음",
              await pac.unconfirmed_write("e28-user", "gitea", "create_issue", {"title": "old"}) is not None)
    replayable = await db.fetch_all(
        "SELECT id FROM decisions WHERE policy_input IS NOT NULL AND NOT (policy_input ? 'audit_minimized')")
    CHECKS.ok("축약 입력은 재생 대상 아님", not replayable, rows=[r["id"] for r in replayable])
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
