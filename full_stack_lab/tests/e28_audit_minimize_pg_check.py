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

from app import audit_minimize, core, db, pac
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("감사 원장 민감정보 제외(POL-E-28)")
BODY = "MINT-E28-문서본문-표식 " * 30
EMAIL = "e28.tester@corp.example"
GITHUB = "ghp_" + "a1B2" * 9
PLAIN_TOKEN = "e28fake-token-7f3c9d1e5b"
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
                 attempted: bool = False, executed: bool = False) -> int:
    return await core._record_decision({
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
    })


async def main() -> int:
    await apply_schema()
    allowed = await record("Allow", "P-ALLOW-001", "허용", attempted=True, executed=True)
    blocked = await record("Block", "PAC-01", f"승인 범위 밖 수신자 {EMAIL}, 토큰 {PLAIN_TOKEN}")
    failed = await record("Block", "P-UPSTREAM-001", "업스트림 오류",
                          error=f"422 invalid body: {BODY[:200]} token={PLAIN_TOKEN}", attempted=True)
    rows = await db.fetch_all("SELECT row_to_json(d)::text AS row FROM decisions d WHERE id = ANY(%s) ORDER BY id",
                              ([allowed, blocked, failed],))
    for name, row in zip(("허용", "차단", "오류"), rows):
        leaked = [m for m in MARKERS if m in row["row"]]
        CHECKS.ok(f"{name} 기록에 표식 원문 없음", not leaked, leaked=leaked)
    stored = {r["id"]: r for r in await db.fetch_all(
        "SELECT id, request_payload, policy_id, decision, reason, request_id, destinations, policy_input FROM decisions "
        "WHERE id = ANY(%s)", ([allowed, blocked, failed],))}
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
                          'P-ALLOW-001','시험',false,true,'gitea',%s)""",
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
