"""POL-E-05·E-28: a call approval keeps its arguments with credentials masked and is still bound to the exact arguments.

Runs under run_local_suite.py --pg. Builds the stored request the way core does (core._masked_arguments and the keyed
digest), writes it as an approved one-use approval, then asks core._open_grant with the original arguments, with a
different secret, and for a request recorded before masking (no digest).
"""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

from psycopg.types.json import Jsonb

from app import audit_minimize, core, db, high_impact, secret_scan
from app.contract import canonical_hash
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("호출 승인 요청의 자격 증명 마스킹(POL-E-05·E-28)")
SECRET = "sk-live-" + "q7Wm" * 6
OPAQUE = "opaque-credential-e05-9z8y7x"
ARGUMENTS = {"query": "list repositories", "api_key": SECRET, "headers": {"Authorization": "Bearer " + "A1b2" * 6},
             "note": f"connect with password={SECRET}", "blob": OPAQUE}


async def approved(stored: dict, user: str = "emp-mask") -> None:
    await db.execute(
        """INSERT INTO approvals(id, request_fingerprint, request_payload, status, requested_by, expires_at, reviewed_at, valid_until)
           VALUES (%s,%s,%s,'APPROVED',%s,now()+interval '10 minutes',now(),now()+interval '5 minutes')""",
        (str(uuid.uuid4()), canonical_hash(stored), Jsonb(stored), user))


async def main() -> int:
    await apply_schema()
    labels = AsyncMock(side_effect=lambda text: ["gitleaks:generic-api-key"] if text == OPAQUE else [])
    with patch.object(secret_scan, "labels", labels):
        masked = await core._masked_arguments(ARGUMENTS, ["gitleaks:generic-api-key"])
        plain = await core._masked_arguments(ARGUMENTS, [])
    text = json.dumps(masked, ensure_ascii=False)
    CHECKS.ok("저장본에 원문 자격 증명이 없음", SECRET not in text and "A1b2A1b2" not in text and OPAQUE not in text, masked=masked)
    CHECKS.ok("자격 증명이 아닌 값은 그대로", masked["query"] == "list repositories" and "connect with password=" in masked["note"])
    CHECKS.ok("Gitleaks 발견이 없으면 범위 없는 값은 그대로", plain["blob"] == OPAQUE and plain["api_key"] == audit_minimize.SECRET_MARK)

    stored = {"server_id": "srv-mask", "tool": "search", "arguments": masked, "covered_policy_ids": ["POL-I-10"],
              "arguments_digest": audit_minimize.arguments_digest(ARGUMENTS)}
    await approved(stored)
    with patch("app.core.high_impact.live", return_value=True):
        same = await core._open_grant("emp-mask", "srv-mask", "search", {}, ARGUMENTS)
        other = await core._open_grant("emp-mask", "srv-mask", "search", {}, {**ARGUMENTS, "api_key": "sk-live-" + "Zz09" * 6})
    CHECKS.ok("승인 뒤 같은 원문 인자로 다시 보낸 호출은 승인과 이어짐", same is not None)
    CHECKS.ok("다른 비밀값으로 보낸 호출은 같은 승인으로 통과하지 않음(마스킹본이 같아도)", other is None)

    legacy = {"server_id": "srv-old", "tool": "search", "arguments": {"query": "x"}, "covered_policy_ids": []}
    await approved(legacy)
    with patch("app.core.high_impact.live", return_value=True):
        old = await core._open_grant("emp-mask", "srv-old", "search", {}, {"query": "x"})
    CHECKS.ok("마스킹 전에 기록된 승인 요청도 그대로 이어짐", old is not None)
    # The stored arguments are masked: the binding to the call as sent goes through the fingerprint kept with them
    # (the same one the reservation and the dispatch intent hold), so a masked one-use approval can still be sent.
    sent = {"server_id": "srv-mask", "tool": "search", "user_token": "emp-mask", "arguments": ARGUMENTS}
    item = {"high_impact": True, "terms": "외부 전송"}
    stored_hi = {**stored, "user_token": "emp-mask", "covered_policy_ids": ["POL-I-10", "P-HIGH-IMPACT-001"],
                 "call_fingerprint": canonical_hash({"server": "srv-mask", "tool": "search", "arguments": ARGUMENTS}),
                 "impact_scope_sha256": canonical_hash(high_impact.terms(item))}
    row = {"status": "APPROVED", "reviewed_by": "admin-1", "explanation": "검토함", "request_payload": stored_hi,
           "request_fingerprint": canonical_hash(stored_hi)}
    CHECKS.ok("가림 처리된 승인도 보내는 원문 인자와 이어짐(고위험 결속)", high_impact.bound(row, sent, item, canonical_hash))
    CHECKS.ok("다른 비밀값은 고위험 결속에서도 통과하지 않음",
              not high_impact.bound(row, {**sent, "arguments": {**ARGUMENTS, "api_key": "sk-live-" + "Zz09" * 6}}, item, canonical_hash))
    CHECKS.ok("전송 단계의 저장본 자기 확인은 유지", high_impact.bound(row, stored_hi, item, canonical_hash))
    legacy_hi = {k: v for k, v in stored_hi.items() if k != "call_fingerprint"}
    legacy_row = {**row, "request_payload": legacy_hi, "request_fingerprint": canonical_hash(legacy_hi)}
    CHECKS.ok("지문 없는 옛 승인은 지금처럼 저장 인자와 비교",
              not high_impact.bound(legacy_row, sent, item, canonical_hash)
              and high_impact.bound(legacy_row, {**sent, "arguments": masked}, item, canonical_hash))
    # Six newer one-use approvals for other arguments do not hide the older one for these arguments.
    target = {"server_id": "srv-many", "tool": "search", "arguments": {"q": "first"}, "covered_policy_ids": [],
              "arguments_digest": audit_minimize.arguments_digest({"q": "first"})}
    await approved(target)
    for n in range(6):
        await asyncio.sleep(0.01)
        await approved({**target, "arguments": {"q": f"other-{n}"}, "arguments_digest": audit_minimize.arguments_digest({"q": f"other-{n}"})})
    with patch("app.core.high_impact.live", return_value=True):
        found = await core._open_grant("emp-mask", "srv-many", "search", {}, {"q": "first"})
        none = await core._open_grant("emp-mask", "srv-many", "search", {}, {"q": "never-approved"})
    CHECKS.ok("새 1회 승인이 여러 건 있어도 같은 인자의 이전 승인을 찾음", bool(found) and found["request_payload"]["arguments"] == {"q": "first"})
    CHECKS.ok("승인되지 않은 인자는 여전히 승인과 이어지지 않음", none is None)
    rows = await db.fetch_all("SELECT request_payload FROM approvals")
    CHECKS.ok("승인 요청 표에 원문 비밀값이 남지 않음", all(SECRET not in json.dumps(r["request_payload"]) for r in rows))
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
