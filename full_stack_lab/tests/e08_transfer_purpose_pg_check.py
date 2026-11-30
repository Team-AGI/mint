"""POL-E-08: an external transfer is judged against the business purposes in the approval record.

Runs through runpg.sh (isolated PostgreSQL). Principal, reservation and audit rows are real; the policy
engine, upstream and inspection services are replaced (transfer_flow_support)."""
from __future__ import annotations

from app import db
from termination_lab_support import Checks, add_principal, apply_schema, run
from transfer_flow_support import TOKEN, call, external, ran

CHECKS = Checks("POL-E-08 transfer purpose")
ONE = {"purpose": "고객 문의 답변 전송", "grade": "public", "destinations": ["api.example.com"]}
TWO = {**ONE, "purposes": ["월간 보고서 전송"]}
NONE = {"grade": "public", "destinations": ["api.example.com"]}


async def case(name: str, review: dict, meta: dict | None, *, blocked: bool, needle: str = "", **kw) -> dict:
    response, upstream = await call(review, destinations=[external()], request_meta=meta, real_db=True, **kw)
    ok = (response["decision"] == "Block" and response["policy_id"] == "POL-E-08" and not ran(upstream)
          and needle in response["reason"]) if blocked else (response["decision"] == "Allow" and ran(upstream))
    CHECKS.ok(name, ok, decision=response["decision"], policy=response["policy_id"], reason=response["reason"])
    return response


async def main() -> int:
    await apply_schema()
    await add_principal(TOKEN)
    await case("one approved purpose, request states none: sent", ONE, None, blocked=False)
    await case("request states the approved purpose in _meta: sent", ONE, {"mint/purpose": "고객 문의 답변 전송"}, blocked=False)
    await case("request states another purpose: blocked", ONE, {"purpose": "마케팅 발송"}, blocked=True, needle="일치하지 않아")
    await case("a similar wording is not the purpose: blocked", ONE, {"purpose": "고객 문의 답변 전송 "[:-1] + "!"},
               blocked=True, needle="일치하지 않아")
    await case("no purpose in the approval record: blocked", NONE, None, blocked=True, needle="승인 기록에 없습니다")
    await case("no purpose in the record, one stated: blocked", NONE, {"purpose": "고객 문의 답변 전송"},
               blocked=True, needle="승인 기록에 없습니다")
    await case("two approved purposes, request states none: blocked", TWO, None, blocked=True, needle="지정해야")
    await case("two approved purposes, request states the second: sent", TWO, {"purpose": "월간 보고서 전송"}, blocked=False)
    response, upstream = await call(TWO, destinations=[external()], arguments={"text": "x", "purpose": "고객 문의 답변 전송"}, real_db=True)
    CHECKS.ok("purpose stated as a tool argument is read too", response["decision"] == "Allow" and ran(upstream))
    response, upstream = await call(NONE, destinations=[], real_db=True)
    CHECKS.ok("a call with no external destination is not asked for a purpose (default flow)", response["decision"] == "Allow" and ran(upstream))
    response, _ = await call(NONE, destinations=[external()], mode="monitor", real_db=True)
    CHECKS.ok("blocked in monitor mode too", response["decision"] == "Block" and response["policy_id"] == "POL-E-08")
    row = await db.fetch_one(
        """SELECT policy_input->'request'->'transfer_purpose' AS tp FROM decisions
            WHERE user_token=%s AND policy_id='P-AUTHZ-ALLOW-001'
              AND policy_input->'request' ? 'transfer_purpose' ORDER BY id DESC LIMIT 1""", (TOKEN,))
    CHECKS.ok("the audit record keeps the applied purpose", bool(row and row["tp"] and row["tp"]["applied"] == "고객 문의 답변 전송"), tp=row)
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
