"""D2 time-bound exception to POL-E-17 through core.execute_call: raises one limit, skips nothing else."""
from __future__ import annotations

import json
import os
from unittest.mock import AsyncMock, patch

from app import core, db, exceptions, review, secret_scan, volume
from read_scope_support import Lab, add_person
from termination_lab_support import Checks, add_principal, apply_schema, run

CHECKS = Checks("D2 time-bound exception")
REASON = "분기 마감 대량 대조 업무"


def answer(count: int):
    return {"content": [{"type": "text", "text": json.dumps([{"n": i} for i in range(count)])}], "is_error": False}


async def refused(coro) -> str | None:
    try:
        await coro
    except (ValueError, review.NotIndependent) as exc:
        return type(exc).__name__
    return None


async def main() -> int:
    await apply_schema()
    for token in ("emp-a", "emp-b"):
        await add_person(token, f"{token}@lab.test")
    await add_principal("adm-1", "admin")
    await add_principal("adm-2", "admin")
    await add_principal("root", "admin")
    admin = {"principal": "adm-1", "user_id": "adm-1"}
    lab = Lab()
    plain_row = lab.tool_row

    async def tool_row(query, params=(), **_):
        return await plain_row(query, params)
    lab.tool_row = tool_row
    reviewed = {name: {"window_document_limit": 100, "window_minutes": 10} for name in ("search", "search2")}
    for server in ("docs-int", "docs-int2"):
        lab.add(server, {"deployment": "provider", "data_class": "nonimportant", "tool_reviews": reviewed}, {"search": "r", "search2": "r"})
        for tool in ("search", "search2"):
            lab.answers[(server, tool)] = lambda _: answer(50)

    async def grant(who="emp-a", server="docs-int", tool="search", limit=1000, minutes=60, actor=admin, reason=REASON, role="data_owner"):
        return await exceptions.grant(actor, user_id=who, server_id=server, tool=tool, limit=limit, minutes=minutes,
                                      reason=reason, approver_role=role)

    with lab.patches():
        async def call(token, server="docs-int", tool="search", arguments=None):
            before = lab.calls_to(server)
            result = await lab.call(token, server, tool, arguments or {"q": "x"})
            return result, lab.calls_to(server) - before

        async def exception_id(token):
            row = await db.fetch_one("SELECT exception_id FROM decisions WHERE user_token=%s ORDER BY id DESC LIMIT 1", (token,))
            return row["exception_id"]

        for _ in range(2):
            await call("emp-a")
        result, sent = await call("emp-a")
        CHECKS.ok("1 default limit blocks a full window", result["decision"] == "Block" and result["policy_id"] == "POL-E-17" and sent == 0)
        CHECKS.ok("1 an ordinary call carries no exception id", await exception_id("emp-a") is None)

        first = await grant(limit=300)
        result, sent = await call("emp-a")
        CHECKS.ok("2 exception raises the limit: call passes", result["decision"] == "Allow" and sent == 1, reason=result["reason"])
        CHECKS.ok("2 ledger keeps the exception id", await exception_id("emp-a") == first["id"])
        CHECKS.ok("5 per-request cap of 1000 stays", (await call("emp-a", arguments={"limit": 5000}))[0]["policy_id"] == "P-VOLUME-002")

        async def credential_policy(document):
            blocked = bool((document.get("request") or {}).get("dlp"))
            return core.local_verdict("P-DLP-001" if blocked else "LAB-ALLOW", "Block" if blocked else "Allow", "lab")
        with patch.object(core, "_policy", credential_policy), patch.object(secret_scan, "labels", AsyncMock(return_value=["api-key"])):
            result, sent = await call("emp-a", arguments={"q": "api_key=abc"})
            CHECKS.ok("5 credential in arguments is still refused under an exception", result["decision"] == "Block"
                      and result["policy_id"] == "P-DLP-001" and sent == 0, got=[result["decision"], result["policy_id"], result["reason"], sent])

        CHECKS.ok("2 limit is the new one: 150 of 300 then 200 then 250", all([(await call("emp-a"))[0]["decision"] == "Allow" for _ in range(2)]))
        reached = (await call("emp-a"))[0]
        over = (await call("emp-a"))[0]
        CHECKS.ok("2 three-hundred reached, then blocked", reached["decision"] == "Allow" and over["policy_id"] == "POL-E-17",
                  got=[reached["decision"], reached["reason"], over["decision"], over["policy_id"]])
        CHECKS.ok("2 grant is in the approval ledger", await db.fetch_one(
            "SELECT 1 AS n FROM approval_events WHERE kind='policy-exception' AND outcome='approved' AND target_id=%s", (first["id"],)))
        CHECKS.ok("2 alert raised", await db.fetch_one("SELECT 1 AS n FROM ops_alerts WHERE kind='policy-exception' AND origin_id=%s", (first["id"],)))

        for token, server, tool in (("emp-b", "docs-int", "search"), ("emp-a", "docs-int2", "search"), ("emp-a", "docs-int", "search2")):
            for _ in range(2):
                await call(token, server, tool)
            result, sent = await call(token, server, tool)
            CHECKS.ok(f"4 exception does not reach {token}/{server}/{tool}", result["decision"] == "Block"
                      and result["policy_id"] == "POL-E-17" and sent == 0)

        await db.execute("UPDATE policy_exceptions SET starts_at=now()-interval '2 hours', ends_at=now()-interval '1 minute' WHERE id=%s", (first["id"],))
        result, sent = await call("emp-a")
        CHECKS.ok("3 ended exception: blocked again", result["policy_id"] == "POL-E-17" and sent == 0)

        second = await grant()
        CHECKS.ok("3 short revoke reason refused", await refused(exceptions.revoke(admin, second["id"], "짧음")) == "ValueError")
        CHECKS.ok("3 revoke works", await exceptions.revoke(admin, second["id"], "업무 종료로 회수합니다.") is True)
        result, sent = await call("emp-a")
        CHECKS.ok("3 revoked exception: blocked again", result["policy_id"] == "POL-E-17" and sent == 0)
        CHECKS.ok("3 revoking twice is refused", await exceptions.revoke(admin, second["id"], "업무 종료로 회수합니다.") is False)

        await grant()
        real_used, seen = volume.used, {"n": 0}

        async def used_then_revoke(*args):
            seen["n"] += 1
            if seen["n"] == 2:
                await db.execute("UPDATE policy_exceptions SET revoked_at=now() WHERE revoked_at IS NULL")
            return await real_used(*args)
        with patch.object(volume, "used", used_then_revoke):
            result, sent = await call("emp-a")
        CHECKS.ok("3 revoked while the call runs: answer withheld", result["decision"] == "Block" and result["policy_id"] == "POL-E-17"
                  and result["result"] is None and result["upstream_executed"] and sent == 1)
        CHECKS.ok("3 withheld call carries no exception id", await exception_id("emp-a") is None)

        third = await grant()
        newer = await grant(limit=400)
        live = await db.fetch_all("SELECT id FROM policy_exceptions WHERE user_token='emp-a' AND server_id='docs-int' AND tool='search' "
                                  "AND revoked_at IS NULL AND ends_at>now()")
        CHECKS.ok("a new grant replaces the live one", [str(r["id"]) for r in live] == [newer["id"]] and third["id"] != newer["id"])

        with patch.object(exceptions, "live", AsyncMock(side_effect=RuntimeError("table down"))):
            result, sent = await call("emp-a")
            CHECKS.ok("unreadable exceptions: reviewed limit stays, call is judged, nothing else stops", result["policy_id"] == "POL-E-17" and sent == 0)
            result, sent = await call("emp-b", "docs-int2", "search2")
            CHECKS.ok("unreadable exceptions: unrelated person still flows", result["decision"] == "Allow" and sent == 1)

        from app.main import PolicyExceptionRequest, policy_exception_grant
        from fastapi import HTTPException
        for other in ("P-RATE-001", "POL-E-16"):
            detail = None
            try:
                await policy_exception_grant(PolicyExceptionRequest(
                    policy_id=other, user_id="emp-a", server_id="docs-int", tool="search", terms={"window_document_limit": 1},
                    minutes=10, reason=REASON, approver_role="data_owner"), admin)
            except HTTPException as exc:
                detail = (exc.status_code, exc.detail)
            CHECKS.ok(f"6 policy number {other} is refused in Korean (422)", detail == (422, "시한부 예외는 POL-E-17에만 줄 수 있습니다."), got=detail)

        CHECKS.ok("6 reason too short", await refused(grant(reason="급해서")) == "ValueError")
        CHECKS.ok("6 30 days is not offered by default", await refused(grant(minutes=43200)) == "ValueError")
        CHECKS.ok("6 offered durations", exceptions.allowed_minutes() == [10, 60, 240, 1440, 10080])
        with patch.dict(os.environ, {"POLICY_EXCEPTION_MAX_DAYS": "30"}):
            CHECKS.ok("6 30 days opens by deployment setting", 43200 in exceptions.allowed_minutes()
                      and await refused(grant(minutes=43200)) is None)
        with patch.dict(os.environ, {"POLICY_EXCEPTION_MAX_DAYS": "90"}):
            CHECKS.ok("6 setting is capped at 30 days", max(exceptions.allowed_minutes()) == 43200)
        with patch.dict(os.environ, {"POLICY_EXCEPTION_MAX_DAYS": "1"}):
            CHECKS.ok("6 setting lowers the maximum", max(exceptions.allowed_minutes()) == 1440)
        CHECKS.ok("6 odd duration refused", await refused(grant(minutes=45)) == "ValueError")
        CHECKS.ok("6 limit over the ceiling refused", await refused(grant(limit=2_000_000)) == "ValueError")
        CHECKS.ok("6 unknown tool refused", await refused(grant(tool="nope")) == "ValueError")
        CHECKS.ok("6 unknown person refused", await refused(grant(who="ghost")) == "ValueError")
        CHECKS.ok("6 unknown approver role refused", await refused(grant(role="friend")) == "ValueError")

        await add_principal("emp-c", "admin")
        own = {"principal": "emp-c", "user_id": "emp-c"}
        CHECKS.ok("6 an administrator cannot give one to themselves", await refused(grant(who="emp-c", actor=own)) == "NotIndependent")
        CHECKS.ok("6 the refusal is recorded", await db.fetch_one(
            "SELECT 1 AS n FROM approval_events WHERE kind='policy-exception' AND outcome='refused' AND actor='emp-c'"))
        with patch.dict(os.environ, {"ROOT_SOLO_APPROVAL": "1"}):
            done = await grant(who="root", actor={"principal": "root", "user_id": "root"})
            row = await db.fetch_one("SELECT solo_forced, approver_role FROM policy_exceptions WHERE id=%s", (done["id"],))
            CHECKS.ok("6 single-operator root: forced execution, kept apart", row["solo_forced"] is True and done["solo_forced"]
                      and await db.fetch_one("SELECT 1 AS n FROM approval_events WHERE kind='policy-exception' AND outcome='forced' AND actor='root'"))
        independent = await grant(who="emp-b", actor={"principal": "adm-2", "user_id": "adm-2"}, role="security_admin")
        CHECKS.ok("independent grant is not marked forced", independent["solo_forced"] is False)

        active = await exceptions.listing("active")
        ended = await exceptions.listing("ended")
        CHECKS.ok("listing separates active and ended and counts calls", active and ended
                  and all(r["revoked_at"] is None for r in active) and any(r["calls"] >= 1 for r in ended))

    CHECKS.ok("without any exception the reviewed terms stand", volume.terms(reviewed["search"]) == (100, 10))
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
