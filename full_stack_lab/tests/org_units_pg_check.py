"""Organisation units against PostgreSQL: free-text departments become units once, a server approved for units
follows each person's current unit at the final dispatch check (before any registry refresh), and an organisation
stop is separate from a person's own stop."""
from __future__ import annotations

import asyncio
import uuid
from unittest.mock import AsyncMock, patch

from app import core, db, dispatch, local_jobs, org_suspend, org_units, registry, user_suspend
from termination_lab_support import Checks, add_principal, add_server, apply_schema, reservation, run

CHECKS = Checks("조직 단위 사용 대상·이용 중지")


async def dispatch_result(token: str, server: str, tool: str) -> str | None:
    request_id = str(uuid.uuid4())
    await reservation(request_id, token, server, tool)
    result = await dispatch.record(request_id, "r")
    await db.execute("UPDATE call_reservations SET released_at=now() WHERE request_id=%s", (request_id,))
    return result


async def main() -> int:
    await apply_schema()
    tag = uuid.uuid4().hex[:6]
    sales, ops = f"영업-{tag}", f"운영-{tag}"
    a, b, c = f"a-{tag}", f"b-{tag}", f"c-{tag}"
    for token, dept in ((a, sales), (b, sales), (c, ops)):
        await add_principal(token, department=dept)

    # 1. Departments become units, once.
    first = await org_units.migrate_departments()
    again = await org_units.migrate_departments()
    units = {u["name"]: u for u in await org_units.units()}
    CHECKS.ok("부서 이름이 조직으로 이관", sales in units and ops in units)
    CHECKS.ok("이관은 한 번만", first >= 2 and again == 0, first=first, again=again)
    rows = await db.fetch_all("SELECT token, org_unit_id::text AS org FROM principals WHERE token = ANY(%s)", ([a, b, c],))
    org_of = {r["token"]: r["org"] for r in rows}
    sales_id, ops_id = str(units[sales]["id"]), str(units[ops]["id"])
    CHECKS.ok("계정이 자기 조직에 소속", org_of == {a: sales_id, b: sales_id, c: ops_id}, org_of=org_of)

    # 2. Names: duplicates refused, a rename follows into account text.
    try:
        await org_units.create(sales.upper() if sales.upper() != sales else sales, "lab-admin")
        CHECKS.ok("같은 이름 조직은 거부", False)
    except ValueError:
        CHECKS.ok("같은 이름 조직은 거부", True)
    renamed = f"영업본부-{tag}"
    await org_units.rename(sales_id, renamed, "lab-admin")
    dept = await db.fetch_one("SELECT department FROM principals WHERE token=%s", (a,))
    CHECKS.ok("이름 변경이 계정 표시에도 반영", dept["department"] == renamed)

    # 3. A server approved for a unit.
    server, tool = f"org-srv-{tag}", "read"
    await add_server(server)
    await db.execute(
        """INSERT INTO mcp_tools(server_id,name,action,enabled,approved_schema_hash,observed_schema_hash,
                  approved_description_hash,observed_description_hash)
           VALUES (%s,%s,'r',true,'s','s','d','d')""", (server, tool))
    await db.execute("INSERT INTO catalog_snapshots(server_id,catalog_hash,tool_count,exact_match) VALUES (%s,'lab',1,true)", (server,))
    intake = uuid.uuid4()
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose, status)
           VALUES (%s,%s,'org','https://example.test/org','stdio','조직 시험','APPROVED')""", (intake, a))
    doc = registry.runtime()
    doc.setdefault("servers", {})[server] = {"intake_id": str(intake), "tools": {tool: "r"}, "allowed_principals": [a]}
    doc.setdefault("history", [])
    registry.save_runtime(doc)
    with patch.object(registry, "sync", AsyncMock()):
        out = await core.update_server_audience(server, "departments", [], "lab-admin", None, [sales_id])
        spec = registry.runtime()["servers"][server]
        CHECKS.ok("조직 승인: 구성원이 사용 대상, 조직 ID 보관",
                  sorted(spec["allowed_principals"]) == sorted([a, b]) and spec["allowed_org_ids"] == [sales_id]
                  and spec["allowed_departments"] == [renamed], out=out)
        audience = await db.fetch_all("SELECT org_unit_id::text AS o FROM server_org_audiences WHERE server_id=%s", (server,))
        CHECKS.ok("DB 사본도 같은 조직", [r["o"] for r in audience] == [sales_id])
        CHECKS.ok("구성원 호출은 발송", await dispatch_result(a, server, tool) is None)
        CHECKS.ok("다른 조직은 발송 거부", await dispatch_result(c, server, tool) == "org-audience")

        # 4. A move is enforced at dispatch before the registry is refreshed.
        moved = await org_units.move([b], ops_id, "lab-admin")
        CHECKS.ok("조직 이동 기록", [m["token"] for m in moved["moved"]] == [b]
                  and moved["moved"][0]["from"] == sales_id and moved["moved"][0]["to"] == ops_id, moved=moved)
        stale = registry.runtime()["servers"][server]["allowed_principals"]
        CHECKS.ok("등록부 갱신 전에도 옛 조직 권한은 즉시 차단", b in stale and await dispatch_result(b, server, tool) == "org-audience")
        changed = await core.refresh_department_audiences()
        spec = registry.runtime()["servers"][server]
        CHECKS.ok("갱신 뒤 등록부 구성원도 따라감", server in changed and spec["allowed_principals"] == [a],
                  principals=spec["allowed_principals"])
        await add_principal(f"d-{tag}", department="")
        await org_units.move([f"d-{tag}"], sales_id, "lab-admin")
        await core.refresh_department_audiences()
        CHECKS.ok("새로 들어온 구성원도 사용", await dispatch_result(f"d-{tag}", server, tool) is None
                  and f"d-{tag}" in registry.runtime()["servers"][server]["allowed_principals"])

        # 5. An organisation stop, separate from a person's own stop.
        with patch("app.org_suspend.mcp_sessions.terminate", AsyncMock(return_value=0)) as ended:
            stop = await org_suspend.suspend(sales_id, server, "lab-admin", "조직 이용 중지 시험")
        CHECKS.ok("조직 중지: 구성원 호출 거부", await dispatch_result(a, server, tool) == "org-suspended", stop=stop)
        CHECKS.ok("조직 중지: 구성원 세션 종료 요청", ended.await_count == stop["members"] == 2)
        try:
            await org_suspend.suspend(sales_id, server, "lab-admin", "중복 시험")
            CHECKS.ok("같은 조직 중복 중지 거부", False)
        except ValueError:
            CHECKS.ok("같은 조직 중복 중지 거부", True)
        personal = await user_suspend.suspend(a, server, "lab-admin", "개인 중지 시험")
        await org_suspend.resume(stop["id"], "lab-admin", "조직 재개 시험")
        CHECKS.ok("조직 재개가 개인 중지를 풀지 않음", await dispatch_result(a, server, tool) == "user-suspended")
        CHECKS.ok("조직 재개 뒤 다른 구성원은 발송", await dispatch_result(f"d-{tag}", server, tool) is None)
        await user_suspend.resume(personal["id"], "lab-admin", "개인 재개 시험")
        CHECKS.ok("개인 재개 뒤 발송", await dispatch_result(a, server, tool) is None)
        many = await org_suspend.suspend_many(sales_id, [server, f"none-{tag}"], "lab-admin", "일괄 중지 시험")
        CHECKS.ok("일괄 중지: 항목별 보고", len(many["suspended"]) == 1 and len(many["skipped"]) == 1, many=many)
        listed = await org_suspend.listing(sales_id)
        CHECKS.ok("조직별 중지 목록", [s["server_id"] for s in listed] == [server])
        resumed = await org_suspend.resume_many(sales_id, None, "lab-admin", "일괄 재개 시험")
        CHECKS.ok("일괄 재개", len(resumed["resumed"]) == 1 and await dispatch_result(a, server, tool) is None)

        # 6. Local runs read the same columns; the statement runs against the real schema.
        async with db.transaction() as connection:
            row = await local_jobs.authorized(connection, {"endpoint_id": f"none-{tag}", "policy_hash": "x"}, server, "d", "tools/call")
        CHECKS.ok("로컬 실행 판정 SQL 실행", row is None)

        # 7. Retiring: refused while the unit has members or approvals.
        try:
            await org_units.retire(sales_id, "lab-admin")
            CHECKS.ok("구성원 있는 조직 폐지 거부", False)
        except ValueError:
            CHECKS.ok("구성원 있는 조직 폐지 거부", True)
        await core.update_server_audience(server, "all", [], "lab-admin")
        empty = await org_units.create(f"임시-{tag}", "lab-admin")
        await org_units.retire(str(empty["id"]), "lab-admin")
        CHECKS.ok("빈 조직 폐지", not any(str(u["id"]) == str(empty["id"]) for u in await org_units.units()))
        cleared = await db.fetch_one("SELECT count(*) AS n FROM server_org_audiences WHERE server_id=%s", (server,))
        CHECKS.ok("전체 직원으로 바꾸면 조직 지정 해제", cleared["n"] == 0
                  and "allowed_org_ids" not in registry.runtime()["servers"][server])

        # 8. Earlier approvals named departments only: the refresh maps names to units.
        doc = registry.runtime()
        doc["servers"][server].update(allowed_departments=[ops], allowed_principals=[c])
        doc["servers"][server].pop("allowed_org_ids", None)
        registry.save_runtime(doc)
        await core.refresh_department_audiences()
        spec = registry.runtime()["servers"][server]
        CHECKS.ok("옛 부서 이름 승인이 조직 ID로 이어짐", spec.get("allowed_org_ids") == [ops_id]
                  and sorted(spec["allowed_principals"]) == sorted([b, c]), spec=spec)
    events = await db.fetch_all(
        "SELECT kind FROM approval_events WHERE kind LIKE 'org-%%' OR kind='account-org' ORDER BY id")
    kinds = {e["kind"] for e in events}
    CHECKS.ok("조직 업무가 기록에 남음", {"org-unit-create", "org-unit-rename", "org-unit-retire", "account-org",
                                     "org-server-suspend", "org-server-resume"} <= kinds, kinds=sorted(kinds))
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
