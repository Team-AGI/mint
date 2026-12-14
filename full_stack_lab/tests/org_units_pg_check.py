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

        # 5b. Listings follow stops: the registry names who is stopped, and the database answers before it.
        with patch("app.org_suspend.mcp_sessions.terminate", AsyncMock(return_value=0)):
            stop2 = await org_suspend.suspend(sales_id, server, "lab-admin", "목록 반영 시험")
        CHECKS.ok("DB 기준 차단 서버: 조직 중지", server in await org_units.denied_servers(a))
        CHECKS.ok("DB 기준 차단 서버: 다른 조직 승인", server in await org_units.denied_servers(c))
        await core.refresh_department_audiences()
        CHECKS.ok("조직 중지가 등록부 목록에 반영", not registry.usable(server, a)
                  and a in registry.runtime()["servers"][server].get("withheld_principals", []))
        await org_suspend.resume(stop2["id"], "lab-admin", "목록 반영 재개")
        await core.refresh_department_audiences()
        CHECKS.ok("재개 뒤 목록에서 빠짐", registry.usable(server, a)
                  and "withheld_principals" not in registry.runtime()["servers"][server])

        # 5c. A move is not refused by running local work; work on the server lost ends, other work stays.
        if not await db.fetch_one("SELECT 1 FROM policy_versions WHERE status='ACTIVE'"):
            await db.execute("INSERT INTO policy_versions(id,source_path,source_sha256,status) VALUES ('org-lab','lab','lab','ACTIVE')")

        async def job(token, server_id, state="claimed", started=True):
            return (await db.fetch_one(
                """INSERT INTO local_jobs(id,device_id,server_id,user_token,manifest_sha256,manifest,signature,method,deadline,
                                          state,started_at,policy_version,control_sha256,device_epoch)
                   VALUES (gen_random_uuid(),'pc',%s,%s,'hash','{}','lab','tools/call',now()+interval '1 minute',
                           %s,CASE WHEN %s THEN now() END,local_execution_policy_version(),'control','epoch') RETURNING id""",
                (server_id, token, state, started)))["id"]
        other = f"org-other-{tag}"
        await add_server(other)
        lost, kept, waiting = await job(f"d-{tag}", server), await job(f"d-{tag}", other), await job(f"d-{tag}", server, "queued", False)
        try:
            await org_units.move([f"d-{tag}"], ops_id, "lab-admin")
            CHECKS.ok("실행 중 로컬 작업이 있어도 이동", True)
        except Exception as exc:  # the earlier trigger refused it
            CHECKS.ok("실행 중 로컬 작업이 있어도 이동", False, error=str(exc)[:200])
        jobs = {r["id"]: r for r in await db.fetch_all("SELECT id, state, stop_requested FROM local_jobs WHERE id = ANY(%s)",
                                                       ([lost, kept, waiting],))}
        CHECKS.ok("잃은 서버의 실행 작업만 중지 요청, 대기 작업은 만료",
                  jobs[lost]["stop_requested"] and not jobs[kept]["stop_requested"] and jobs[waiting]["state"] == "expired",
                  jobs={str(k): dict(v) for k, v in jobs.items()})
        await db.execute("UPDATE local_jobs SET stopped_at=now(), state='expired' WHERE id = ANY(%s)", ([lost, kept, waiting],))

        # 5d. What a move ends is recorded with it and taken back when processed, by the permissions then
        # (an approval obtained before the move).
        await db.execute(
            """INSERT INTO approvals(id,request_fingerprint,request_payload,status,requested_by,expires_at,created_at)
               VALUES (gen_random_uuid(),'f',%s::jsonb,'APPROVED',%s,now()+interval '10 minutes',now()-interval '1 hour')""",
            (f'{{"server_id": "{server}"}}', f"d-{tag}"))
        pending = await db.fetch_one("SELECT count(*) AS n FROM org_revocations WHERE token=%s AND done_at IS NULL", (f"d-{tag}",))
        with patch("app.mcp_sessions.terminate", AsyncMock(return_value=0)):
            done = await core.process_org_revocations()
        mine = [d for d in done if d["token"] == f"d-{tag}"]
        CHECKS.ok("이동 회수 작업이 DB에 남고 처리됨", pending["n"] >= 1 and mine and any(server in d["servers"] for d in mine), done=mine)
        await org_units.move([f"d-{tag}"], sales_id, "lab-admin")
        await db.execute(
            """INSERT INTO approvals(id,request_fingerprint,request_payload,status,requested_by,expires_at)
               VALUES (gen_random_uuid(),'f',%s::jsonb,'APPROVED',%s,now()+interval '10 minutes')""",
            (f'{{"server_id": "{server}"}}', f"d-{tag}"))
        with patch("app.mcp_sessions.terminate", AsyncMock(return_value=0)):
            back = [d for d in await core.process_org_revocations() if d["token"] == f"d-{tag}"]
        CHECKS.ok("되돌아온 이동은 다시 얻은 권한을 회수하지 않음", back and all(server not in d["servers"] for d in back), back=back)
        again = await core.process_org_revocations()
        CHECKS.ok("처리한 회수 작업은 다시 처리하지 않음", not [d for d in again if d["token"] == f"d-{tag}"])
        # Another member's local work survives a colleague's move (the control hash no longer carries the people).
        before_hash = local_jobs.control_generation(server)
        await org_units.move([b], sales_id, "lab-admin")
        await core.refresh_department_audiences()
        CHECKS.ok("동료 이동이 서버 실행 통제 해시를 바꾸지 않음", local_jobs.control_generation(server) == before_hash)
        await org_units.move([b], ops_id, "lab-admin")
        await core.refresh_department_audiences()
        await core.refresh_department_audiences()

        # 5e. A rename that policy rules depend on is refused.
        await db.execute(
            """UPDATE policy_editor_state SET active=%s::jsonb""",
            ('{"mode": "overlay", "rules": [{"name": "영업 차단", "when": [{"field": "principal.department", "value": "%s"}], "action": "Block"}]}' % renamed,))
        try:
            await org_units.rename(sales_id, f"영업2-{tag}", "lab-admin")
            CHECKS.ok("정책이 쓰는 이름은 변경 거부", False)
        except ValueError as exc:
            CHECKS.ok("정책이 쓰는 이름은 변경 거부", "영업 차단" in str(exc))
        await db.execute("UPDATE policy_editor_state SET active=NULL")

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
