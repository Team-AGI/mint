"""Organisation units through the console API: create, invite into a unit (root may invite an administrator), sign-up
approval into a unit, single and bulk moves with the gateway taking back what the old unit gave, and the removal of
the admin1~3 accounts earlier installs created and nobody used."""
from __future__ import annotations

import os
import uuid
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import httpx

from app import agent_service as console, core, db, main, registry
from termination_lab_support import Checks, add_principal, add_server, apply_schema, run

CHECKS = Checks("조직 단위 콘솔 API")
ROOT = {"principal": "root", "user_id": "root", "roles": ["admin"]}
ADMIN = {"principal": "adm-lee", "user_id": "lee", "roles": ["admin"]}


async def gateway(path, authorization, method="GET", body=None, timeout=15):
    assert path == "/api/org-units/membership-changed", path
    return await main.org_membership_changed(main.MembershipChanged(**body), ROOT)


async def legacy_admin(name: str) -> None:
    await db.execute(
        """INSERT INTO principals(token,user_id,email,display_name,role,password_hash,status)
           VALUES (%s,%s,%s,%s,'admin',crypt(%s,gen_salt('bf',4)),'active') ON CONFLICT (token) DO NOTHING""",
        (name, name, name, name, name))


async def main_check() -> int:
    await apply_schema()
    tag = uuid.uuid4().hex[:6]
    await add_principal("root", "admin")
    for name in ("admin1", "admin2", "admin3"):
        await legacy_admin(name)
    await db.execute("UPDATE principals SET status='disabled' WHERE token IN ('admin1','admin2')")  # as earlier installs left them
    await db.execute("UPDATE principals SET password_hash=crypt('changed-password', gen_salt('bf',4)) WHERE token='admin3'")
    await db.execute("""INSERT INTO approval_events(kind,outcome,target_kind,target_id,actor) VALUES ('lab','recorded','lab','x','admin2')""")
    with patch.object(console.idp, "revoke_principal_tokens", AsyncMock()) as revoked, patch.dict(os.environ, MCP_FIELD_MODE="1"):
        await console.bootstrap_field_accounts()
    status = {r["token"]: r["status"] for r in await db.fetch_all(
        "SELECT token, status FROM principals WHERE token = ANY(%s)", (["admin1", "admin2", "admin3"],))}
    CHECKS.ok("설치 때 중지된 채인 admin1만 삭제, 쓴 흔적·다시 켠 계정은 유지",
              status == {"admin1": "deleted", "admin2": "disabled", "admin3": "active"}, status=status)
    CHECKS.ok("삭제한 계정의 발급 토큰 회수", [c.args[0] for c in revoked.await_args_list] == ["admin1"])
    with patch.object(console.idp, "revoke_principal_tokens", AsyncMock()), patch.dict(os.environ, MCP_FIELD_MODE="1"):
        await console.bootstrap_field_accounts()
    again = await db.fetch_one("SELECT count(*) AS n FROM principals WHERE token='admin1' AND status <> 'deleted'")
    CHECKS.ok("다시 시작해도 admin1~3을 만들지 않음", again["n"] == 0)

    CHECKS.ok("콘솔이 조직 이용 제한 경로를 게이트웨이로 중계(관리자만)",
              all(p.startswith(console.GATEWAY_PROXY_PREFIXES) for p in ("org-suspensions", "org-suspensions/resume"))
              and not "org-suspensions".startswith(console.EMPLOYEE_PROXY_PREFIXES))
    identity = AsyncMock(return_value=ROOT)
    with patch.object(console, "current_identity", identity), patch.object(console, "gateway_proxy", gateway), \
            patch.object(registry, "sync", AsyncMock()), \
            patch("app.main.mcp_sessions.terminate", AsyncMock(return_value=1)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=console.app), base_url="http://lab") as client:
            async def call(method, path, body=None, status=200):
                response = await client.request(method, path, json=body)
                CHECKS.ok(f"{method} {path} → {status}", response.status_code == status, got=response.status_code, text=response.text[:300])
                return response.json() if response.content else {}

            sales = await call("POST", "/api/org-units", {"name": f"영업-{tag}"}, 201)
            ops = await call("POST", "/api/org-units", {"name": f"운영-{tag}"}, 201)
            await call("POST", "/api/org-units", {"name": f" 영업-{tag} "}, 409)
            listed = {u["id"] for u in (await call("GET", "/api/org-units"))["units"]}
            CHECKS.ok("조직 목록", {sales["id"], ops["id"]} <= listed)

            # Invitations carry the unit; only root invites an administrator.
            issued = await call("POST", "/api/account-invitations", {"usernames": [f"kim{tag}"], "org_unit_id": sales["id"]}, 201)
            row = await db.fetch_one("SELECT org_unit_id::text AS o, role, department FROM account_invitations WHERE username=%s", (f"kim{tag}",))
            CHECKS.ok("초대에 조직이 남음", row["o"] == sales["id"] and row["role"] == "employee" and row["department"] == f"영업-{tag}")
            await call("POST", "/api/account-invitations", {"usernames": [f"nobody{tag}"]}, 422)
            identity.return_value = ADMIN
            await call("POST", "/api/account-invitations", {"usernames": [f"park{tag}"], "role": "admin"}, 403)
            identity.return_value = ROOT
            admin_invite = await call("POST", "/api/account-invitations", {"usernames": [f"park{tag}"], "role": "admin"}, 201)

            def token_of(invitation):
                url = invitation["invitations"][0]["url"]
                query = parse_qs(urlparse(url).query) or parse_qs(urlparse(url).fragment.split("?", 1)[-1])
                return (query.get("invitation") or query.get("token") or query.get("invite"))[0]

            await call("POST", "/auth/signup", {"username": f"kim{tag}", "display_name": "김영업", "password": "password-123",
                                                "invitation_token": token_of(issued)})
            kim = await db.fetch_one("SELECT token, role, org_unit_id::text AS o FROM principals WHERE user_id=%s", (f"kim{tag}",))
            CHECKS.ok("초대 가입: 조직 소속 직원", kim["o"] == sales["id"] and kim["role"] == "employee")
            await call("POST", "/auth/signup", {"username": f"park{tag}", "display_name": "박관리", "password": "short-pw1",
                                                "invitation_token": token_of(admin_invite)}, 422)
            await call("POST", "/auth/signup", {"username": f"park{tag}", "display_name": "박관리", "password": "long-admin-password",
                                                "invitation_token": token_of(admin_invite)})
            park = await db.fetch_one("SELECT role, org_unit_id, managed_required FROM principals WHERE user_id=%s", (f"park{tag}",))
            CHECKS.ok("root 초대 관리자 가입", park["role"] == "admin" and park["org_unit_id"] is None and not park["managed_required"])

            # A sign-up request approved into a unit.
            request_id = uuid.uuid4()
            await db.execute("""INSERT INTO signup_requests(id,username,display_name,password_hash,status)
                                VALUES (%s,%s,'최운영',crypt('password-123',gen_salt('bf',4)),'pending')""", (request_id, f"choi{tag}"))
            await call("POST", f"/api/signup-requests/{request_id}/approve", {"org_unit_id": ops["id"]})
            choi = await db.fetch_one("SELECT token, org_unit_id::text AS o, department FROM principals WHERE user_id=%s", (f"choi{tag}",))
            CHECKS.ok("가입 승인: 고른 조직으로", choi["o"] == ops["id"] and choi["department"] == f"운영-{tag}")

            # A server approved for the sales unit; kim holds an approved call approval and a session on it.
            server = f"org-http-{tag}"
            await add_server(server)
            intake = uuid.uuid4()
            await db.execute(
                """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose, status)
                   VALUES (%s,%s,'org','https://example.test/org','stdio','조직 시험','APPROVED')""", (intake, kim["token"]))
            doc = registry.runtime()
            doc.setdefault("servers", {})[server] = {"intake_id": str(intake), "tools": {"read": "r"}, "allowed_principals": [kim["token"]]}
            doc.setdefault("history", [])
            registry.save_runtime(doc)
            await core.update_server_audience(server, "departments", [], "root", None, [sales["id"]])
            approval = uuid.uuid4()
            await db.execute(
                """INSERT INTO approvals(id,request_fingerprint,request_payload,status,requested_by,expires_at)
                   VALUES (%s,'f',%s::jsonb,'APPROVED',%s,now()+interval '10 minutes')""",
                (approval, f'{{"server_id": "{server}"}}', kim["token"]))
            visible = await call("GET", f"/api/org-units/{sales['id']}/servers")
            CHECKS.ok("조직 화면: 조직 지정 서버", any(s["server_id"] == server and s["basis"] == "org" for s in visible["servers"]))
            row = next(s for s in visible["servers"] if s["server_id"] == server)
            CHECKS.ok("조직 화면에 그 서버의 지정 조직 ID", row["org_ids"] == [sales["id"]] and row["people"] == 0)
            access = await call("GET", "/api/org-access")
            entry = next((s for s in access["servers"] if s["server_id"] == server), None)
            CHECKS.ok("MCP 사용 범위 표: 조직·서버·지정 조직",
                      {sales["id"], ops["id"]} <= {u["id"] for u in access["units"]}
                      and entry and entry["basis"] == "org" and entry["org_ids"] == [sales["id"]]
                      and isinstance(access["suspensions"], list), entry=entry)
            await core.update_server_audience(server, "departments", [], "root", None, [sales["id"], ops["id"]])
            widened = next(s for s in (await call("GET", "/api/org-access"))["servers"] if s["server_id"] == server)
            CHECKS.ok("두 조직 지정이 표에 반영", sorted(widened["org_ids"]) == sorted([sales["id"], ops["id"]]))
            await core.update_server_audience(server, "departments", [], "root", None, [sales["id"]])

            moved = await call("PUT", f"/api/accounts/kim{tag}/org-unit", {"org_unit_id": ops["id"]})
            revoked_rows = moved["propagation"].get("revoked") or []
            CHECKS.ok("이동: 옛 조직 권한 회수 보고", moved["moved"][0]["from"] == sales["id"] and revoked_rows
                      and revoked_rows[0]["servers"] == [server] and revoked_rows[0]["approvals"] == 1, moved=moved)
            gone = await db.fetch_one("SELECT status, revoked_at FROM approvals WHERE id=%s", (approval,))
            CHECKS.ok("쓰지 않은 호출 승인 회수", gone["revoked_at"] is not None)
            CHECKS.ok("등록부 구성원도 갱신", kim["token"] not in registry.runtime()["servers"][server]["allowed_principals"])

            bulk = await call("POST", f"/api/org-units/{sales['id']}/members", {"user_ids": [f"kim{tag}", f"choi{tag}"]})
            # A unit stop shows in the employee's list as stopped instead of the server just missing.
            await db.execute("INSERT INTO org_server_suspensions(org_unit_id, server_id, reason, suspended_by) VALUES (%s::uuid,%s,'시험','root')",
                             (sales["id"], server))
            identity.return_value = {"principal": kim["token"], "user_id": f"kim{tag}", "roles": ["employee"]}
            mine = await call("GET", "/api/approved-mcp")
            identity.return_value = ROOT
            CHECKS.ok("직원 목록에 조직 이용 중지로 표시", any(x["server_id"] == server and x["stop"] == "org" for x in mine.get("stopped", [])),
                      stopped=mine.get("stopped"))
            await db.execute("UPDATE org_server_suspensions SET resumed_at=now(), resumed_by='root' WHERE server_id=%s", (server,))
            CHECKS.ok("일괄 이동", sorted(m["user_id"] for m in bulk["moved"]) == sorted([f"kim{tag}", f"choi{tag}"]))
            await call("POST", f"/api/org-units/{sales['id']}/members", {"user_ids": ["root"]}, 409)
            await call("DELETE", f"/api/org-units/{sales['id']}", None, 409)
            accounts = {a["user_id"]: a for a in (await call("GET", "/api/accounts"))["accounts"]}
            CHECKS.ok("계정 목록에 조직", accounts[f"kim{tag}"]["org_unit_id"] == sales["id"])
            renamed = await call("PUT", f"/api/org-units/{ops['id']}", {"name": f"운영본부-{tag}"})
            CHECKS.ok("이름 변경", renamed["name"] == f"운영본부-{tag}")
            await call("DELETE", f"/api/org-units/{ops['id']}")
            CHECKS.ok("빈 조직 삭제", ops["id"] not in {u["id"] for u in (await call("GET", "/api/org-units"))["units"]})
    return CHECKS.finish()


if __name__ == "__main__":
    run(main_check)
