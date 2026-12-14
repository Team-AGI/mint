"""An approval scoped to departments: the server serves the departments' active members, follows joiners,
leavers and suspensions, and refuses a name that is not an active organisation unit."""
from __future__ import annotations

import asyncio
import uuid
from unittest.mock import AsyncMock, patch

from app import core, db, org_units, registry
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("부서 단위 사용 대상")


async def person(token: str, department: str) -> None:
    await db.execute(
        """INSERT INTO principals(token,user_id,email,display_name,role,department,password_hash,managed_required)
           VALUES (%s,%s,%s,%s,'employee',%s,'x',false) ON CONFLICT (token) DO UPDATE SET department=EXCLUDED.department, status='active'""",
        (token, token, f"{token}@example.test", token, department))


async def main() -> int:
    await apply_schema()
    tag = uuid.uuid4().hex[:6]
    sales, ops = f"영업-{tag}", f"운영-{tag}"
    for token, dept in ((f"a-{tag}", sales), (f"b-{tag}", sales), (f"c-{tag}", ops)):
        await person(token, dept)
    await org_units.migrate_departments()  # earlier installs: free-text departments become units
    intake = uuid.uuid4()
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose, status)
           VALUES (%s,%s,'dept','https://example.test/dept','stdio','부서 시험','APPROVED')""", (intake, f"a-{tag}"))
    sid = f"dept-{tag}"
    doc = registry.runtime()
    doc.setdefault("servers", {})[sid] = {"intake_id": str(intake), "tools": {"read": "r"}, "allowed_principals": [f"a-{tag}"]}
    doc.setdefault("history", [])
    registry.save_runtime(doc)
    with patch.object(registry, "sync", AsyncMock()):
        out = await core.update_server_audience(sid, "departments", [], "lab-admin", [sales])
        spec = registry.runtime()["servers"][sid]
        CHECKS.ok("부서의 활성 직원이 사용 대상", sorted(spec["allowed_principals"]) == [f"a-{tag}", f"b-{tag}"]
                  and spec["allowed_departments"] == [sales], out=out)
        CHECKS.ok("다른 부서 직원은 대상 아님", not registry.permits(spec["allowed_principals"], f"c-{tag}"))
        await person(f"d-{tag}", sales)
        await org_units.migrate_departments()
        await db.execute("UPDATE principals SET status='disabled' WHERE token=%s", (f"b-{tag}",))
        changed = await core.refresh_department_audiences()
        spec = registry.runtime()["servers"][sid]
        CHECKS.ok("새로 들어온 직원은 포함, 정지된 직원은 제외", sid in changed
                  and sorted(spec["allowed_principals"]) == [f"a-{tag}", f"d-{tag}"], principals=spec["allowed_principals"])
        try:
            await core.update_server_audience(sid, "departments", [], "lab-admin", [f"없는부서-{tag}"])
            CHECKS.ok("없는 조직은 거부", False)
        except ValueError:
            CHECKS.ok("없는 조직은 거부", True)
        await core.update_server_audience(sid, "all", [], "lab-admin")
        spec = registry.runtime()["servers"][sid]
        CHECKS.ok("전체 직원으로 바꾸면 부서 지정이 지워짐", spec["allowed_principals"] == ["*"] and "allowed_departments" not in spec
                  and "allowed_org_ids" not in spec)
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
