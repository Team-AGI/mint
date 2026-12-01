"""Which PC observes a source intake's tools before it is registered (QA-DEMO-001).

An employee's request is observed on their own active managed PC and on no one else's. An administrator who
applies without a PC (root) has it observed on an active employee PC; with no active PC at all the reason says so.
Runs under run_local_suite.py --pg.
"""
from __future__ import annotations

import uuid

from app import db, local_jobs
from termination_lab_support import Checks, add_principal, apply_schema, run

CHECKS = Checks("local observer device")


async def intake(token: str) -> str:
    row = await db.fetch_one(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose)
           VALUES (%s,%s,'observer-check','https://github.com/example/server','stdio','관찰 PC 선택 확인') RETURNING id""",
        (uuid.uuid4(), token))
    return str(row["id"])


async def pc(endpoint_id: str, owner: str) -> None:
    await db.execute(
        """INSERT INTO endpoint_agents(endpoint_id, hostname, platform, agent_version, status, managed_state, owner_token,
                                       local_uid, heartbeat_at)
           VALUES (%s,%s,'linux','test','active','active',%s,1000,now())""", (endpoint_id, endpoint_id, owner))


async def refused(token: str, needle: str) -> bool:
    try:
        await local_jobs.applicant_device(token, await intake(token))
    except ValueError as exc:
        return needle in str(exc)
    return False


async def main() -> int:
    await apply_schema()
    for token, role in (("observer-root", "admin"), ("observer-emp-a", "employee"), ("observer-emp-b", "employee")):
        await add_principal(token, role=role)
    CHECKS.ok("with no PC at all an administrator's request names that", await refused("observer-root", "한 대도 없어"))
    await pc("managed-observer-a", "observer-emp-a")
    CHECKS.ok("an employee's request is observed on their own PC",
              await local_jobs.applicant_device("observer-emp-a", await intake("observer-emp-a")) == "managed-observer-a")
    CHECKS.ok("an employee without a PC is not observed on another employee's PC",
              await refused("observer-emp-b", "신청자의 활성 관리형 PC가 없어"))
    root_intake = await intake("observer-root")
    CHECKS.ok("an administrator without a PC is observed on an active employee PC",
              await local_jobs.applicant_device("observer-root", root_intake) == "managed-observer-a")
    CHECKS.ok("the bound PC is kept for the administrator's request",
              await local_jobs.applicant_device("observer-root", root_intake) == "managed-observer-a")
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
