"""Revision handover: after an adoption, a PC that has not prepared the new revision keeps the replaced one.

Runs under run_local_suite.py --pg. The rules in local_jobs: the handover manifest is authorized only during its window
and only while the current approval stands; a PC is given the handover until it reports the current manifest prepared;
a report counts only for a manifest the server knows; a closed handover is not served.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from app import db, local_jobs
from termination_lab_support import Checks, add_principal, apply_schema, run

CHECKS = Checks("판 갱신 인계: 새 판을 준비하지 못한 PC는 직전 판")
SID, DEV, OWNER = "time-ho000001", "managed-ho-1", "emp-ho"
OLD, NEW = "a" * 64, "b" * 64


def local(digest: str, commit: str) -> dict:
    return {"manifest": {"server_id": SID, "source": {"commit": commit}}, "signature": "s", "manifest_sha256": digest,
            "observer_device": DEV}


async def fixtures() -> tuple[str, str]:
    await add_principal(OWNER)
    await db.execute(
        """INSERT INTO endpoint_agents(endpoint_id, hostname, platform, agent_version, status, managed_state, owner_token,
                                       local_uid, heartbeat_at)
           VALUES (%s,%s,'windows','test','active','active',%s,1001,now())""", (DEV, DEV, OWNER))
    await db.execute("INSERT INTO policy_versions(id, source_path, source_sha256, status) VALUES ('ho-p','lab','x','ACTIVE') ON CONFLICT DO NOTHING")
    await db.execute(
        """INSERT INTO mcp_servers(id, display_name, transport, endpoint, source_url, source_ref, supplier, status, status_reason,
                                   deployment, lifecycle)
           VALUES (%s,'Time','stdio',%s,'https://github.com/example/time','lab','github.com','READY','lab','local','OPERATING')""",
        (SID, local_jobs.PREFIX + SID))
    intakes = []
    for commit in ("1" * 40, "2" * 40):
        row = await db.fetch_one(
            """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose, status,
                                               intake_kind, commit_sha, local_observer_device)
               VALUES (%s,%s,'Time','https://github.com/example/time','stdio','시간','APPROVED','repository',%s,%s) RETURNING id""",
            (uuid.uuid4(), OWNER, commit, DEV))
        intakes.append(row["id"])
    await db.execute(
        """INSERT INTO local_approvals(server_id, intake_id, observer_device, manifest_sha256, signature_generation, expires_at, observed)
           VALUES (%s,%s,%s,%s,3,%s,true)""", (SID, intakes[0], DEV, OLD, datetime.now(UTC) + timedelta(days=60)))
    return str(intakes[0]), str(intakes[1])


async def allowed(device: dict, digest: str):
    async with db.transaction() as connection:
        return await local_jobs.authorized(connection, device, SID, digest, "tools/call")


async def main() -> int:
    await apply_schema()
    old_intake, new_intake = await fixtures()
    device = await db.fetch_one("SELECT * FROM endpoint_agents WHERE endpoint_id=%s", (DEV,))
    CHECKS.ok("채택 전: 운영 판 매니페스트가 승인됨", bool(await allowed(device, OLD)) and not await allowed(device, NEW))

    await local_jobs.open_handover(SID, local(OLD, "1" * 40))
    await db.execute("""UPDATE local_approvals SET intake_id=%s, manifest_sha256=%s, signature_generation=4,
                               policy_generation=policy_generation+1 WHERE server_id=%s""", (new_intake, NEW, SID))
    handed = await allowed(device, OLD)
    CHECKS.ok("채택 후: 새 판과 인계 중인 직전 판이 둘 다 승인됨(직전 판은 handover 표시)",
              bool(await allowed(device, NEW)) and bool(handed) and handed["handover"] and str(handed["intake_id"]) == old_intake)
    chosen = await local_jobs.handover_local(device, local(NEW, "2" * 40))
    CHECKS.ok("새 판 준비를 알리지 않은 PC의 호출에는 직전 판", chosen["manifest_sha256"] == OLD)
    CHECKS.ok("모르는 매니페스트의 준비 보고는 기록하지 않음", not await local_jobs.record_prepared(device, SID, "c" * 64))
    CHECKS.ok("새 판 준비 보고는 기록", await local_jobs.record_prepared(device, SID, NEW))
    chosen = await local_jobs.handover_local(device, local(NEW, "2" * 40))
    CHECKS.ok("준비를 알린 PC의 호출은 새 판", chosen["manifest_sha256"] == NEW)
    CHECKS.ok("준비를 알린 PC에 이미 내려간 직전 판 작업도 기간 안에는 승인됨", bool(await allowed(device, OLD)))

    await db.execute("UPDATE local_approvals SET revoked=true WHERE server_id=%s", (SID,))
    CHECKS.ok("현재 승인이 철회되면 인계 중인 직전 판도 승인되지 않음", not await allowed(device, OLD))
    await db.execute("UPDATE local_approvals SET revoked=false WHERE server_id=%s", (SID,))
    await db.execute("DELETE FROM local_prepared WHERE device_id=%s", (DEV,))
    await db.execute("UPDATE local_approval_handover SET until=clock_timestamp()-interval '1 second' WHERE server_id=%s", (SID,))
    CHECKS.ok("인계 기간이 지나면 직전 판은 승인되지 않고 새 판을 내림",
              not await allowed(device, OLD)
              and (await local_jobs.handover_local(device, local(NEW, "2" * 40)))["manifest_sha256"] == NEW)
    await local_jobs.open_handover(SID, local(OLD, "1" * 40))
    CHECKS.ok("현재 승인과 다른 직전 매니페스트로는 인계를 열지 않음",
              (await db.fetch_one("SELECT until < clock_timestamp() AS past FROM local_approval_handover WHERE server_id=%s", (SID,)))["past"])
    await local_jobs.close_handover(SID)
    CHECKS.ok("되돌리기가 인계를 닫으면 직전 판은 내려가지 않음",
              not await db.fetch_one("SELECT 1 FROM local_approval_handover WHERE server_id=%s", (SID,)))
    from unittest.mock import AsyncMock, patch
    with patch.object(local_jobs, "exchange", AsyncMock(return_value={})) as sent:
        await local_jobs.LocalClient(DEV, local(NEW, "2" * 40), 5, discovery=True)._send("tools/list", {})
        await local_jobs.LocalClient(DEV, local(NEW, "2" * 40), 5, discovery=False)._send("tools/call", {})
    CHECKS.ok("카탈로그 관찰은 인계를 쓰지 않고 현재 판, 도구 호출만 인계 대상(:443 실측 POL-O-09)",
              [c.kwargs["handover"] for c in sent.await_args_list] == [False, True])
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
