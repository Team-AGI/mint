"""Registration continuity, authorization and concurrent replacement in an isolated database."""
from __future__ import annotations

import asyncio
import secrets
from unittest.mock import patch

from app import db, endpoint_plane as plane, idp
from termination_lab_support import Checks, add_principal, apply_schema, isolated_disposal, run

CHECKS = Checks("managed registration")


async def enroll(owner, previous=None, host="office", mode="simple"):
    ticket = await plane.enrollment_token(owner)
    key = secrets.token_urlsafe(32)
    row = await plane.consume_enrollment(ticket["enrollment_token"], key, host, "employee", 1001,
                                         previous_key=previous, mode=mode)
    return row, key


async def fetch(endpoint):
    return await db.fetch_one("SELECT * FROM endpoint_agents WHERE endpoint_id=%s", (endpoint["endpoint_id"],))


async def scenarios():
    await apply_schema()
    for owner in ("employee-one", "employee-two"):
        await add_principal(owner)
    one = "employee-one"
    with isolated_disposal():
        original, key = await enroll(one)
        await db.execute("UPDATE endpoint_agents SET managed_state='active',activated_by='root',activated_at=now() WHERE endpoint_id=%s",
                         (original["endpoint_id"],))
        original = await fetch(original)
        other, _ = await enroll("employee-two")
        CHECKS.ok("a conflicting registration never retires another employee",
                  other["managed_state"] == "pending" and other["detail"].get("registration_conflict")
                  and await fetch(original) == original)
        pending, _ = await enroll(one)
        CHECKS.ok("inventory match is insufficient without the installed credential",
                  pending["managed_state"] == "pending" and await fetch(original) == original)
        events = await db.fetch_all("SELECT detail FROM endpoint_managed_events WHERE kind='registration-conflict'")
        CHECKS.ok("registration audit contains neither secrets nor other owners", len(events) == 2 and
                  all(set(row["detail"]) == {"owner_mismatch"} for row in events))
        results = await asyncio.gather(enroll(one, key), enroll(one, key), return_exceptions=True)
        for item in results:
            if isinstance(item, Exception) and not isinstance(item, PermissionError):
                raise item
        CHECKS.ok("concurrent replacements have a single winner",
                  sum(isinstance(result, PermissionError) for result in results) == 1)
        replacement, next_key = next(r for r in results if isinstance(r, tuple))
        old = await fetch(original)
        CHECKS.ok("verified reinstall preserves activation and records the replacement",
                  replacement["managed_state"] == "active" and old["status"] == "revoked"
                  and old["detail"]["superseded_by"] == replacement["endpoint_id"]
                  and replacement["detail"]["inherited_from"] == original["endpoint_id"])
        CHECKS.ok("other registrations on the same host remain unchanged",
                  await fetch(other) == other and await fetch(pending) == pending)
        await db.execute("UPDATE endpoint_agents SET managed_state='quarantined' WHERE endpoint_id=%s",
                         (replacement["endpoint_id"],))
        held, _ = await enroll(one, next_key)
        CHECKS.ok("a held device cannot inherit activation", held["managed_state"] == "pending"
                  and held["detail"]["held_from"] == replacement["endpoint_id"])
        device, secret = await enroll(one, host="rollback")
        with patch.object(idp, "revoke_device_tokens_in", side_effect=RuntimeError("interrupted")):
            try:
                await enroll(one, secret, host="rollback")
            except RuntimeError as exc:
                assert str(exc) == "interrupted"
            else:
                raise AssertionError("expected rollback")
        rows = await db.fetch_all("SELECT endpoint_id FROM endpoint_agents WHERE hostname='rollback'")
        stop = await db.fetch_one("SELECT 1 FROM local_run_stops WHERE device_id=%s", (device["endpoint_id"],))
        CHECKS.ok("failed replacement leaves the earlier row intact",
                  await fetch(device) == device and len(rows) == 1 and not stop)
        renamed, _ = await enroll(one, secret, host="renamed")
        CHECKS.ok("verified reinstall after rename replaces its own row",
                  renamed["detail"]["replaces"] == device["endpoint_id"] and (await fetch(device))["status"] == "revoked")
        busy, busy_key = await enroll(one, host="busy")
        await db.execute(
            """INSERT INTO local_jobs(id,device_id,server_id,manifest_sha256,manifest,signature,method,deadline,
                                      state,started_at,policy_version,control_sha256,device_epoch)
               VALUES (gen_random_uuid(),%s,'fixture','hash','{}','fixture','tools/call',now()+interval '1 minute',
                       'claimed',now(),local_execution_policy_version(),'control','epoch')""", (busy["endpoint_id"],))
        ticket = (await plane.enrollment_token(one))["enrollment_token"]
        async def replace_busy():
            return await plane.consume_enrollment(ticket, secrets.token_urlsafe(32), "busy", "employee", 1001,
                                                  mode="simple", previous_key=busy_key)
        waiting = asyncio.create_task(replace_busy())
        for _ in range(30):
            if await db.fetch_one("SELECT 1 FROM local_jobs WHERE device_id=%s AND stop_requested", (busy["endpoint_id"],)):
                break
            await asyncio.sleep(.05)
        await asyncio.wait_for(db.execute("UPDATE endpoint_agents SET heartbeat_at=now() WHERE endpoint_id=%s",
                                          (busy["endpoint_id"],)), timeout=1)
        try:
            await waiting
        except plane.DeviceBusy:
            CHECKS.ok("timeout preserves heartbeat, registration, ticket and future admission",
                      (await fetch(busy))["status"] == "active" and not await db.fetch_one(
                          "SELECT 1 FROM local_run_stops WHERE device_id=%s", (busy["endpoint_id"],)))
        else:
            raise AssertionError("replacement should wait for the stop receipt")
        await db.execute("UPDATE local_jobs SET stopped_at=now() WHERE device_id=%s", (busy["endpoint_id"],))
        CHECKS.ok("retry after receipt succeeds", bool((await replace_busy())["endpoint_id"]))
    return CHECKS.finish()


if __name__ == "__main__":
    run(scenarios)
