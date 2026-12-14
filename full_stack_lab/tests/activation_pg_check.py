"""A device report measures compliance, independently of registration authority."""
import os
from unittest.mock import patch

from app import db, endpoint_plane as plane
from registration_pg_check import enroll, fetch
from termination_lab_support import Checks, add_principal, apply_schema, isolated_disposal, run

CHECKS = Checks("registration authority")


async def scenarios():
    await apply_schema()
    owner = "activation-user"
    await add_principal(owner)
    CHECKS.ok("fresh deployment allows standard installation", not await plane.previous_registration_restriction())
    with isolated_disposal(), patch.dict(os.environ, IDP_ISSUER="https://127.0.0.1"):
        first, key = await enroll(owner)
        await db.execute("UPDATE endpoint_settings SET auto_activate=true WHERE id=1")
        policy = await plane.managed_policy(first)
        report = await plane.heartbeat(first, policy["policy_hash"], policy["configuration_hashes"],
                                       {k: True for k in plane.managed_checks(first)})
        first = await fetch(first)
        CHECKS.ok("legacy setting cannot turn a compliance report into activation",
                  report["compliant"] and report["state"] == "pending" and not first["activated_by"])
        claims = {"device_id": first["endpoint_id"], "device_epoch": first["device_epoch"], "scope": "mcp"}
        principal = {"token": owner, "managed_required": True}
        CHECKS.ok("pending device not authorized", bool(await plane.managed_failure(principal, claims, mint=True)))
        await plane.activate_managed(first["endpoint_id"], "root", policy["policy_hash"], "inventory confirmed")
        CHECKS.ok("approved device can receive authorization", await plane.managed_failure(principal, claims, mint=True) is None)
        await apply_schema()
        first = await fetch(first)
        CHECKS.ok("upgrade preserves active devices but migrates insecure default",
                  first["managed_state"] == "active" and not (await db.fetch_one(
                      "SELECT auto_activate FROM endpoint_settings WHERE id=1"))["auto_activate"])
        await db.execute("UPDATE endpoint_settings SET simple_allowed=false WHERE id=1")
        await apply_schema()
        CHECKS.ok("upgrade keeps prior registration restriction", await plane.previous_registration_restriction())
        try:
            await enroll(owner, host="new-machine")
        except PermissionError:
            CHECKS.ok("new simple registrations follow server settings", True)
        else:
            raise AssertionError("organization mode ignored")
        current, current_key = await enroll(owner, key)
        CHECKS.ok("a verified same-mode update keeps working", current["managed_state"] == "active")
        CHECKS.ok("routine verified update creates no operational alert",
                  not await db.fetch_one("SELECT 1 FROM ops_alerts WHERE origin_id=%s", (current["endpoint_id"],)))
        renamed, _ = await enroll(owner, current_key, host="office-renamed")
        CHECKS.ok("renamed device generates a replacement alert", bool(await db.fetch_one(
            "SELECT 1 FROM ops_alerts WHERE origin_id=%s AND kind='endpoint-replaced'", (renamed["endpoint_id"],))))
        for mode in ("simple", "isolated"):
            try:
                await enroll(owner, host="new-machine", mode=mode)
            except PermissionError:
                CHECKS.ok(f"restriction prevents alternate enrollment via {mode}", True)
            else:
                raise AssertionError(mode)
        await db.execute("UPDATE endpoint_settings SET simple_allowed=true WHERE id=1")
        legacy, legacy_key = await enroll(owner, host="legacy")
        await db.execute("UPDATE endpoint_agents SET detail=detail - 'mode' WHERE endpoint_id=%s",
                         (legacy["endpoint_id"],))
        await db.execute("UPDATE endpoint_settings SET simple_allowed=false WHERE id=1")
        renewed, _ = await enroll(owner, legacy_key, host="legacy", mode="isolated")
        CHECKS.ok("authenticated legacy renewal keeps previous checks",
                  plane.managed_mode(await fetch(renewed)) == "isolated" and renewed["managed_state"] == "pending")
        await db.execute("UPDATE endpoint_settings SET simple_allowed=true WHERE id=1")
        await enroll(owner, host="new-machine")
        await add_principal("other-employee")
        await enroll("other-employee", host="new-machine")
        alerts = await db.fetch_all("SELECT kind,evidence FROM ops_alerts WHERE origin='endpoint'")
        CHECKS.ok("registration, additional device, replacement and owner conflict visible",
                  {a["kind"] for a in alerts} == {"endpoint-registration", "endpoint-registration-conflict", "endpoint-replaced"}
                  and any(a["evidence"]["owner_mismatch"] for a in alerts)
                  and any(a["evidence"]["additional_device"] for a in alerts))
        CHECKS.ok("fixture restored", not await plane.previous_registration_restriction())
    return CHECKS.finish()


if __name__ == "__main__":
    run(scenarios)
