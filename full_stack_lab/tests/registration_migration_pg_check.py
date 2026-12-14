"""The old new-PC restriction is released exactly once by a signed-in administrator."""
import asyncio
from unittest.mock import patch

import httpx

from app import agent_contract, agent_service, db, main, review
from registration_pg_check import enroll, fetch
from termination_lab_support import Checks, add_principal, apply_schema, isolated_disposal, run, signing_keys

CHECKS = Checks("current account registration migration")
ALLOW = "/api/endpoint/registration/allow-current-account"


async def settings():
    return await db.fetch_one("SELECT * FROM endpoint_settings WHERE id=1")


async def events():
    return await review.events_for("settings", "endpoint-registration")


async def headers(actor, client_id="console"):
    token, claims = agent_contract.issue_token({"user_id": actor}, client_id=client_id)
    if client_id == "console":
        await db.execute("INSERT INTO console_sessions(jti,user_id,expires_at) VALUES (%s,%s,%s)",
                         (claims["jti"], actor, claims["exp"]))
    return {"authorization": "Bearer " + token}


async def scenarios():
    await apply_schema()
    await add_principal("staff")
    await add_principal("migration-admin", role="admin")
    await add_principal("manager", role="admin")
    signing_keys()
    with isolated_disposal():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="https://test") as client:
            async def release(actor="migration-admin"):
                return await client.post(ALLOW, headers=await headers(actor))

            async def restricted():
                result = await client.get("/api/endpoint/inventory", headers=await headers("migration-admin"))
                result.raise_for_status()
                return result.json()["registration_restricted"]

            initial = await settings()
            CHECKS.ok("new deployment has no action", not await restricted())
            CHECKS.ok("existing permission is unchanged", not (await release()).json()["changed"]
                      and initial == await settings() and not await events())
            existing, _ = await enroll("staff")
            before = await fetch(existing)
            await db.execute("UPDATE endpoint_settings SET simple_allowed=false WHERE id=1")
            await apply_schema()
            prior = await settings()
            CHECKS.ok("legacy restriction survives upgrade", await restricted())
            CHECKS.ok("anonymous and staff clients denied", (await client.post(ALLOW)).status_code == 401
                      and (await release("staff")).status_code == 403 and await settings() == prior)
            CHECKS.ok("MCP credentials cannot change registration policy",
                      (await client.post(ALLOW, headers=await headers("manager", "harness"))).status_code == 403)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=agent_service.app),
                                         base_url="https://test") as console:
                path = ALLOW.replace("/api/", "/gw/")
                denied = await console.post(path, headers=await headers("staff"))
                CHECKS.ok("console proxy rejects employees", denied.status_code == 403)
            try:
                await enroll("staff", host="another")
            except PermissionError:
                CHECKS.ok("new enrollment remains restricted", True)
            else:
                raise AssertionError("new enrollment accepted too soon")

            with patch.object(review, "record_event", side_effect=RuntimeError("fixture audit failure")):
                try:
                    await release()
                except RuntimeError as exc:
                    assert str(exc) == "fixture audit failure"
                else:
                    raise AssertionError("audit failure ignored")
            CHECKS.ok("audit failure rolls back the setting", await settings() == prior and not await events())

            results = await asyncio.gather(release(), release("manager"))
            CHECKS.ok("two administrators release once", all(r.status_code == 200 for r in results)
                      and sum(r.json()["changed"] for r in results) == 1)
            updated = await settings()
            actor = ("migration-admin", "manager")[int(results[1].json()["changed"])]
            audit = await events()
            CHECKS.ok("actor and timestamp match the audit entry", len(audit) == 1
                      and audit[0]["actor"] == updated["updated_by"] == actor
                      and audit[0]["created_at"] == updated["updated_at"])
            CHECKS.ok("audit contains both values", audit[0]["scope"] ==
                      {"from": {"simple_allowed": False}, "to": {"simple_allowed": True}})
            CHECKS.ok("retry is idempotent", not (await release()).json()["changed"]
                      and await settings() == updated and audit == await events())
            CHECKS.ok("old device untouched", await fetch(existing) == before)
            new, _ = await enroll("staff", host="another")
            CHECKS.ok("new registration still waits for activation", new["managed_state"] == "pending"
                      and not updated["auto_activate"])
            await apply_schema()
            CHECKS.ok("release persists across upgrades", not await restricted())
    return CHECKS.finish()


if __name__ == "__main__":
    run(scenarios)
