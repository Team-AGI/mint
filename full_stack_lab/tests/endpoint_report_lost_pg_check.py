"""D5: a PC whose kit stopped reporting raises one alert after repeated refusals and clears it when reporting resumes."""
from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import agent_contract, alert_delivery, audit, db, endpoint_plane, idp, main as gateway_main, ops_response
from psycopg.types.json import Jsonb
from termination_lab_support import Checks, add_principal, apply_schema, run, signing_keys

CHECKS = Checks("endpoint report lost alert")
OWNER = "d5-owner"


async def device(endpoint_id: str, heartbeat: str | None = None) -> None:
    await db.execute(
        """INSERT INTO endpoint_agents(endpoint_id,hostname,platform,agent_version,owner_token,status,managed_state,device_epoch)
           VALUES (%s,%s,'linux','1',%s,'active','active','e1') ON CONFLICT (endpoint_id) DO NOTHING""",
        (endpoint_id, endpoint_id, OWNER))
    await db.execute("UPDATE endpoint_agents SET heartbeat_at=now()-%s::interval WHERE endpoint_id=%s", (heartbeat or "1 hour", endpoint_id))


async def event(endpoint_id: str, minutes_ago: float, kind: str = "mcp-auth-denied", code: str | None = "report-expired") -> None:
    detail = {"reason": "x", **({"code": code} if code else {})}
    await db.execute(
        """INSERT INTO endpoint_managed_events(endpoint_id,owner_token,kind,detail,observed_at)
           VALUES (%s,%s,%s,%s,now()-make_interval(secs=>%s))""", (endpoint_id, OWNER, kind, Jsonb(detail), minutes_ago * 60))


async def alerts(endpoint_id: str) -> list[dict]:
    return await db.fetch_all(
        "SELECT * FROM ops_alerts WHERE kind='endpoint-report-lost' AND evidence->>'endpoint_id'=%s ORDER BY id", (endpoint_id,))


async def scenarios() -> None:
    key = secrets.token_urlsafe(32)
    await endpoint_plane.issue_device("d5-real", "d5-real", "linux", OWNER, ["enforcement"], "lab", key)
    await db.execute("UPDATE endpoint_agents SET managed_state='active',device_epoch='e1',heartbeat_at=now()-interval '10 minutes' WHERE endpoint_id='d5-real'")
    response = await idp.device_token(key)
    row = await db.fetch_one("SELECT * FROM endpoint_managed_events WHERE endpoint_id='d5-real' AND kind='token-denied'")
    CHECKS.ok("expired report: token refusal carries the code",
              response.status_code == 403 and row and row["detail"].get("code") == "report-expired", detail=row and row["detail"])
    await db.execute("UPDATE endpoint_agents SET managed_state='quarantined' WHERE endpoint_id='d5-real'")
    await idp.device_token(key)
    rows = await db.fetch_all("SELECT detail FROM endpoint_managed_events WHERE endpoint_id='d5-real' AND kind='token-denied' ORDER BY id")
    CHECKS.ok("quarantine refusal has no code", len(rows) == 2 and "code" not in rows[1]["detail"], rows=rows)
    await db.execute("UPDATE endpoint_agents SET managed_state='active',heartbeat_at=now() WHERE endpoint_id='d5-real'")
    failure = await endpoint_plane.managed_failure({"token": OWNER, "managed_required": True},
                                                   {"device_id": "d5-real", "device_epoch": "e1", "scope": "mcp"})
    CHECKS.ok("fresh report passes the report check", failure != endpoint_plane.REPORT_EXPIRED, failure=failure)

    await device("d5-a", "30 minutes")
    await event("d5-a", 2)
    await ops_response.endpoint_alerts()
    CHECKS.ok("one refusal: no alert", not await alerts("d5-a"))
    await event("d5-a", 1, "token-denied")
    await ops_response.endpoint_alerts()
    await ops_response.endpoint_alerts()
    found = await alerts("d5-a")
    CHECKS.ok("two refusals within five minutes: one alert, no duplicate", len(found) == 1 and found[0]["resolved_at"] is None, found=len(found))
    await event("d5-a", 0.5)
    await ops_response.endpoint_alerts()
    CHECKS.ok("further refusals fold into the open alert", len(await alerts("d5-a")) == 1)

    await db.execute("UPDATE endpoint_agents SET heartbeat_at=now() WHERE endpoint_id='d5-a'")
    await ops_response.endpoint_alerts()
    found = await alerts("d5-a")
    CHECKS.ok("resumed report resolves the alert", len(found) == 1 and found[0]["resolved_reason"] == "report-resumed", found=found)
    await ops_response.endpoint_alerts()
    CHECKS.ok("old events do not reopen it", len(await alerts("d5-a")) == 1)

    await db.execute("UPDATE ops_alerts SET resolved_at=now()-interval '10 minutes' WHERE kind='endpoint-report-lost'")
    await db.execute("UPDATE endpoint_agents SET heartbeat_at=now()-interval '1 minute' WHERE endpoint_id='d5-a'")
    await event("d5-a", 0.2)
    await event("d5-a", 0.1)
    await ops_response.endpoint_alerts()
    CHECKS.ok("a new stoppage raises a new alert", len(await alerts("d5-a")) == 2)

    await device("d5-b")
    await event("d5-b", 20)
    await event("d5-b", 1)
    await ops_response.endpoint_alerts()
    CHECKS.ok("refusals more than five minutes apart: no alert", not await alerts("d5-b"))

    await device("d5-c")
    await event("d5-c", 2, code=None)
    await event("d5-c", 1, "token-denied", code=None)
    await ops_response.endpoint_alerts()
    CHECKS.ok("inactive device or policy mismatch refusals are not this alert", not await alerts("d5-c"))

    for name in ("d5-d", "d5-e"):
        await device(name)
        await event(name, 2)
        await event(name, 1)
        await ops_response.endpoint_alerts()
    CHECKS.ok("both PCs have an open alert", len(await alerts("d5-d")) == 1 and len(await alerts("d5-e")) == 1)
    await endpoint_plane.revoke_device("d5-d", "lab-admin")
    one = (await alerts("d5-d"))[0]
    CHECKS.ok("deregistration resolves the alert immediately", one["resolved_reason"] == "decommissioned", alert=one["resolved_reason"])
    await db.execute("UPDATE endpoint_agents SET status='revoked' WHERE endpoint_id='d5-e'")
    await ops_response.endpoint_alerts()
    two = (await alerts("d5-e"))[0]
    CHECKS.ok("a retired PC's alert is resolved by the loop", two["resolved_reason"] == "decommissioned")
    await event("d5-d", 0.2)
    await event("d5-d", 0.1)
    await ops_response.endpoint_alerts()
    CHECKS.ok("no alert for a deregistered PC", len(await alerts("d5-d")) == 1)

    listed = (await audit.alerts(limit=50))["alerts"]
    mine = [a for a in listed if a["kind"] == "endpoint-report-lost"]
    CHECKS.ok("alert list carries the resolution", mine and all("resolved_at" in a for a in mine) and any(a["resolved_at"] for a in mine))
    CHECKS.ok("kind has a name and a procedure with the detection limit",
              "endpoint-report-lost" in alert_delivery.KINDS and "3분" in alert_delivery.KINDS["endpoint-report-lost"][2])
    print(json.dumps({"alerts": len(mine)}), flush=True)


async def expired_token_requests() -> None:
    def token(device: str, key=None, age_seconds: int = 400) -> str:
        now = datetime.now(UTC)
        claims = {"sub": OWNER, "iss": agent_contract.ISSUER, "aud": agent_contract.AUDIENCE, "client_id": device,
                  "iat": now - timedelta(seconds=age_seconds + 300), "nbf": now - timedelta(seconds=age_seconds + 300),
                  "exp": now - timedelta(seconds=age_seconds), "jti": str(uuid4()), "scope": "mcp", "device_id": device,
                  "device_epoch": "e1"}
        return jwt.encode(claims, key or agent_contract.private_key(), algorithm=agent_contract.ALGORITHM)

    async def call(bearer: str) -> int:
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        async def inner(scope, receive, send):
            raise AssertionError("inner app must not run")
        await gateway_main.RequireBearer(inner)({"type": "http", "path": "/mcp/lab/", "headers": [(b"authorization", f"Bearer {bearer}".encode())]}, receive, send)
        return sent[0]["status"]

    async def denied(device: str) -> list[dict]:
        return await db.fetch_all(
            "SELECT * FROM endpoint_managed_events WHERE endpoint_id=%s AND kind='mcp-auth-denied' ORDER BY id", (device,))

    await device("d5-x", "10 minutes")
    good = token("d5-x")
    status = await call(good)
    rows = await denied("d5-x")
    CHECKS.ok("expired token, stale report: still 401, one event with the code",
              status == 401 and len(rows) == 1 and rows[0]["detail"].get("code") == "report-expired", status=status, rows=len(rows))
    await call(token("d5-x"))
    CHECKS.ok("same device within a minute folds into one event", len(await denied("d5-x")) == 1)
    await db.execute("UPDATE endpoint_managed_events SET observed_at=now()-interval '2 minutes' WHERE endpoint_id='d5-x'")
    await call(token("d5-x"))
    CHECKS.ok("a minute later a second event is written", len(await denied("d5-x")) == 2)
    await ops_response.endpoint_alerts()
    CHECKS.ok("two expired-token refusals raise one alert", len(await alerts("d5-x")) == 1, found=len(await alerts("d5-x")))

    await device("d5-y", "10 minutes")
    forged = token("d5-y", key=Ed25519PrivateKey.generate())
    status = await call(forged)
    CHECKS.ok("expired token with a wrong signature: 401, nothing recorded", status == 401 and not await denied("d5-y"))

    await device("d5-z", "30 seconds")
    status = await call(token("d5-z"))
    CHECKS.ok("expired token but report still fresh: 401, nothing recorded", status == 401 and not await denied("d5-z"))
    await device("d5-w", "10 minutes")
    await db.execute("UPDATE endpoint_agents SET managed_state='quarantined' WHERE endpoint_id='d5-w'")
    await call(token("d5-w"))
    CHECKS.ok("quarantined device is another reason: nothing recorded", not await denied("d5-w"))
    await call(token("d5-nosuch"))
    CHECKS.ok("unknown device: nothing recorded", not await denied("d5-nosuch"))


async def inactive_kit_requests() -> None:
    """A stopped kit's helper sends `Bearer endpoint-not-active`; the PC is found by the address its reports came from."""
    async def call(address: str, bearer: str = "endpoint-not-active") -> int:
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        async def inner(scope, receive, send):
            raise AssertionError("inner app must not run")
        headers = [(b"authorization", f"Bearer {bearer}".encode()), (b"x-forwarded-for", address.encode())]
        await gateway_main.RequireBearer(inner)({"type": "http", "path": "/mcp/lab/", "headers": headers,
                                                 "client": ("10.247.1.250", 4000)}, receive, send)
        return sent[0]["status"]

    async def denied(device: str) -> list[dict]:
        return await db.fetch_all(
            "SELECT * FROM endpoint_managed_events WHERE endpoint_id=%s AND kind='mcp-auth-denied' ORDER BY id", (device,))

    async def at(device_id: str, address: str, heartbeat: str) -> None:
        await device(device_id, heartbeat)
        await db.execute("UPDATE endpoint_agents SET detail=detail || jsonb_build_object('report_address', %s::text) WHERE endpoint_id=%s",
                         (address, device_id))

    CHECKS.ok("address is the last forwarded entry, then the peer",
              endpoint_plane.client_address("1.2.3.4, 100.69.121.100", "10.0.0.1") == "100.69.121.100"
              and endpoint_plane.client_address(None, "10.0.0.1") == "10.0.0.1"
              and endpoint_plane.client_address("not-an-ip", "also-not") is None)
    await at("d5-stopped", "100.69.121.100", "10 minutes")
    await at("d5-fresh", "100.69.121.101", "30 seconds")
    status = await call("100.69.121.100")
    rows = await denied("d5-stopped")
    CHECKS.ok("stopped kit placeholder: still 401, one event for the PC at that address",
              status == 401 and len(rows) == 1 and rows[0]["detail"].get("code") == "report-expired"
              and rows[0]["detail"].get("matched_by") == "address", status=status, rows=len(rows))
    await call("100.69.121.100")
    CHECKS.ok("same PC within a minute folds into one event", len(await denied("d5-stopped")) == 1)
    await db.execute("UPDATE endpoint_managed_events SET observed_at=now()-interval '2 minutes' WHERE endpoint_id='d5-stopped'")
    await call("100.69.121.100")
    await ops_response.endpoint_alerts()
    CHECKS.ok("two placeholder refusals from the stopped PC raise one alert", len(await alerts("d5-stopped")) == 1,
              found=len(await alerts("d5-stopped")))
    await call("100.69.121.101", "endpoint-not-active.pending")
    CHECKS.ok("a PC still reporting (pending, quarantined) records nothing", not await denied("d5-fresh"))
    await db.execute("UPDATE endpoint_managed_events SET observed_at=now()-interval '2 minutes' WHERE endpoint_id='d5-stopped'")
    before = len(await denied("d5-stopped"))
    await call("100.69.121.100", "endpoint-not-active.quarantined")
    CHECKS.ok("a running kit's suffixed placeholder is not a stopped kit, even from a stopped PC's address",
              len(await denied("d5-stopped")) == before)
    await call("100.69.121.250")
    CHECKS.ok("an address no PC reported from records nothing",
              not await db.fetch_all("SELECT 1 FROM endpoint_managed_events WHERE detail->>'matched_by'='address' "
                                     "AND endpoint_id NOT IN ('d5-stopped')"))
    await db.execute("UPDATE endpoint_agents SET heartbeat_at=now() WHERE endpoint_id='d5-stopped'")
    await ops_response.endpoint_alerts()
    CHECKS.ok("the alert clears when the PC reports again",
              all(a["resolved_at"] and a["resolved_reason"] == "report-resumed" for a in await alerts("d5-stopped")))

    # Behind address translation every PC reports from one address: the kit stopped minutes ago is the sender,
    # not the PC switched off hours ago, and a PC still reporting never is.
    await at("d5-nat-off", "10.247.1.1", "5 hours")
    await at("d5-nat-stopped", "10.247.1.1", "4 minutes")
    await at("d5-nat-live", "10.247.1.1", "20 seconds")
    await at("d5-nat-gone", "10.247.1.1", "3 days")
    await call("10.247.1.1")
    rows = await denied("d5-nat-stopped")
    CHECKS.ok("shared address: only the most recently stopped PC gets the event, with the candidate count",
              len(rows) == 1 and rows[0]["detail"].get("candidates") == 2
              and not await denied("d5-nat-off") and not await denied("d5-nat-live") and not await denied("d5-nat-gone"),
              rows=[r["detail"] for r in rows])


async def main() -> int:
    signing_keys()
    await apply_schema()
    await add_principal(OWNER)
    await CHECKS.case("scenarios", scenarios())
    await CHECKS.case("expired tokens", expired_token_requests())
    await CHECKS.case("stopped kit placeholder", inactive_kit_requests())
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
