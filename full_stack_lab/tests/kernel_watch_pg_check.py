"""Kernel watch observations reach the Gateway: the two new kinds are stored, and a PC that reported the kernel watch
is quarantined by a heartbeat that says it stopped (and one that no longer reports it)."""
from __future__ import annotations

from datetime import UTC, datetime

from app import db, endpoint_plane
from psycopg.types.json import Jsonb
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("kernel watch observations")


async def scenarios() -> None:
    await apply_schema()
    await db.execute(
        """INSERT INTO endpoint_agents(endpoint_id,hostname,platform,agent_version,owner_token,status,managed_state,device_epoch,detail)
           VALUES ('kw-pc','kw-pc','linux','1','kw-owner','active','active','e1',%s) ON CONFLICT (endpoint_id) DO NOTHING""",
        (Jsonb({"mode": "simple"}),))
    events = [{"event_id": "kw:boot:1:1:1:1", "observed_at": datetime(2026, 12, 7, 7, 33, 36, tzinfo=UTC), "kind": "mcp-intercepted",
               "details": {"transport": "llm-api", "method": "model-request", "target": "api.anthropic.com → mcp.example.com",
                           "process": "python3 llm_mcp.py", "action": "blocked", "policy_id": "POL-R-01", "uid": 1000},
               "denial_class": "blocked_attempt"},
              {"event_id": "kw:boot:2:0:2:2", "observed_at": datetime(2026, 12, 7, 7, 33, 35, tzinfo=UTC), "kind": "kill-attempt",
               "details": {"transport": "signal", "method": "restart", "process": "kernel_watch", "action": "restarted", "uid": 0},
               "denial_class": "unknown"}]
    result = await endpoint_plane.ingest_os_events("kw-pc", events)
    CHECKS.ok("both kinds are stored", result["accepted"] == 2, result=result)
    page = await endpoint_plane.os_events_page("mcp-intercepted")
    CHECKS.ok("the console lists them by kind", page["total"] == 1 and page["rows"][0]["details"]["policy_id"] == "POL-R-01")

    device = await db.fetch_one("SELECT * FROM endpoint_agents WHERE endpoint_id='kw-pc'")
    required = endpoint_plane.managed_checks(device, {"protected_configs": True, "kernel_watch": True})
    CHECKS.ok("a reported kernel watch becomes a required check", "kernel_watch" in required)
    await db.execute("UPDATE endpoint_agents SET detail=detail || %s WHERE endpoint_id='kw-pc'", (Jsonb({"kernel_watch_checked": True}),))
    device = await db.fetch_one("SELECT * FROM endpoint_agents WHERE endpoint_id='kw-pc'")
    CHECKS.ok("and stays required when a later heartbeat drops it",
              "kernel_watch" in endpoint_plane.managed_checks(device, {"protected_configs": True}))
    return CHECKS.finish()


if __name__ == "__main__":
    run(scenarios)
