"""Policy engine outage on the real call path (P-CONTROL-DEGRADED-001, owner decision 12-14).

With the engine unreachable an approved read runs on a degraded decision and is recorded under its own rule with an
alert; a write is refused as before. The window counts from the first failure kept in the database, so a restart does
not extend it, and after it everything is refused. Organisation rules in force, or an engine that answered with
something unusable, also mean refusal. When the engine answers again the outage record and its alert are cleared."""
from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import httpx

import degraded_decision_check as conditions
from app import core, db, pac
from read_scope_support import Lab, add_person
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("policy engine outage")
DOWN = AsyncMock(side_effect=httpx.ConnectError("connection refused"))


def documents(action: str = "r"):
    good = copy.deepcopy(conditions.GOOD)
    good["contract"]["approval_valid_until"] = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    good["pac"]["facts"]["approval"]["valid_until_ns"] = int((datetime.now(UTC) + timedelta(days=30)).timestamp() * 1e9)
    return good["contract"], good["pac"]


async def call(lab: Lab, tool: str, policy=DOWN) -> dict:
    contract, facts = documents()
    with lab.patches(), patch.object(core, "_contract", AsyncMock(return_value=contract)), \
            patch.object(pac, "build", AsyncMock(return_value=facts)), patch.object(core, "_policy", policy):
        return await lab.call("emp-a", "docs", tool, {"q": "x"})


async def main() -> int:
    await apply_schema()
    await add_person("emp-a", "emp-a@lab.test")
    lab = Lab()
    lab.add("docs", {"deployment": "provider", "data_class": "nonimportant"}, {"search": "r", "save": "w"})
    core._outage.update(since=None, settled=False)

    read = await call(lab, "search")
    CHECKS.ok("an approved read runs on a degraded decision", read["decision"] == "Allow" and read["policy_id"] == core.DEGRADED_POLICY_ID
              and lab.calls_to("docs") == 1, decision=read["decision"], policy=read["policy_id"])
    stored = await db.fetch_one("SELECT value FROM gateway_settings WHERE key=%s", (core.OUTAGE_SETTING,))
    alert = await db.fetch_one("SELECT count(*) AS n FROM ops_alerts WHERE kind='policy-engine-degraded' AND resolved_at IS NULL")
    CHECKS.ok("the outage start is kept and one alert is raised", bool(stored) and alert["n"] == 1)
    recorded = await db.fetch_one("SELECT policy_id, decision FROM decisions WHERE id=%s", (read["decision_id"],))
    CHECKS.ok("the decision is recorded under its own rule", recorded["policy_id"] == core.DEGRADED_POLICY_ID)

    write = await call(lab, "save")
    CHECKS.ok("a write is refused as before", write["decision"] == "Block" and write["policy_id"] == "P-CONTROL-FAIL-CLOSED"
              and lab.calls_to("docs") == 1, policy=write["policy_id"])

    core._outage.update(since=None, settled=False)  # a restart: the start comes back from the database
    again = await call(lab, "search")
    kept = await db.fetch_one("SELECT value FROM gateway_settings WHERE key=%s", (core.OUTAGE_SETTING,))
    alerts = await db.fetch_one("SELECT count(*) AS n FROM ops_alerts WHERE kind='policy-engine-degraded'")
    CHECKS.ok("a restart keeps the first failure and raises no second alert",
              again["policy_id"] == core.DEGRADED_POLICY_ID and kept["value"] == stored["value"] and alerts["n"] == 1)

    old = (datetime.now(UTC) - timedelta(seconds=core.DEGRADED_GRACE_SECONDS + 60)).isoformat()
    await db.execute("UPDATE gateway_settings SET value=%s WHERE key=%s", (old, core.OUTAGE_SETTING))
    core._outage.update(since=None, settled=False)
    late = await call(lab, "search")
    CHECKS.ok("past the window every call is refused", late["policy_id"] == "P-CONTROL-FAIL-CLOSED")

    await db.execute("DELETE FROM gateway_settings WHERE key=%s", (core.OUTAGE_SETTING,))
    core._outage.update(since=None, settled=False)
    unusable = await call(lab, "search", AsyncMock(side_effect=RuntimeError("OPA returned an invalid decision contract")))
    CHECKS.ok("an unusable answer is not an outage", unusable["policy_id"] == "P-CONTROL-FAIL-CLOSED")

    await db.execute("UPDATE policy_editor_state SET active=%s WHERE singleton", ('{"mode": "replace", "revision": 3, "rules": []}',))
    with_rules = await call(lab, "search")
    CHECKS.ok("organisation rules in force: no degraded decision", with_rules["policy_id"] == "P-CONTROL-FAIL-CLOSED")
    await db.execute("UPDATE policy_editor_state SET active=NULL WHERE singleton")

    await call(lab, "search")  # an outage on record again
    back = await call(lab, "search", AsyncMock(return_value=core.local_verdict("LAB-ALLOW", "Allow", "lab")))
    cleared = await db.fetch_one("SELECT value FROM gateway_settings WHERE key=%s", (core.OUTAGE_SETTING,))
    open_alerts = await db.fetch_one("SELECT count(*) AS n FROM ops_alerts WHERE kind='policy-engine-degraded' AND resolved_at IS NULL")
    CHECKS.ok("when the engine answers, the outage record and its alert are cleared",
              back["policy_id"] == "LAB-ALLOW" and cleared is None and open_alerts["n"] == 0)
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
