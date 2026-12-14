"""Call records: a period is [since, until) and a policy from a link matches its id exactly.

The home compares the chosen period with the one before it and a chart bucket opens its own slice of records. A
record at the shared boundary must be counted once. A ranked policy opens the records of that id only, not of ids
that contain it (ORG-WEB-3-1 against ORG-WEB-3-10); text typed into the policy box still searches inside ids."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from app import activity, audit, db
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("call record period and policy match")
T = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


async def record(at: datetime, policy: str, decision: str = "Block") -> None:
    await db.execute(
        """INSERT INTO decisions(request_id, trace_id, created_at, user_token, role, tool_name, data_class, action, decision,
                                 policy_id, reason, server_id, client)
           VALUES (gen_random_uuid(), 'period-check', %s, 'emp-a', 'employee', 'search', 'public', 'r', %s, %s, 'x', 'docs', %s::jsonb)""",
        (at, decision, policy, json.dumps({"event_kind": "tools/call"})))


async def main() -> int:
    await apply_schema()
    await record(T, "ORG-WEB-3-1")
    await record(T + timedelta(hours=1), "ORG-WEB-3-10")
    await record(T + timedelta(hours=2), "ORG-WEB-3-1")

    typed = await activity.recent(policy="ORG-WEB-3-1")
    exact = await activity.recent(policy="ORG-WEB-3-1", policy_exact=True)
    CHECKS.ok("typed policy text searches inside ids", typed["filtered_total"] == 3, total=typed["filtered_total"])
    CHECKS.ok("a policy from a link matches its id only", exact["filtered_total"] == 2
              and {r["policy_id"] for r in exact["rows"]} == {"ORG-WEB-3-1"}, total=exact["filtered_total"])
    ranked = await activity.analysis(policy="ORG-WEB-3-1", policy_exact=True)
    CHECKS.ok("the statistics count the same exact match", ranked["total"] == 2, total=ranked["total"])

    first = await activity.analysis(since=T, until=T + timedelta(hours=1))
    second = await activity.analysis(since=T + timedelta(hours=1), until=T + timedelta(hours=2))
    CHECKS.ok("a record at the start of a period is in it", first["total"] == 1, total=first["total"])
    CHECKS.ok("a record at the end of a period belongs to the next one only", second["total"] == 1, total=second["total"])
    both = await activity.analysis(since=T, until=T + timedelta(hours=2))
    CHECKS.ok("adjacent periods add up to the joined period", first["total"] + second["total"] == both["total"] == 2,
              total=both["total"])

    where, params = audit.predicates(view="calls", policy="ORG-WEB-3-1", policy_exact=True)
    exported = await db.fetch_one(f"SELECT count(*) AS n FROM decisions WHERE {where}", tuple(params))
    CHECKS.ok("the evidence export keeps the exact policy match", exported["n"] == 2, n=exported["n"])
    where, params = audit.predicates(since=T, until=T + timedelta(hours=1))
    ledger = await db.fetch_one(f"SELECT count(*) AS n FROM decisions WHERE {where}", tuple(params))
    CHECKS.ok("the ledger view uses the same end-exclusive period", ledger["n"] == 1, n=ledger["n"])
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
