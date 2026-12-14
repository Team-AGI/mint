"""Latest monitoring status by device, sensor and cause, independent of event pagination."""
from datetime import datetime, timezone
from unittest.mock import patch

from app import db, endpoint_plane as plane
from psycopg.types.json import Jsonb
from registration_pg_check import enroll
from termination_lab_support import Checks, add_principal, apply_schema, run

CHECKS = Checks("monitor state projection")


async def scenarios():
    await apply_schema()
    await add_principal("event-owner")
    one, _ = await enroll("event-owner")
    two, _ = await enroll("event-owner", host="second")
    # Scope the event fixtures to this connection. Tests also run on the older
    # schema before the independent sensor migration has landed.
    async with db.transaction() as connection:
        schema = await connection.execute("""SELECT 1 FROM pg_constraint
            WHERE conrelid='endpoint_os_events'::regclass
              AND position('watch-health' in pg_get_constraintdef(oid)) > 0""")
        if not await schema.fetchone():
            await connection.execute("""CREATE TEMP TABLE endpoint_os_events
                (id bigint GENERATED ALWAYS AS IDENTITY, endpoint_id text, kind text,
                 event_id text, observed_at timestamptz, details jsonb) ON COMMIT DROP""")
        for synthetic in (False, True):
            await connection.execute("""INSERT INTO ops_alerts(kind, origin, origin_id, synthetic, evidence)
                VALUES ('endpoint-report-lost', 'endpoint-managed', 'fixture', %s, %s)""",
                (synthetic, Jsonb({"endpoint_id": one["endpoint_id"]})))

        async def event(device, minute, cause, state):
            await connection.execute("""INSERT INTO endpoint_os_events(event_id,endpoint_id,kind,observed_at,details)
                  VALUES (gen_random_uuid()::text,%s,'watch-health',%s,%s)""",
                  (device["endpoint_id"], datetime(2026, 1, 1, 0, minute, tzinfo=timezone.utc),
                   Jsonb({"sensor": "kernel_watch", "cause": cause, "state": state})))

        await event(one, 3, "ringbuf_drop", "recovered")
        await event(one, 2, "ringbuf_drop", "degraded")
        await event(one, 3, "ringbuf_drop", "degraded")
        await event(one, 4, "watcher_stall", "degraded")
        await event(two, 5, "ringbuf_drop", "degraded")
        query = db.fetch_all

        async def fixture_db(sql, params):
            return await query(sql, params, connection=connection)

        with patch.object(db, "fetch_all", fixture_db):
            rows = await plane.agents(endpoint=one["endpoint_id"])
            CHECKS.ok("device filter is respected", len(rows) == 1 and rows[0]["endpoint_id"] == one["endpoint_id"])
            states = {e["details"]["cause"]: e["details"]["state"] for e in rows[0]["watch_health"]}
            CHECKS.ok("replayed losses cannot hide recovery and other causes stay visible",
                      states == {"ringbuf_drop": "recovered", "watcher_stall": "degraded"})
            CHECKS.ok("open report loss appears alongside sensor state", rows[0]["report_lost_alert"] is True)
            await connection.execute("""UPDATE ops_alerts SET resolved_at=now()
                WHERE kind='endpoint-report-lost' AND origin_id='fixture' AND NOT synthetic""")
            rows = await plane.agents(endpoint=one["endpoint_id"])
            CHECKS.ok("resolved and synthetic alerts are excluded", rows[0]["report_lost_alert"] is False)
            rows = await plane.agents(endpoint=two["endpoint_id"])
            CHECKS.ok("separate device retains its own latest report",
                      len(rows[0]["watch_health"]) == 1 and rows[0]["watch_health"][0]["details"]["state"] == "degraded")
    return CHECKS.finish()


if __name__ == "__main__":
    run(scenarios)
