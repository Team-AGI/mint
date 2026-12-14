"""An intake worker restarted in the middle of a scan (an upgrade, a crash) gives its request back to the queue at once
instead of leaving it "검사 중" for the whole lease (about 87 minutes), and the interrupted try is not counted. Work
claimed after the start, and anything while another intake worker is reporting, is left alone."""
from __future__ import annotations

import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / "supply_chain")]
import intake_worker as worker
from app import db
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("intake worker restart")


async def add(status: str, updated: datetime, attempts: int = 1) -> str:
    request_id = str(uuid.uuid4())
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose, status,
                                           validation_attempts, validation_lease_expires_at, updated_at)
           VALUES (%s,'lab','x','https://github.com/o/r','stdio','p',%s,%s,now() + interval '80 minutes',%s)""",
        (request_id, status, attempts, updated))
    return request_id


async def main() -> int:
    await apply_schema()
    started = datetime.now(UTC)
    before = await add("VALIDATING", started - timedelta(minutes=3), attempts=1)
    after = await add("VALIDATING", started + timedelta(seconds=5), attempts=1)
    queued = await add("VALIDATION_QUEUED", started - timedelta(minutes=3), attempts=0)
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row, autocommit=False) as connection:
        connection.execute("""INSERT INTO worker_heartbeats(worker, role, seen_at, detail) VALUES ('intake-worker-2','intake', now(), '{}')""")
        held = worker.reclaim_on_start(connection, started)
        connection.commit()
        CHECKS.ok("another intake worker reporting: nothing is taken over", held == 0, n=held)
        connection.execute("UPDATE worker_heartbeats SET seen_at = now() - interval '10 minutes' WHERE worker='intake-worker-2'")
        moved = worker.reclaim_on_start(connection, started)
        connection.commit()
    rows = {r["id"]: r for r in await db.fetch_all(
        "SELECT id::text, status, validation_attempts, validation_lease_expires_at FROM mcp_intake_requests")}
    CHECKS.ok("one interrupted scan goes back to the queue", moved == 1, n=moved)
    CHECKS.ok("it is queued again without its lease", rows[before]["status"] == "VALIDATION_QUEUED" and rows[before]["validation_lease_expires_at"] is None)
    CHECKS.ok("the interrupted try is not counted", rows[before]["validation_attempts"] == 0, attempts=rows[before]["validation_attempts"])
    CHECKS.ok("a scan claimed after the start is left running", rows[after]["status"] == "VALIDATING")
    CHECKS.ok("a queued request is untouched", rows[queued]["status"] == "VALIDATION_QUEUED" and rows[queued]["validation_attempts"] == 0)
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
