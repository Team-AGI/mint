"""A deregistered server's approval cannot register it again (L12). Run against PostgreSQL with MINT_TEST_DATABASE_URL
and gateway on PYTHONPATH."""
import os
import unittest
import uuid
from unittest.mock import patch

from fastapi import HTTPException
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from app import (
    agent_service,
    core,
    db,
    local_jobs,
    mcp_sessions,
    registry,
    review,
    upstream,
)

ADMIN = {"principal": "root-token", "roles": ["admin"]}


@unittest.skipUnless(os.getenv("MINT_TEST_DATABASE_URL"), "set MINT_TEST_DATABASE_URL for PostgreSQL")
class DeregisteredIntakeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # One connection keeps the fixture in pg_temp for every query.
        pool = AsyncConnectionPool(os.environ["MINT_TEST_DATABASE_URL"], min_size=1, max_size=1,
                                   kwargs={"row_factory": dict_row}, open=False)
        await pool.open()
        self.addAsyncCleanup(pool.close)
        self.enterContext(patch.object(db, "pool", return_value=pool))
        async with pool.connection() as connection:
            await connection.execute("""
                CREATE TEMP TABLE principals (token text, user_id text, display_name text);
                CREATE TEMP TABLE mcp_servers (id text, lifecycle text);
                CREATE TEMP TABLE mcp_intake_requests (id uuid PRIMARY KEY, status text, submitted_by text,
                    registered_server_id text, evidence jsonb NOT NULL DEFAULT '{}', updated_at timestamptz);
            """)
        self.doc = {"servers": {}, "contracts": {}, "usage_relationships": [], "history": []}
        self.enterContext(patch.object(registry, "runtime", return_value=self.doc))
        for target, name in [(registry, "save_runtime"), (registry, "sync"), (upstream, "release_pool"),
                             (review, "record_event"), (local_jobs, "quiesce"), (mcp_sessions, "terminate"),
                             (review, "require_independent")]:
            self.enterContext(patch.object(target, name))

    async def intake(self, server_id: str | None, linked: bool = True, lifecycle: str = "OPERATING") -> uuid.UUID:
        request_id = uuid.uuid4()
        await db.execute("INSERT INTO mcp_intake_requests (id, status, submitted_by, registered_server_id) VALUES (%s,'APPROVED','emp',%s)",
                         (request_id, server_id if linked else None))
        if server_id:
            await db.execute("INSERT INTO mcp_servers (id, lifecycle) VALUES (%s,%s)", (server_id, lifecycle))
            self.doc["servers"][server_id] = {"endpoint": "http://127.0.0.1:9/mcp", "intake_id": str(request_id)}
        return request_id

    async def test_deregistration_closes_the_approval(self):
        request_id = await self.intake("localhost-c0e68405")
        self.assertEqual((await agent_service.approval_row(request_id, ADMIN))["id"], request_id)
        await core.deregister_server("localhost-c0e68405", "root-token")
        row = await db.fetch_one("SELECT evidence FROM mcp_intake_requests WHERE id=%s", (request_id,))
        self.assertEqual(row["evidence"]["deregistered"]["server_id"], "localhost-c0e68405")
        with self.assertRaises(HTTPException) as refused:
            await agent_service.approval_row(request_id, ADMIN)
        self.assertEqual(refused.exception.status_code, 409)

    async def test_unlinked_registration_leaves_the_request(self):
        # The automatic registration that lost its race deregisters a server the request never pointed at.
        request_id = await self.intake("localhost-race", linked=False)
        await core.deregister_server("localhost-race", "system")
        row = await db.fetch_one("SELECT evidence FROM mcp_intake_requests WHERE id=%s", (request_id,))
        self.assertNotIn("deregistered", row["evidence"])

    async def test_retired_server_closes_the_approval(self):
        request_id = await self.intake("localhost-retired", lifecycle="RETIRED")
        with self.assertRaises(HTTPException) as refused:
            await agent_service.approval_row(request_id, ADMIN)
        self.assertEqual(refused.exception.status_code, 409)


if __name__ == "__main__":
    unittest.main()
