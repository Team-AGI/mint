"""An administrator stops one organisation unit's use of one MCP server and later lets it resume.

The stop is judged from each person's current unit wherever a call is decided (the call check, the final dispatch
transaction, local-run admission and its lease renewals), so people who join the unit later are covered and people
who leave it are not. It shares no state with a person's own stop (user_suspend): resuming one never lifts the
other. Running local work of the unit's members on the server is asked to stop, and their MCP sessions on it end.
"""
from __future__ import annotations

import uuid

from . import db, mcp_sessions, review

TARGET = "org-server-suspension"


async def suspend(org_id: str, server_id: str, actor: str, reason: str, batch: str | None = None) -> dict:
    async with db.transaction() as connection:
        await connection.execute("SELECT pg_advisory_xact_lock(1431523923, hashtext(%s))", (f"org-server:{org_id}:{server_id}",))
        # The unit row first: a move into the unit share-locks it, so it waits for this stop and then meets it.
        unit = await (await connection.execute(
            "SELECT id, name FROM org_units WHERE id=%s::uuid AND status='active' FOR UPDATE", (org_id,))).fetchone()
        if not unit:
            raise LookupError("활성 조직이 아닙니다.")
        if not await (await connection.execute("SELECT 1 FROM mcp_servers WHERE id=%s", (server_id,))).fetchone():
            raise LookupError("등록되지 않은 서버입니다.")
        listed = [r["token"] for r in await (await connection.execute(
            "SELECT token FROM principals WHERE org_unit_id=%s::uuid AND status<>'deleted' ORDER BY token", (org_id,))).fetchall()]
        # The dispatch lock of every member (token order, as moves take them): a call already past it is on its way
        # and is counted below. Membership is read again under the locks; a later joiner meets the stop in the
        # database at every check, and their move ends their work on this server.
        for token in listed:
            await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (token,))
        members = [r["token"] for r in await (await connection.execute(
            "SELECT token FROM principals WHERE org_unit_id=%s::uuid AND status<>'deleted' ORDER BY token", (org_id,))).fetchall()]
        row = await (await connection.execute(
            """INSERT INTO org_server_suspensions(org_unit_id, server_id, reason, suspended_by)
               VALUES (%s::uuid,%s,%s,%s) ON CONFLICT (org_unit_id, server_id) WHERE resumed_at IS NULL DO NOTHING
               RETURNING id, suspended_at""", (org_id, server_id, reason, actor))).fetchone()
        if not row:
            raise ValueError("이미 중지된 이용입니다.")
        flight = await (await connection.execute(
            """SELECT count(*) FILTER (WHERE i.request_id IS NULL) AS unsent,
                      count(*) FILTER (WHERE i.state = 'pending') AS sent
                 FROM call_reservations r LEFT JOIN dispatch_intents i USING (request_id)
                WHERE r.user_token = ANY(%s::text[]) AND r.server_id=%s AND r.released_at IS NULL AND r.expires_at > now()""",
            (members, server_id))).fetchone()
        # Work not yet started ends now; running work is asked to stop (its lease renewal is refused as well).
        stopping = await (await connection.execute(
            """UPDATE local_jobs SET stop_requested=true,
                      state=CASE WHEN state IN ('queued','claimed') THEN 'expired' ELSE state END,
                      finished_at=CASE WHEN state IN ('queued','claimed') THEN clock_timestamp() ELSE finished_at END
                WHERE user_token = ANY(%s::text[]) AND server_id=%s AND stopped_at IS NULL
                  AND (state IN ('queued','claimed') OR started_at IS NOT NULL) RETURNING id""", (members, server_id))).fetchall()
        scope = {"org_id": org_id, "org_name": unit["name"], "server": server_id, "members": len(members),
                 "unsent": int(flight["unsent"]), "sent": int(flight["sent"]), "local_stop_requested": len(stopping)}
        if batch:
            scope["batch"] = batch
        await review.record_event("org-server-suspend", "held", TARGET, row["id"], actor, reason=reason, scope=scope,
                                  connection=connection)
    # The stop is in force from the commit above; closing sessions is follow-up work reported on its own.
    closed, unclosed = 0, []
    for token in members:
        try:
            closed += await mcp_sessions.terminate(reason="org-server-suspended", principal=token, server_id=server_id)
        except Exception as exc:  # reported, never undoes the stop
            unclosed.append({"token": token, "error": type(exc).__name__})
    return {"id": row["id"], "org_id": org_id, "server_id": server_id, "suspended_at": row["suspended_at"].isoformat(),
            "sessions_closed": closed, "sessions_unclosed": unclosed,
            **{k: scope[k] for k in ("members", "unsent", "sent", "local_stop_requested")}}


async def resume(suspension_id: int, actor: str, note: str, batch: str | None = None) -> dict:
    async with db.transaction() as connection:
        pending = await (await connection.execute(
            """SELECT s.org_unit_id, s.server_id, u.name FROM org_server_suspensions s JOIN org_units u ON u.id=s.org_unit_id
                WHERE s.id=%s AND s.resumed_at IS NULL""", (suspension_id,))).fetchone()
        if not pending:
            raise ValueError("중지 상태가 아닙니다.")
        await connection.execute("SELECT pg_advisory_xact_lock(1431523923, hashtext(%s))",
                                 (f"org-server:{pending['org_unit_id']}:{pending['server_id']}",))
        row = await (await connection.execute(
            """UPDATE org_server_suspensions SET resumed_at=now(), resumed_by=%s, resume_note=%s
                WHERE id=%s AND resumed_at IS NULL RETURNING id, org_unit_id, server_id""",
            (actor, note, suspension_id))).fetchone()
        if not row:
            raise ValueError("중지 상태가 아닙니다.")
        scope = {"org_id": str(row["org_unit_id"]), "org_name": pending["name"], "server": row["server_id"]}
        if batch:
            scope["batch"] = batch
        await review.record_event("org-server-resume", "approved", TARGET, row["id"], actor, reason=note, scope=scope,
                                  connection=connection)
    return {"id": row["id"], "org_id": str(row["org_unit_id"]), "server_id": row["server_id"]}


async def suspend_many(org_id: str, server_ids: list[str], actor: str, reason: str) -> dict:
    """Stop several servers for one unit: suspend() per server, each in its own transaction, reported item by item."""
    batch = uuid.uuid4().hex
    result = {"batch": batch, "org_id": org_id, "suspended": [], "skipped": [], "failed": []}
    for server_id in sorted(set(server_ids)):
        try:
            result["suspended"].append(await suspend(org_id, server_id, actor, reason, batch=batch))
        except (ValueError, LookupError) as exc:
            result["skipped"].append({"server_id": server_id, "reason": str(exc)})
        except Exception as exc:  # per server, and reported; never counted as stopped
            result["failed"].append({"server_id": server_id, "error": type(exc).__name__})
    return result


async def resume_many(org_id: str, server_ids: list[str] | None, actor: str, note: str) -> dict:
    batch = uuid.uuid4().hex
    result = {"batch": batch, "org_id": org_id, "resumed": [], "skipped": [], "failed": []}
    rows = await db.fetch_all(
        """SELECT id, server_id FROM org_server_suspensions WHERE org_unit_id=%s::uuid AND resumed_at IS NULL
             AND (%s::text[] IS NULL OR server_id = ANY(%s::text[])) ORDER BY id""",
        (org_id, server_ids, server_ids))
    for row in rows:
        try:
            result["resumed"].append(await resume(row["id"], actor, note, batch=batch))
        except ValueError as exc:
            result["skipped"].append({"server_id": row["server_id"], "reason": str(exc)})
        except Exception as exc:
            result["failed"].append({"server_id": row["server_id"], "error": type(exc).__name__})
    return result


async def listing(org_id: str | None = None) -> list[dict]:
    rows = await db.fetch_all(
        """SELECT s.id, s.org_unit_id, u.name AS org_name, s.server_id, m.display_name AS server_name,
                  s.reason, s.suspended_by, s.suspended_at
             FROM org_server_suspensions s JOIN org_units u ON u.id=s.org_unit_id LEFT JOIN mcp_servers m ON m.id=s.server_id
            WHERE s.resumed_at IS NULL AND (%s::uuid IS NULL OR s.org_unit_id=%s::uuid) ORDER BY u.name, s.server_id""",
        (org_id, org_id))
    return [{**r, "org_unit_id": str(r["org_unit_id"]), "suspended_at": r["suspended_at"].isoformat()} for r in rows]
