"""The durable record of a tools/call that is about to leave, and what happens to the unanswered ones.

The audit ledger learns of a call only when its decision is recorded, after the answer.
A process that dies between the send and the answer leaves no trace there, and once the
reservation expired the identical write was sent again. This row is written in the same
database immediately before the send, so "we may have sent it" survives the process.
It is never retried by the gateway. An administrator who has checked the downstream
system closes it; until then an identical write is refused (P-RATE-003).
"""
from __future__ import annotations

import os
from psycopg.types.json import Jsonb

from . import consent, db, high_impact
from .contract import canonical_hash

# Sent and not answered: recorded as such (timeout, lost response), or still marked
# pending after its reservation is gone, which means the process that sent it is gone.
# Only a write can do harm twice: an unanswered read may simply be retried, so nobody is asked to confirm it.
UNSETTLED = """(i.action IN ('w','x') AND (i.state = 'uncertain' OR (i.state = 'pending' AND NOT EXISTS (
        SELECT 1 FROM call_reservations r
         WHERE r.request_id = i.request_id AND r.released_at IS NULL AND r.expires_at > now()))))"""

OUTCOMES = {"executed": "confirmed_executed", "not_executed": "confirmed_not_executed"}
IDEMPOTENCY_TTL_SECONDS = int(os.getenv("IDEMPOTENCY_TTL_SECONDS", "86400"))
if IDEMPOTENCY_TTL_SECONDS <= 0:
    raise ValueError("IDEMPOTENCY_TTL_SECONDS must be positive")

# Only an explicit key binds a new call to a completed write. Pending or uncertain
# writes still guard the fingerprint, even when the caller supplies a different key.
IN_PROGRESS_REASON = "같은 요청이 이미 실행 중입니다. 기존 요청이 끝날 때까지 기다려 주세요."
UNCERTAIN_REASON = "이전 요청의 실행 결과를 확인하지 못했습니다. 결과를 확인한 뒤 다시 요청하세요."
COMPLETED_REASON = "같은 요청이 이미 실행됐습니다. 저장된 결과를 아직 확인할 수 없습니다."

_DUPLICATE = f"""SELECT CASE
    WHEN i.fingerprint <> %(fingerprint)s THEN 'key-conflict'
    WHEN {UNSETTLED} THEN 'duplicate-uncertain'
    WHEN i.state = 'pending' THEN 'duplicate'
    ELSE 'duplicate-completed'
    END AS reason
    FROM dispatch_intents i
    WHERE i.user_token = %(user)s AND i.request_id <> %(request)s AND i.action IN ('w','x')
      AND (
        (i.fingerprint = %(fingerprint)s AND i.state IN ('pending','uncertain'))
        OR (i.idempotency_key_hash = %(key_hash)s AND (
          i.state IN ('pending','uncertain') OR
          (i.state IN ('resolved','confirmed_executed') AND
           i.resolved_at > now() - make_interval(secs => %(ttl)s)))))
    ORDER BY (i.fingerprint <> %(fingerprint)s) DESC, ({UNSETTLED}) DESC,
             (i.state = 'pending') DESC
    LIMIT 1"""


class _Refused(Exception):
    pass


CATALOG_OK = """EXISTS (
                SELECT 1 FROM mcp_tools t
                JOIN LATERAL (SELECT exact_match,restricted_tools FROM catalog_snapshots
                              WHERE server_id=s.id ORDER BY id DESC LIMIT 1) c ON true
                WHERE t.server_id=s.id AND t.name=r.tool_name AND t.enabled
                  AND t.approved_schema_hash=t.observed_schema_hash
                  AND (t.approved_output_schema_hash IS NULL OR t.approved_output_schema_hash=t.observed_output_schema_hash)
                  AND t.approved_description_hash=t.observed_description_hash
                  AND (c.exact_match OR (c.restricted_tools IS NOT NULL AND NOT t.name=ANY(c.restricted_tools))))"""

_INSERT = f"""INSERT INTO dispatch_intents(request_id, user_token, server_id, tool_name, action, fingerprint,
                                               idempotency_key_hash)
           SELECT r.request_id, r.user_token, r.server_id, r.tool_name, %s, r.fingerprint, %s
             FROM call_reservations r
             JOIN principals p ON p.token = r.user_token AND p.status = 'active'
             JOIN mcp_servers s ON s.id = r.server_id AND COALESCE(s.lifecycle, 'OPERATING') = 'OPERATING'
            WHERE r.request_id = %s AND r.released_at IS NULL AND r.expires_at > clock_timestamp()
              AND s.status <> 'DISABLED'
              AND NOT EXISTS (SELECT 1 FROM ops_suspensions x WHERE x.server_id=s.id AND x.resumed_at IS NULL)
              AND NOT EXISTS (SELECT 1 FROM user_server_suspensions x WHERE x.user_token=r.user_token
                              AND x.server_id=s.id AND x.resumed_at IS NULL)
              AND NOT EXISTS (SELECT 1 FROM org_server_suspensions x WHERE x.org_unit_id=p.org_unit_id
                              AND x.server_id=s.id AND x.resumed_at IS NULL)
              AND (NOT EXISTS (SELECT 1 FROM server_org_audiences g WHERE g.server_id=s.id)
                   OR EXISTS (SELECT 1 FROM server_org_audiences g WHERE g.server_id=s.id AND g.org_unit_id=p.org_unit_id))
              AND NOT EXISTS (SELECT 1 FROM disposal_blocks x WHERE x.server_id=s.id AND x.kind IN ('server','credential'))
              AND {CATALOG_OK}
              AND (%s::bigint IS NULL OR EXISTS (SELECT 1 FROM user_consents c
                   WHERE c.id=%s AND c.status='GRANTED' AND c.expires_at > clock_timestamp()))
              FOR SHARE OF s"""


async def record(request_id: str, action: str, approval_id: str | None = None, *,
                 recheck=None, idempotency_key: str | None = None) -> str | None:
    """Write the intent, or say why the call may no longer be sent.

    Lock order: principal advisory, server/tool, principal row, consent, approval.
    A separate INSERT snapshot after those waits sees committed revocations. The flow
    recheck supplied by the production sender uses this connection and advisory lock;
    important-read ledger appends take that lock too. No upstream I/O holds these locks.
    """
    try:
        async with db.transaction() as connection:
            row = await (await connection.execute(
                "SELECT user_token, fingerprint FROM call_reservations WHERE request_id=%s", (request_id,))).fetchone()
            if not row:
                raise _Refused
            # Same lock as reservation: even a stale policy context cannot dispatch two writes.
            await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (row["user_token"],))
            key_hash = canonical_hash(idempotency_key) if idempotency_key and action in {"w", "x"} else None
            if action in {"w", "x"}:
                duplicate = await (await connection.execute(_DUPLICATE, {
                    "user": row["user_token"], "fingerprint": row["fingerprint"], "request": request_id,
                    "key_hash": key_hash, "ttl": IDEMPOTENCY_TTL_SECONDS,
                })).fetchone()
                if duplicate:
                    raise _Refused(duplicate["reason"])
            # Last, after the per-principal wait: a share lock held across that wait starves a termination.
            # Acquire before the INSERT so a snapshot published while waiting is visible
            # to the next statement under READ COMMITTED, not the pre-lock snapshot.
            tool = await (await connection.execute(
                """SELECT s.id, t.scope_review, r.tool_name, r.data_class FROM mcp_servers s JOIN call_reservations r ON r.server_id=s.id
                   JOIN mcp_tools t ON t.server_id=s.id AND t.name=r.tool_name
                   WHERE r.request_id=%s FOR SHARE OF s, t""", (request_id,))).fetchone()
            # Account UPDATEs do not take the advisory lock. FOR SHARE conflicts with
            # their row lock, including a status-only UPDATE (FOR KEY SHARE would not).
            await connection.execute("SELECT token FROM principals WHERE token=%s FOR SHARE", (row["user_token"],))
            impact = (tool or {}).get("scope_review") or {}
            grant = None
            if impact.get("consent"):
                grant = await consent.for_dispatch(connection, row["user_token"], tool["id"],
                                                   tool["tool_name"], tool["data_class"], impact)
                if not grant:
                    raise _Refused("consent")
            approval = await (await connection.execute(
                "SELECT * FROM approvals WHERE id=%s FOR UPDATE", (approval_id,))).fetchone() if approval_id else None
            approved = (approval or {}).get("request_payload") or {}
            if impact.get("high_impact") or approved.get("impact_scope_sha256"):
                if not high_impact.bound(approval, approved, impact, canonical_hash):
                    raise _Refused("impact")
                if not await (await connection.execute(
                    """SELECT id FROM approval_events WHERE target_kind='approval' AND target_id=%s
                       AND kind='call-approve' AND outcome='approved' AND actor=%s
                       AND scope->'explanation'=%s AND scope->>'request_fingerprint'=%s LIMIT 1""",
                    (str(approval_id), approval["reviewed_by"], Jsonb(approval["explanation"]), approval["request_fingerprint"]))).fetchone():
                    raise _Refused("impact")
            if recheck and (reason := await recheck(connection)):
                raise _Refused(reason)
            consent_id = grant["id"] if grant else None
            if not (await connection.execute(_INSERT, (action, key_hash, request_id, consent_id, consent_id))).rowcount:
                if consent_id is not None and not await (await connection.execute(
                        "SELECT id FROM user_consents WHERE id=%s AND status='GRANTED' AND expires_at > clock_timestamp()",
                        (consent_id,))).fetchone():
                    raise _Refused("consent")
                raise _Refused
            if approval_id:
                # What is sent must be what was approved: the approval row holds the approved request,
                # the intent the fingerprint and principal of this one. The digest the policy checks
                # binds high-risk calls only; this binds every approved call.
                row = await (await connection.execute(
                    """SELECT a.request_payload, a.window_minutes, i.fingerprint, i.user_token, i.server_id, i.tool_name
                         FROM approvals a, dispatch_intents i WHERE a.id = %s AND i.request_id = %s""",
                    (approval_id, request_id))).fetchone()
                approved = (row or {}).get("request_payload") or {}
                if not row or row["user_token"] != approved.get("user_token"):
                    raise _Refused("approval")
                if row.get("window_minutes"):
                    # An approval window covers this requester's calls to the approved tool, any arguments.
                    if (row["server_id"], row["tool_name"]) != (approved.get("server_id"), approved.get("tool")):
                        raise _Refused("approval")
                    if not (await connection.execute(
                            """UPDATE approvals SET uses = uses + 1 WHERE id = %s AND status = 'APPROVED'
                                AND revoked_at IS NULL AND valid_until > clock_timestamp() AND uses < %s""",
                            (approval_id, high_impact.WINDOW_MAX_USES))).rowcount:
                        raise _Refused("approval")
                    return None
                # Requests stored with masked arguments carry the fingerprint of the call as sent (older ones did not).
                expected = approved.get("call_fingerprint") or canonical_hash(
                    {"server": approved.get("server_id"), "tool": approved.get("tool"), "arguments": approved.get("arguments")})
                if row["fingerprint"] != expected:
                    raise _Refused("approval")
                if not (await connection.execute(
                        "UPDATE approvals SET status = 'UNCONFIRMED', uses = uses + 1 WHERE id = %s AND status = 'APPROVED' AND revoked_at IS NULL AND COALESCE(valid_until, expires_at) > clock_timestamp()",
                        (approval_id,))).rowcount:
                    raise _Refused("approval")
        return None
    except _Refused as refusal:
        # A replayed write to a server that is also closing reports the closure: that is what an operator acts on.
        why = refusal.args[0] if refusal.args else "reservation"
        if why not in {"duplicate", "duplicate-uncertain", "duplicate-completed", "key-conflict", "reservation"}:
            return why
        fallback = why
    why = await db.fetch_one(
        f"""SELECT (SELECT p.status FROM principals p WHERE p.token = r.user_token) AS principal,
                  (SELECT COALESCE(s.lifecycle, 'OPERATING') FROM mcp_servers s WHERE s.id = r.server_id) AS lifecycle,
                  s.status AS server_status, {CATALOG_OK} AS catalog_ok,
                  EXISTS (SELECT 1 FROM user_server_suspensions x WHERE x.user_token=r.user_token
                           AND x.server_id=s.id AND x.resumed_at IS NULL
                           AND (x.expires_at IS NULL OR x.expires_at > clock_timestamp())) AS user_suspended,
                  EXISTS (SELECT 1 FROM org_server_suspensions x JOIN principals p ON p.token=r.user_token
                           WHERE x.org_unit_id=p.org_unit_id AND x.server_id=s.id AND x.resumed_at IS NULL) AS org_suspended,
                  (EXISTS (SELECT 1 FROM server_org_audiences g WHERE g.server_id=s.id)
                   AND NOT EXISTS (SELECT 1 FROM server_org_audiences g JOIN principals p ON p.token=r.user_token
                                    WHERE g.server_id=s.id AND g.org_unit_id=p.org_unit_id)) AS org_outside
             FROM call_reservations r JOIN mcp_servers s ON s.id=r.server_id
             WHERE r.request_id = %s AND r.released_at IS NULL AND r.expires_at > now()""",
        (request_id,))
    if not why:
        return fallback
    if why["principal"] != "active":
        return "principal"
    if why["lifecycle"] != "OPERATING":
        return "terminated"
    if why["server_status"] == "DISABLED":
        return "suspended"
    if why.get("user_suspended"):
        return "user-suspended"
    if why.get("org_suspended"):
        return "org-suspended"
    if why.get("org_outside"):
        return "org-audience"
    if not why["catalog_ok"]:
        return "contract"
    return fallback


async def uncertain(limit: int = 200, offset: int = 0) -> list[dict]:
    rows = await db.fetch_all(
        f"""SELECT i.request_id, i.user_token, p.display_name, i.server_id, i.tool_name, i.action,
                   i.attempted_at, i.decision_id
              FROM dispatch_intents i LEFT JOIN principals p ON p.token = i.user_token
             WHERE {UNSETTLED} ORDER BY i.attempted_at DESC, i.request_id DESC LIMIT %s OFFSET %s""", (limit, offset))
    return [{**row, "request_id": str(row["request_id"]), "attempted_at": row["attempted_at"].isoformat()}
            for row in rows]


async def uncertain_count(server_id: str | None = None, user_token: str | None = None, unledgered: bool = False,
                          fetch_one=None) -> int:
    row = await (fetch_one or db.fetch_one)(
        f"""SELECT count(*) AS n FROM dispatch_intents i
             WHERE {UNSETTLED} AND (%s::text IS NULL OR i.server_id = %s) AND (%s::text IS NULL OR i.user_token = %s)
               AND (NOT %s OR i.decision_id IS NULL)""",
        (server_id, server_id, user_token, user_token, unledgered))
    return int(row["n"])


async def resolve(request_id: str, outcome: str, actor: str, note: str) -> dict:
    """An administrator checked the downstream system and says whether the call took effect."""
    if outcome not in OUTCOMES:
        raise ValueError("확인 결과는 실행됨 또는 실행 안 됨이어야 합니다.")
    row = await db.fetch_one(
        f"""WITH closed AS (
              UPDATE dispatch_intents i SET state = %s, resolved_at = now(), resolved_by = %s, note = %s
               WHERE i.request_id = %s AND {UNSETTLED}
               RETURNING i.request_id, i.server_id, i.tool_name, i.state, i.resolved_at),
            freed AS (
              UPDATE call_reservations SET released_at = now()
               WHERE request_id IN (SELECT request_id FROM closed) AND released_at IS NULL)
            SELECT * FROM closed""", (OUTCOMES[outcome], actor, note.strip() or None, request_id))
    if not row:
        raise ValueError("이미 확인했거나 실행 확인이 필요한 호출이 아닙니다.")
    return {**row, "request_id": str(row["request_id"]), "resolved_at": row["resolved_at"].isoformat()}
