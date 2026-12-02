"""Time-bound exceptions to the POL-E-17 window document limit.

An exception raises one number (the window document limit) for one person, server and tool until it ends
or is revoked. It skips no other check. A row past its end time simply stops matching, so expiry needs no job.
"""
from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

from psycopg.types.json import Jsonb

from . import db, registry, review
from .alert_store import emit_alert

POLICY = "POL-E-17"
LIMIT_CEILING = 1_000_000  # same ceiling as a reviewed tool limit (review.normalize_tool_reviews)
MIN_REASON = 10
CHOICES = (10, 60, 240, 1440, 7 * 1440, 30 * 1440)
ROLES = ("data_owner", "security_admin")
KIND = "policy-exception"


def max_days() -> int:
    try:
        return min(30, max(1, int(os.getenv("POLICY_EXCEPTION_MAX_DAYS", "7"))))
    except ValueError:
        return 7


def allowed_minutes() -> list[int]:
    return [m for m in CHOICES if m <= max_days() * 1440]


async def live(user_token: str, server_id: str, tool: str) -> dict | None:
    """The exception in force for this person, server and tool, with its limit; None when there is none."""
    row = await db.fetch_one(
        """SELECT id, terms, ends_at FROM policy_exceptions
            WHERE user_token=%s AND server_id=%s AND tool=%s AND revoked_at IS NULL
              AND starts_at <= now() AND ends_at > now() ORDER BY starts_at DESC LIMIT 1""", (user_token, server_id, tool))
    if not row:
        return None
    limit = (row["terms"] or {}).get("window_document_limit")
    return {"id": str(row["id"]), "limit": limit, "ends_at": row["ends_at"]} if type(limit) is int else None


async def grant(admin: dict, *, user_id: str, server_id: str, tool: str, limit: int, minutes: int,
                reason: str, approver_role: str) -> dict:
    """Give an exception. Raises ValueError for a request outside what an exception may do, and
    review.NotIndependent when the approver is the person it is for (unless the single-operator root)."""
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON:
        raise ValueError(f"사유를 {MIN_REASON}자 이상 적으세요.")
    if approver_role not in ROLES:
        raise ValueError("승인 주체는 자료 소유 부서 또는 보안 관리자여야 합니다.")
    if minutes not in allowed_minutes():
        raise ValueError("허용되지 않는 기간입니다.")
    if type(limit) is not int or not 1 <= limit <= LIMIT_CEILING:
        raise ValueError(f"문서 수 한도는 1 이상 {LIMIT_CEILING:,} 이하여야 합니다.")
    person = await db.fetch_one("SELECT token, user_id FROM principals WHERE user_id=%s AND status='active'", (user_id,))
    if not person:
        raise ValueError("사용 중인 직원 계정이 아닙니다.")
    if tool not in registry.approved_tools(server_id):
        raise ValueError("승인된 서버의 도구가 아닙니다.")
    scope = {"policy_id": POLICY, "user_id": user_id, "server_id": server_id, "tool": tool}
    await review.require_independent(KIND, KIND, f"{user_id}/{server_id}/{tool}", admin["principal"], person["token"], scope,
                                     actor_user=admin.get("user_id"), applicant_user=person["user_id"])
    solo_forced = await review.same_person(admin["principal"], person["token"]) and review.solo_mode_enabled()
    contract = await db.fetch_one(
        "SELECT approved_schema_hash, approved_description_hash FROM mcp_tools WHERE server_id=%s AND name=%s", (server_id, tool)) or {}
    exception_id = uuid.uuid4()
    ends = datetime.now(UTC) + timedelta(minutes=minutes)
    terms = {"window_document_limit": limit, "contract": [contract.get("approved_schema_hash"), contract.get("approved_description_hash")]}
    async with db.transaction() as connection:
        await connection.execute(
            """UPDATE policy_exceptions SET revoked_at=now(), revoked_by=%s, revoked_reason='새 예외로 대체'
                WHERE user_token=%s AND server_id=%s AND tool=%s AND revoked_at IS NULL AND ends_at > now()""",
            (admin["principal"], person["token"], server_id, tool))
        await connection.execute(
            """INSERT INTO policy_exceptions(id,policy_id,user_token,server_id,tool,terms,reason,approved_by,approver_role,solo_forced,ends_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (exception_id, POLICY, person["token"], server_id, tool, Jsonb(terms), reason, admin["principal"], approver_role, solo_forced, ends))
        await review.record_event(KIND, "approved", KIND, exception_id, admin["principal"], applicant=person["token"], reason=reason,
                                  scope={**scope, "window_document_limit": limit, "minutes": minutes,
                                         "approver_role": approver_role, "solo_forced": solo_forced}, connection=connection)
    await emit_alert(KIND, KIND, exception_id, {"server_id": server_id, "tool_name": tool, "policy_id": POLICY,
                                                "user_id": user_id, "ends_at": ends.isoformat()})
    return {"id": str(exception_id), "ends_at": ends, "solo_forced": solo_forced}


async def revoke(admin: dict, exception_id: str, reason: str) -> bool:
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON:
        raise ValueError(f"회수 사유를 {MIN_REASON}자 이상 적으세요.")
    async with db.transaction() as connection:
        row = await (await connection.execute(
            """UPDATE policy_exceptions SET revoked_at=now(), revoked_by=%s, revoked_reason=%s
                WHERE id=%s AND revoked_at IS NULL AND ends_at > now() RETURNING user_token""",
            (admin["principal"], reason, exception_id))).fetchone()
        if not row:
            return False
        await review.record_event(KIND, "recorded", KIND, exception_id, admin["principal"], applicant=row["user_token"],
                                  reason=reason, scope={"policy_id": POLICY}, connection=connection)
    return True


async def listing(state: str) -> list[dict]:
    live_now = "revoked_at IS NULL AND ends_at > now()"
    rows = await db.fetch_all(
        f"""SELECT e.id, e.policy_id, p.user_id, p.display_name, a.display_name AS approver_name, e.server_id, e.tool, e.terms, e.reason, e.approved_by,
                   e.approver_role, e.solo_forced, e.starts_at, e.ends_at, e.revoked_at, e.revoked_by, e.revoked_reason,
                   (SELECT count(*) FROM decisions d WHERE d.exception_id = e.id::text) AS calls
              FROM policy_exceptions e JOIN principals p ON p.token = e.user_token LEFT JOIN principals a ON a.token = e.approved_by
             WHERE {'' if state == 'active' else 'NOT '}({live_now}) ORDER BY e.starts_at DESC LIMIT 200""")
    return [{**row, "server_name": (registry.server(row["server_id"]) or {}).get("display_name") or row["server_id"]} for row in rows]
