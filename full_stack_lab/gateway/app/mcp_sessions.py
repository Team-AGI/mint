"""Inbound MCP session bindings and append-only termination events."""
from __future__ import annotations

import hashlib
from collections import OrderedDict

from . import db


def _digest(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()


# While the database is down a session is judged by what this process last saw of it: bindings the database confirmed
# (or that were made here), dropped on any termination. Sessions bound during the outage are written once it answers.
_bound: OrderedDict[str, tuple] = OrderedDict()
_unsaved: dict[str, tuple] = {}
BOUND_LIMIT = 10000


def _remember(digest: str, principal: str, device_id: str | None, server_id: str | None) -> None:
    _bound[digest] = (principal, device_id, server_id)
    _bound.move_to_end(digest)
    while len(_bound) > BOUND_LIMIT:
        _bound.popitem(last=False)


async def _insert(session_id: str, principal: str, jti: str, device_id: str | None, server_id: str | None) -> None:
    await db.execute(
        """INSERT INTO mcp_client_sessions(session_hash,principal,token_jti,device_id,server_id)
           VALUES (%s,%s,%s,%s,%s) ON CONFLICT (session_hash) DO NOTHING""",
        (_digest(session_id), principal, jti, device_id, server_id))


async def register(session_id: str, principal: str, jti: str, device_id: str | None,
                   server_id: str | None) -> None:
    from . import db_outage
    if not db_outage.down():
        try:
            await _insert(session_id, principal, jti, device_id, server_id)
        except Exception as exc:
            if not db_outage.is_outage(exc):
                raise
        else:
            _remember(_digest(session_id), principal, device_id, server_id)
            return
    _unsaved[session_id] = (principal, jti, device_id, server_id)
    _remember(_digest(session_id), principal, device_id, server_id)


async def save_unsaved() -> int:
    """Write the bindings made while the database was down."""
    saved = 0
    for session_id, binding in list(_unsaved.items()):
        await _insert(session_id, *binding)
        _unsaved.pop(session_id, None)
        saved += 1
    return saved


async def active(session_id: str, principal: str, device_id: str | None, server_id: str | None) -> bool:
    from . import db_outage
    digest = _digest(session_id)
    if not db_outage.down():
        try:
            if session_id in _unsaved:
                await _insert(session_id, *_unsaved.pop(session_id))
            found = bool(await db.fetch_one(
                """SELECT 1 FROM mcp_client_sessions
                    WHERE session_hash=%s AND principal=%s
                      AND device_id IS NOT DISTINCT FROM %s
                      AND server_id IS NOT DISTINCT FROM %s
                      AND terminated_at IS NULL""",
                (digest, principal, device_id, server_id)))
        except Exception as exc:
            if not db_outage.is_outage(exc):
                raise
        else:
            if found:
                _remember(digest, principal, device_id, server_id)
            else:
                _bound.pop(digest, None)
            return found
    return _bound.get(digest) == (principal, device_id, server_id)


def forget(session_id: str) -> None:
    _bound.pop(_digest(session_id), None)
    _unsaved.pop(session_id, None)


# A cut-over relationship's refusals stay under its own policy, which is what the termination
# evidence (decommission._post_cutover) counts; every other ended session was revoked (PAC-14).
_ENDED_POLICY = {"termination": "MCP-DECOMM-001"}


async def refusal(session_id: str) -> dict | None:
    """Why `active()` refused a session, as record_connection_denial arguments. None: never bound."""
    from . import db_outage
    if db_outage.down():
        return None
    try:
        row = await db.fetch_one(
            "SELECT terminated_at, termination_reason FROM mcp_client_sessions WHERE session_hash=%s",
            (_digest(session_id),))
    except Exception as exc:
        if db_outage.is_outage(exc):
            return None
        raise
    if not row:
        return None
    if row["terminated_at"]:
        return {"policy_id": _ENDED_POLICY.get(row["termination_reason"], "PAC-14"),
                "reason": "종료된 MCP 세션의 재사용을 차단했습니다.", "summary": "종료된 MCP 세션 차단"}
    return {"policy_id": "PAC-04", "reason": "다른 사용자·엔드포인트·서버 경로에 결속된 MCP 세션을 차단했습니다.",
            "summary": "MCP 세션 결속 불일치 차단"}


async def terminate(*, reason: str, principal: str | None = None, device_id: str | None = None,
                    server_id: str | None = None, session_id: str | None = None) -> int:
    filters, values = ["terminated_at IS NULL"], []
    for column, value in (("principal", principal), ("device_id", device_id), ("server_id", server_id),
                          ("session_hash", _digest(session_id) if session_id else None)):
        if value is not None:
            filters.append(f"{column}=%s")
            values.append(value)
    async with db.transaction() as connection:
        result = await connection.execute(
            f"UPDATE mcp_client_sessions SET terminated_at=now(), termination_reason=%s WHERE {' AND '.join(filters)}",
            (reason, *values))
        count = result.rowcount
        await connection.execute(
            """INSERT INTO mcp_session_events(reason,principal,device_id,server_id,session_hash,sessions_closed)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (reason, principal, device_id, server_id, _digest(session_id) if session_id else None, count))
    _bound.clear()  # only once the termination is on record: a failed one leaves the sessions as they were
    return count
