"""POL-E-22: a write that already completed is answered again from its stored result, never run twice.

The request identifier is the idempotency key the client put in the tools/call `_meta`, or, when it
sent none, the (server, tool, arguments) fingerprint. Rows belong to one principal and are only read
for that principal.
"""
from __future__ import annotations

import re
from typing import Any

from psycopg.types.json import Jsonb

from . import db, dispatch

CONFLICT_REASON = "같은 요청 식별자로 다른 작업을 요청해 실행하지 않았습니다. 새 작업이면 새 식별자로 요청하세요."
REPLAY_REASON = "같은 요청의 기존 결과를 돌려줬습니다."


def explicit_key(meta: Any) -> str | None:
    """The client's idempotency key from `_meta`: idempotency_key, idempotencyKey or a namespaced form of it."""
    if not isinstance(meta, dict):
        return None
    for name, value in meta.items():
        if (re.sub(r"[^a-z]", "", str(name).lower()).endswith("idempotencykey")
                and isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip()):
            return str(value).strip()[:256]
    return None


async def lookup(user_token: str, fingerprint: str, key: str | None) -> tuple[str, dict | None]:
    """("replay", row) · ("conflict", row) · ("none", None). Expired rows do not exist."""
    wanted = ([f"id:{key}"] if key else []) + [f"fp:{fingerprint}"]
    rows = await db.fetch_all(
        """SELECT replay_key, fingerprint, request_id, result, masked_types FROM call_replays
            WHERE user_token=%s AND replay_key = ANY(%s) AND expires_at > now()""", (user_token, wanted))
    by_key = {row["replay_key"]: row for row in rows}
    for name in wanted:
        row = by_key.get(name)
        if row:
            return ("replay" if row["fingerprint"] == fingerprint else "conflict"), row
    return "none", None


async def keep(user_token: str, fingerprint: str, key: str | None, request_id: str, server_id: str, tool: str,
               result: dict, masked_types: list[str], storable) -> None:
    await db.execute(
        """INSERT INTO call_replays(user_token, replay_key, fingerprint, request_id, server_id, tool_name,
                                    result, masked_types, expires_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s, now() + make_interval(secs => %s))
           ON CONFLICT (user_token, replay_key) DO UPDATE SET fingerprint=EXCLUDED.fingerprint,
             request_id=EXCLUDED.request_id, server_id=EXCLUDED.server_id, tool_name=EXCLUDED.tool_name,
             result=EXCLUDED.result, masked_types=EXCLUDED.masked_types, created_at=now(),
             expires_at=EXCLUDED.expires_at""",
        (user_token, f"id:{key}" if key else f"fp:{fingerprint}", fingerprint, request_id, server_id, tool,
         Jsonb(storable(result)), Jsonb(masked_types), dispatch.IDEMPOTENCY_TTL_SECONDS))


async def cleanup() -> None:
    await db.execute("DELETE FROM call_replays WHERE expires_at <= now()")
