"""POL-E-20: the requester's own confirmation of a deleting, sharing or outbound-sending call.

An administrator's approval says the call may be made; this says the person who asked still wants
exactly this call. The harness that made it cannot answer, so the request waits in the console and is
decided there by the same person's session. A confirmation is bound to the server, tool, operation,
target, recipient and a hash of all arguments; it is spent by one dispatch and lapses after VALID_MINUTES.
Reads are never asked.
"""
from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime

from psycopg.types.json import Jsonb

from . import classify, db, review
from .contract import canonical_hash

POLICY_ID = "POL-E-20"
REQUEST_MINUTES = 30  # time to reach the console; a confirmed request is then valid VALID_MINUTES
VALID_MINUTES = 10  # long enough for the agent's retry, short enough that a stale yes does not linger
SENSITIVE_KEY = re.compile(r"(?i)pass(?:word|wd)?|pwd|secret|token|api[_-]?key|credential|authorization|private[_-]?key")
DELETE_WORDS = {"delete", "remove", "drop", "destroy", "purge", "erase", "truncate", "unlink", "rm", "rmdir", "wipe"}
SHARE_WORDS = {"share", "unshare", "grant", "invite", "publish", "chmod", "chown", "collaborator", "collaborators"}
OPERATION_LABEL = {"delete": "삭제", "share": "공유·권한 부여", "transfer": "외부 전송", "confirm": "본인 확인 지정 도구"}
REASON = {
    "pending": "본인 확인이 필요합니다. MINT 직원 화면의 확인 요청에서 작업 내용을 확인한 뒤 다시 요청하세요.",
    "mismatch": "확인한 작업과 요청 내용이 달라 실행하지 않았습니다. MINT 직원 화면의 확인 요청에서 바뀐 내용을 다시 확인한 뒤 요청하세요.",
}
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def confirm_url() -> str:
    return os.getenv("CONSOLE_PUBLIC_URL", "http://localhost:8000").rstrip("/") + "/workspace#/my?t=confirm"


def operation(cls: classify.Classification, tool_review: dict) -> str | None:
    """The kind of sensitive call this is, or None. A tool approved as read-only is never asked."""
    if tool_review.get("confirm"):
        return "confirm"
    if cls.base_action == "r":
        return None
    words = {word.lower() for word in _WORD.findall(cls.tool)}
    if words & DELETE_WORDS:
        return "delete"
    if words & SHARE_WORDS:
        return "share"
    if any(d.external for d in cls.destinations) and cls.action in {"w", "x"}:
        return "transfer"
    # Execution tools (x without a delete or share name) are not in the policy: deletion, sharing and
    # external sending only. A destructive tool with another name is marked by review (confirm).
    return None


TARGET_KEYS = ("path", "file_path", "filepath", "file", "uri", "url", "document_id", "doc_id", "id", "name",
               "repo", "repository", "key", "target")


def target_of(cls: classify.Classification, arguments: dict) -> str:
    """The main thing acted on. A server with its own extractor names it; any other is read from the usual argument names."""
    if cls.primary.kind not in {"service", "unknown"}:
        return cls.primary.id
    for key in TARGET_KEYS:
        if isinstance(arguments.get(key), (str, int)) and str(arguments[key]).strip():
            return str(arguments[key])
    return cls.primary.id


def bind(cls: classify.Classification, op: str, arguments: dict) -> dict:
    """What a confirmation is tied to; compared as a whole, so one changed value is a different request."""
    return {"server_id": cls.server, "tool": cls.tool, "operation": op, "target": target_of(cls, arguments)[:300],
            "recipient": ", ".join(sorted({d.value for d in cls.destinations}))[:300],
            "arguments_sha256": canonical_hash(arguments)}


def _shown(key: str, value) -> str:
    """One argument for the person to read: secrets are hidden, long values are cut (the screen folds them)."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if SENSITIVE_KEY.search(key) or set(classify.dlp_scan(text)) & (set(classify.SECRET_PATTERNS) | {"password-assignment"}):
        return "(비밀정보로 탐지되어 가림)"
    return text if len(text) <= 1000 else text[:1000] + f"… (전체 {len(text)}자)"


def display(cls: classify.Classification, arguments: dict) -> dict:
    return {"summary": cls.summary(), "arguments": [{"name": str(k)[:80], "value": _shown(str(k), v)}
                                                    for k, v in list(arguments.items())[:20]]}


_MATCH = """user_token=%s AND server_id=%s AND tool_name=%s AND operation=%s AND target=%s
            AND recipient=%s AND arguments_sha256=%s"""


def _key(user_token: str, bound: dict) -> tuple:
    return (user_token, bound["server_id"], bound["tool"], bound["operation"], bound["target"],
            bound["recipient"], bound["arguments_sha256"])


def _record(bound: dict) -> dict:
    # The ledger keeps the hash and the target, never the arguments themselves.
    return {k: bound[k] for k in ("server_id", "tool", "operation", "target", "recipient", "arguments_sha256")}


async def gate(user_token: str, cls: classify.Classification, tool_review: dict,
               arguments: dict) -> tuple[str | None, str | None]:
    """(state, confirmation id). state None: not a sensitive call. "confirmed": a live confirmation for exactly
    this request was spent and the call may run. "pending": nothing confirmed yet, a request is waiting.
    "mismatch": the person confirmed something else for this tool; the changed request waits as a new one."""
    op = operation(cls, tool_review)
    if not op:
        return None, None
    bound = bind(cls, op, arguments)
    key = _key(user_token, bound)
    async with db.transaction() as connection:
        await connection.execute(
            "UPDATE self_confirmations SET status='EXPIRED' WHERE user_token=%s AND status IN ('PENDING','CONFIRMED') AND expires_at<=now()",
            (user_token,))
        spent = await (await connection.execute(
            f"""UPDATE self_confirmations SET status='USED', used_at=now()
                 WHERE id=(SELECT id FROM self_confirmations WHERE {_MATCH} AND status='CONFIRMED' AND expires_at>now()
                            ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id""", key)).fetchone()
        if spent:
            await review.record_event("self-confirm-use", "recorded", "self-confirmation", spent["id"], user_token,
                                      applicant=user_token, scope=_record(bound), connection=connection)
            return "confirmed", str(spent["id"])
        waiting = await (await connection.execute(
            f"SELECT id FROM self_confirmations WHERE {_MATCH} AND status='PENDING' ORDER BY created_at LIMIT 1", key)).fetchone()
        if waiting:
            return "pending", str(waiting["id"])
        changed = await (await connection.execute(
            """SELECT id FROM self_confirmations WHERE user_token=%s AND server_id=%s AND tool_name=%s
                  AND status='CONFIRMED' LIMIT 1""", (user_token, bound["server_id"], bound["tool"]))).fetchone()
        created = await (await connection.execute(
            """INSERT INTO self_confirmations(user_token, server_id, tool_name, operation, target, recipient,
                       arguments_sha256, display, expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s, now() + make_interval(mins => %s)) RETURNING id""",
            (*key, Jsonb(display(cls, arguments)), REQUEST_MINUTES))).fetchone()
        scope = _record(bound)
        if changed:
            await review.record_event("self-confirm-mismatch", "refused", "self-confirmation", changed["id"], user_token,
                                      applicant=user_token, reason="확인한 값과 요청 값이 다름",
                                      scope={**scope, "new_request": str(created["id"])}, connection=connection)
        await review.record_event("self-confirm", "recorded", "self-confirmation", created["id"], user_token,
                                  applicant=user_token, reason="본인 확인 요청", scope=scope, connection=connection)
        return ("mismatch" if changed else "pending"), str(created["id"])


async def mine(user_token: str) -> list[dict]:
    return await db.fetch_all(
        """SELECT id, server_id, tool_name, operation, target, recipient, display, created_at, decided_at, expires_at,
                  CASE WHEN status IN ('PENDING','CONFIRMED') AND expires_at<=now() THEN 'EXPIRED' ELSE status END AS status
             FROM self_confirmations WHERE user_token=%s
            ORDER BY (status='PENDING' AND expires_at>now()) DESC, created_at DESC LIMIT 50""", (user_token,))


async def decide(confirmation_id: str, actor: str, decision: str) -> dict:
    """Only the person the request belongs to decides it. ValueError: unknown or already closed;
    PermissionError: someone else tried (recorded)."""
    async with db.transaction() as connection:
        row = await (await connection.execute(
            "SELECT * FROM self_confirmations WHERE id=%s FOR UPDATE", (confirmation_id,))).fetchone()
        if not row:
            raise ValueError("확인 요청을 찾을 수 없습니다.")
        if not await review.same_person(row["user_token"], actor, connection=connection):
            await review.record_event("self-confirm", "refused", "self-confirmation", row["id"], actor,
                                      applicant=row["user_token"], reason="요청자 본인이 아닌 확인 시도",
                                      scope={"tool": row["tool_name"], "server_id": row["server_id"]}, connection=connection)
            return {"forbidden": True}
        if row["status"] != "PENDING" or row["expires_at"] <= datetime.now(UTC):
            raise ValueError("이미 처리됐거나 만료된 확인 요청입니다.")
        confirm = decision == "confirm"
        done = await (await connection.execute(
            """UPDATE self_confirmations SET status=%s, decided_at=now(),
                      expires_at=CASE WHEN %s THEN now() + make_interval(mins => %s) ELSE expires_at END
                WHERE id=%s RETURNING id, status, expires_at""",
            ("CONFIRMED" if confirm else "REJECTED", confirm, VALID_MINUTES, row["id"]))).fetchone()
        await review.record_event("self-confirm", "approved" if confirm else "rejected", "self-confirmation", row["id"],
                                  actor, applicant=row["user_token"], reason="본인 확인" if confirm else "본인 거절",
                                  scope={k: row[k] for k in ("server_id", "tool_name", "operation", "target", "recipient",
                                                             "arguments_sha256")}, connection=connection)
        return {"id": str(done["id"]), "status": done["status"], "expires_at": done["expires_at"]}
