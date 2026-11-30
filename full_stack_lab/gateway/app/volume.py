"""POL-E-17: documents returned to one person by one tool inside a time window.

The count of what was delivered is kept in the audit row (result_preview.items), so the window sum is a
query over the ledger and needs no table of its own. A call is refused before dispatch when the window is
already full, and its answer is withheld when adding it would pass the limit.
"""
from __future__ import annotations

import os

from . import classify, db

# One call returns at most MAX_RESULT_ITEMS (1000); five full answers in ten minutes is far above what a
# person reads and is what a scripted extraction reaches within seconds.
DEFAULT_LIMIT = int(os.getenv("WINDOW_DOCUMENT_LIMIT", "5000"))
DEFAULT_MINUTES = int(os.getenv("WINDOW_MINUTES", "10"))


def terms(tool_review: dict) -> tuple[int, int]:
    """Reviewed window_document_limit / window_minutes of this tool, else the defaults."""
    return (tool_review.get("window_document_limit") or DEFAULT_LIMIT, tool_review.get("window_minutes") or DEFAULT_MINUTES)


async def used(user_token: str, server_id: str, tool: str, minutes: int) -> int:
    row = await db.fetch_one(
        """SELECT COALESCE(SUM(CASE WHEN jsonb_typeof(result_preview->'items')='number'
                                    THEN (result_preview->>'items')::bigint END), 0) AS n
             FROM decisions WHERE user_token=%s AND server_id=%s AND tool_name=%s AND upstream_executed
              AND created_at > now() - make_interval(mins => %s)""", (user_token, server_id, tool, minutes))
    return int(row["n"])


def delivered_items(result) -> int | None:
    """Documents in an answer, or None when the answer has no shape to count."""
    if not isinstance(result, dict) or not isinstance(result.get("content"), list):
        return None
    return classify.result_items(result)


def fails_closed(data_class: str) -> bool:
    # ponytail: public material is counted when it can be, but an unreadable counter never stops it.
    return data_class != "public"


def full_reason(count: int, limit: int, minutes: int) -> str:
    return (f"최근 {minutes}분 동안 이 도구로 받은 문서가 {count}건으로 한도 {limit}건에 이르러 조회하지 않았습니다. "
            "잠시 후 다시 시도하거나 업무상 더 필요하면 자료 소유 부서에 한도 조정을 요청하세요.")


def over_reason(count: int, added: int, limit: int, minutes: int) -> str:
    return (f"이번 결과 {added}건을 더하면 최근 {minutes}분 조회량이 {count + added}건으로 한도 {limit}건을 넘어 결과를 전달하지 않았습니다. "
            "범위를 좁혀 다시 조회하거나 자료 소유 부서에 한도 조정을 요청하세요.")


UNAVAILABLE = "조회량을 집계하지 못해 결과를 전달하지 않았습니다. 잠시 후 다시 시도하거나 관리자에게 문의하세요."
