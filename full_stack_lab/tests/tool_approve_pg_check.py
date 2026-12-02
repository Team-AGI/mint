"""A tool the approval left out can be approved later from the server page, on the reviewed definition only.

- It opens with the proposal's class (never raised) and a scope review, so the row turns enabled.
- A delete/send/run tool starts with the requester's own confirmation on every call (POL-E-20).
- A definition that differs from the one reviewed and pinned is refused; so are a short reason and a tool
  already approved.
"""
from __future__ import annotations

import asyncio
import uuid
from unittest.mock import AsyncMock, patch

from app import core, db, registry
from psycopg.types.json import Jsonb
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("미승인 도구 나중 승인")
SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}}
CATALOG = [{"name": "list_items", "description": "목록", "input_schema": SCHEMA},
           {"name": "delete_item", "description": "삭제", "input_schema": SCHEMA},
           {"name": "rename_item", "description": "이름 변경", "input_schema": SCHEMA}]


async def main() -> int:
    await apply_schema()
    intake = uuid.uuid4()
    proposal = {"tools": {"list_items": "r", "delete_item": "x", "rename_item": "w"}, "catalog": {"tools": CATALOG}}
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose, status, evidence)
           VALUES (%s,'emp-ta','qa-ta','https://github.com/example/qa-ta','stdio','시험 도구 승인','APPROVED',%s)""",
        (intake, Jsonb({"approval_proposal": proposal})))
    doc = registry.runtime()
    doc.setdefault("servers", {})["qa-ta"] = {
        "intake_id": str(intake), "tools": {"list_items": "r"}, "parameter_constraints": {},
        "tool_reviews": {"list_items": {"purpose": "목록", "action": "r"}}}
    doc.setdefault("contracts", {})["qa-ta"] = {"tools": {t["name"]: registry.tool_hashes(t) for t in CATALOG}}
    doc.setdefault("history", [])
    registry.save_runtime(doc)

    async def refused(tool, reason="시연에 필요"):
        try:
            await core.approve_tool("qa-ta", tool, reason, "lab-admin")
        except ValueError:
            return True
        return False

    with patch.object(registry, "sync", AsyncMock()):
        out = await core.approve_tool("qa-ta", "delete_item", "시연 뒤 정리에 필요", "lab-admin")
        spec = registry.runtime()["servers"]["qa-ta"]
        CHECKS.ok("제안 분류 그대로 승인", out["action"] == "x" and spec["tools"]["delete_item"] == "x", out=out)
        CHECKS.ok("범위 심사가 생겨 행이 열림", spec["tool_reviews"]["delete_item"]["action"] == "x")
        CHECKS.ok("삭제·전송·실행은 본인 확인으로 시작", spec["tool_reviews"]["delete_item"].get("confirm") is True)
        CHECKS.ok("인자 제약이 생김", "delete_item" in spec["parameter_constraints"])
        CHECKS.ok("이미 승인된 도구는 거부", await refused("delete_item"))
        CHECKS.ok("짧은 사유는 거부", await refused("rename_item", "짧"))
        doc = registry.runtime()
        doc["contracts"]["qa-ta"]["tools"]["rename_item"] = registry.tool_hashes({**CATALOG[2], "description": "바뀐 설명"})
        registry.save_runtime(doc)
        CHECKS.ok("검토 때와 다른 정의는 거부", await refused("rename_item"))
        CHECKS.ok("등록 때 없던 도구는 거부", await refused("drop_all"))
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
