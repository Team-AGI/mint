"""QA-SA-014·015·016 regressions on a real PostgreSQL.

- 014: a tool without behaviour hints whose name starts with a read verb is suggested as a read.
- 015: an administrator turns POL-E-20 confirmation on and off for one approved tool, without a scope form.
- 016: a PC-run (local:<id>) server is not exposed, and a server whose exposure cannot be told is not "checked".
"""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, patch

from app import classify, core, registry, self_confirm, vuln_scan
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("QA-SA 3차 수정")


async def main() -> int:
    await apply_schema()
    for name, expected in (("list_notes", "r"), ("get_note", "r"), ("searchNotes", "r"), ("resolve-library-id", "r"),
                           ("add_note", "w"), ("delete_note", "w"), ("update_note", "w"), ("listing_maker", "w")):
        CHECKS.ok(f"행위 제안 {name} → {expected}", core.suggested_action(None, name) == expected)
    CHECKS.ok("행위 힌트가 있으면 이름보다 힌트", core.suggested_action({"readOnlyHint": False, "destructiveHint": True}, "get_x") == "x"
              and core.suggested_action({"read_only_hint": True}, "add_x") == "r")

    doc = registry.runtime()
    doc.setdefault("servers", {})["qa-local"] = {
        "intake_id": "11111111-1111-1111-1111-111111111111", "tools": {"add_note": "w", "list_notes": "r"},
        "tool_reviews": {"add_note": {"purpose": "메모", "action": "w"}, "list_notes": {"purpose": "메모", "action": "r"}}}
    doc.setdefault("history", [])
    registry.save_runtime(doc)
    with patch.object(registry, "sync", AsyncMock()):
        on = await core.set_tool_confirm("qa-local", "add_note", True, "lab-admin")
        review_item = registry.runtime()["servers"]["qa-local"]["tool_reviews"]["add_note"]
        cls = classify.Classification("qa-local", "add_note", base_action="w", action="w")
        CHECKS.ok("본인 확인 켜기가 도구 검토에 저장됨", on["confirm"] is True and review_item.get("confirm") is True)
        CHECKS.ok("켠 도구는 본인 확인 대상", self_confirm.operation(cls, review_item) == "confirm")
        await core.set_tool_confirm("qa-local", "add_note", False, "lab-admin")
        review_item = registry.runtime()["servers"]["qa-local"]["tool_reviews"]["add_note"]
        CHECKS.ok("끄면 키가 사라져 승인 범위가 처음과 같음", "confirm" not in review_item)
        try:
            await core.set_tool_confirm("qa-local", "unknown_tool", True, "lab-admin")
            CHECKS.ok("범위가 없는 도구는 거부", False)
        except ValueError:
            CHECKS.ok("범위가 없는 도구는 거부", True)

    CHECKS.ok("PC 실행 서버는 비노출", vuln_scan.exposure({"deployment": "local", "transport": "streamable-http",
                                                           "endpoint": "local:qa-local"}) is False)
    CHECKS.ok("공급자 서버는 노출", vuln_scan.exposure({"deployment": "provider", "endpoint": "https://mcp.example.com/mcp"}) is True)
    row = {"server_id": "qa-unknown", "deployment": "remote", "endpoint": "", "sbom_status": "IMPORTED",
           "scan_status": "DONE", "source_match": True, "inventory": []}
    check, _ = await vuln_scan.check_server(row, None, set(), {}, asyncio.Semaphore(1))
    CHECKS.ok("노출을 모르면 점검 완료가 아님", check["status"] != "checked" and "외부 노출" in (check["reason"] or ""),
              check=json.loads(json.dumps(check, default=str)))
    row_local = {**row, "server_id": "qa-local", "deployment": "local", "endpoint": "local:qa-local"}
    check, _ = await vuln_scan.check_server(row_local, None, set(), {}, asyncio.Semaphore(1))
    CHECKS.ok("패키지 없는 로컬 서버는 점검 완료", check["status"] == "checked" and check["exposed"] is False, check=check)
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
