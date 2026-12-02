"""Per-tool window volume (POL-E-17) saved after approval: stored, listed as an override, enforced, cleared."""
from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

from app import core, db, organization_policy, registry
from read_scope_support import Lab, add_person
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("tool window volume")
SERVER = "docs-int"


def answer(count: int):
    return {"content": [{"type": "text", "text": json.dumps([{"n": i} for i in range(count)])}], "is_error": False}


async def refused(coro) -> str | None:
    try:
        await coro
    except ValueError as exc:
        return str(exc)
    return None


async def main() -> int:
    await apply_schema()
    await add_person("emp-a", "emp-a@lab.test")
    doc = registry.runtime()
    doc.setdefault("servers", {})[SERVER] = {
        "intake_id": "11111111-1111-1111-1111-111111111111", "tools": {"search": "r", "save": "w"},
        "tool_reviews": {"search": {"purpose": "조회", "action": "r"}, "save": {"purpose": "저장", "action": "w"}}}
    doc.setdefault("history", [])
    registry.save_runtime(doc)

    with patch.object(registry, "sync", AsyncMock()):
        saved = await core.set_tool_window_volume(SERVER, "search", 1, 30, "adm-1")
        item = registry.runtime()["servers"][SERVER]["tool_reviews"]["search"]
        CHECKS.ok("limit and minutes are stored in the tool review", saved["window_document_limit"] == 1
                  and item["window_document_limit"] == 1 and item["window_minutes"] == 30)
        CHECKS.ok("the change is in the approval ledger", await db.fetch_one(
            "SELECT 1 AS n FROM approval_events WHERE kind='tool-window-volume' AND target_id=%s AND actor='adm-1'", (SERVER,)))
        rows = await organization_policy.tunables()
        window = next(r for r in rows if r["key"] == "window_documents")
        CHECKS.ok("the tunable tab lists it as a tool-level override", window["overrides"]["count"] == 1
                  and "1건 / 30분" in json.dumps(window["overrides"], ensure_ascii=False), got=window["overrides"])

        await core.set_tool_window_volume(SERVER, "search", 5, None, "adm-1")
        item = registry.runtime()["servers"][SERVER]["tool_reviews"]["search"]
        CHECKS.ok("blank minutes clears only that key", item["window_document_limit"] == 5 and "window_minutes" not in item)
        await core.set_tool_window_volume(SERVER, "search", None, None, "adm-1")
        item = registry.runtime()["servers"][SERVER]["tool_reviews"]["search"]
        CHECKS.ok("both blank returns to the default", "window_document_limit" not in item and "window_minutes" not in item
                  and item == {"purpose": "조회", "action": "r"})
        CHECKS.ok("limit 0 refused", "문서 수 한도" in (await refused(core.set_tool_window_volume(SERVER, "search", 0, None, "adm-1")) or ""))
        CHECKS.ok("minutes over a day refused", "시간창" in (await refused(core.set_tool_window_volume(SERVER, "search", 1, 1441, "adm-1")) or ""))
        CHECKS.ok("tool without a reviewed scope refused", await refused(core.set_tool_window_volume(SERVER, "nope", 1, 1, "adm-1")) is not None)
        try:
            await core.set_tool_window_volume("nope", "search", 1, 1, "adm-1")
            CHECKS.ok("unknown server raises LookupError", False)
        except LookupError:
            CHECKS.ok("unknown server raises LookupError", True)

        await core.set_tool_window_volume(SERVER, "search", 60, 10, "adm-1")

    lab = Lab()
    lab.add("docs-lab", {"deployment": "provider", "data_class": "nonimportant",
                         "tool_reviews": {"search": {"window_document_limit": 60, "window_minutes": 10}}}, {"search": "r"})
    lab.answers[("docs-lab", "search")] = lambda _: answer(40)
    with lab.patches():
        first = await lab.call("emp-a", "docs-lab", "search", {"q": "x"})
        second = await lab.call("emp-a", "docs-lab", "search", {"q": "x"})
        CHECKS.ok("a saved limit of 60 delivers 40 and withholds the next 40", first["decision"] == "Allow"
                  and second["decision"] == "Block" and second["policy_id"] == "POL-E-17")
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
