"""POL-E-17 through core.execute_call: documents delivered inside a time window are counted from the ledger."""
from __future__ import annotations

import json
from unittest.mock import patch

from app import db, review, volume
from read_scope_support import Lab, add_person
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("POL-E-17 window volume")


def answer(count: int):
    return {"content": [{"type": "text", "text": json.dumps([{"n": i} for i in range(count)])}], "is_error": False}


async def main() -> int:
    await apply_schema()
    for token in ("emp-a", "emp-b", "emp-c"):
        await add_person(token, f"{token}@lab.test")
    lab = Lab()
    reviewed = {"search": {"window_document_limit": 100, "window_minutes": 10}}
    lab.add("docs-int", {"deployment": "provider", "data_class": "nonimportant", "tool_reviews": reviewed},
            {"search": "r", "other": "r"})
    lab.add("wiki-pub", {"deployment": "provider", "data_class": "public"}, {"search": "r"})
    size = {"n": 40}
    lab.answers[("docs-int", "search")] = lambda _: answer(size["n"])
    lab.answers[("docs-int", "other")] = lambda _: answer(40)
    lab.answers[("wiki-pub", "search")] = lambda _: answer(40)
    with lab.patches():
        async def call(token, server="docs-int", tool="search"):
            before = lab.calls_to(server)
            result = await lab.call(token, server, tool, {"q": "x"})
            return result, lab.calls_to(server) - before

        result, sent = await call("emp-a")
        CHECKS.ok("first answer inside the limit is delivered", result["decision"] == "Allow" and sent == 1 and result["result"])
        row = await db.fetch_one("SELECT result_preview->>'items' AS n FROM decisions WHERE user_token='emp-a' AND policy_id='LAB-ALLOW'")
        CHECKS.ok("delivered document count is kept in the audit row", row and row["n"] == "40", row=row)
        result, sent = await call("emp-a")
        CHECKS.ok("second answer still inside (80 of 100)", result["decision"] == "Allow" and sent == 1)
        result, sent = await call("emp-a")
        CHECKS.ok("answer that would pass the limit is withheld", result["decision"] == "Block" and result["policy_id"] == "POL-E-17"
                  and result["result"] is None and sent == 1 and result["upstream_executed"] and "120" in result["reason"],
                  reason=result["reason"])
        size["n"] = 20
        result, sent = await call("emp-a")
        CHECKS.ok("withheld answer did not use the window: 80 + 20 reaches exactly the limit", result["decision"] == "Allow" and sent == 1)
        result, sent = await call("emp-a")
        CHECKS.ok("full window refuses before the call is sent", result["decision"] == "Block" and result["policy_id"] == "POL-E-17"
                  and sent == 0 and not result["upstream_executed"], reason=result["reason"])
        result, sent = await call("emp-b")
        CHECKS.ok("another person has a window of their own", result["decision"] == "Allow" and sent == 1)
        result, sent = await call("emp-a", tool="other")
        CHECKS.ok("another tool has a window of its own", result["decision"] == "Allow" and sent == 1)

        async def broken(*args, **kwargs):
            raise RuntimeError("ledger down")
        with patch.object(volume, "used", broken):
            result, sent = await call("emp-c")
            CHECKS.ok("window cannot be read: internal data is not delivered", result["decision"] == "Block"
                      and result["policy_id"] == "POL-E-17" and sent == 0, policy=result["policy_id"])
            result, sent = await call("emp-c", "wiki-pub")
            CHECKS.ok("window cannot be read: public material still flows", result["decision"] == "Allow" and sent == 1)
        with patch.object(volume, "delivered_items", lambda _: None):
            result, sent = await call("emp-c")
            CHECKS.ok("answer cannot be counted: internal answer withheld", result["decision"] == "Block"
                      and result["policy_id"] == "POL-E-17" and result["result"] is None and sent == 1, policy=result["policy_id"])
            result, sent = await call("emp-c", "wiki-pub")
            CHECKS.ok("answer cannot be counted: public answer delivered", result["decision"] == "Allow" and result["result"], policy=result["policy_id"])

    CHECKS.ok("uncountable shapes are None", volume.delivered_items(None) is None and volume.delivered_items({"content": "x"}) is None
              and volume.delivered_items({"content": [{"type": "text", "text": "plain"}]}) == 1)
    CHECKS.ok("defaults apply without a review", volume.terms({}) == (5000, 10))
    CHECKS.ok("reviewed terms win", volume.terms(reviewed["search"]) == (100, 10))
    tools = {"search": "r"}
    base = {"purpose": "문서 조회", "asset": "사내 문서"}
    normalized = review.normalize_tool_reviews(tools, {"search": {**base, "window_document_limit": 300, "window_minutes": 30}}, "admin")
    CHECKS.ok("review keeps the window terms", normalized["search"]["window_document_limit"] == 300
              and normalized["search"]["window_minutes"] == 30)
    CHECKS.ok("review without terms stays unchanged", "window_document_limit" not in review.normalize_tool_reviews(tools, {"search": base}, "admin")["search"])
    for bad in (0, -1, "5", True, 2_000_000):
        try:
            review.normalize_tool_reviews(tools, {"search": {**base, "window_document_limit": bad}}, "admin")
            CHECKS.ok(f"review refuses limit {bad!r}", False)
        except ValueError:
            CHECKS.ok(f"review refuses limit {bad!r}", True)
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
