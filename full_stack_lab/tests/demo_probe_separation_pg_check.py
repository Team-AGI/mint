"""QA-DEMO-009: termination probe calls are marked and kept out of business call statistics."""
from __future__ import annotations

from app import activity, core
from read_scope_support import Lab, add_person
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("probe separation")


async def main() -> int:
    await apply_schema()
    await add_person("emp-a", "emp-a@lab.test")
    lab = Lab()
    lab.add("docs-pub", {"deployment": "provider", "data_class": "public"}, {"search": "r"})
    lab.answers[("docs-pub", "search")] = lambda _: {"content": [{"type": "text", "text": "ok"}], "is_error": False}
    with lab.patches():
        for _ in range(3):
            await lab.call("emp-a", "docs-pub", "search", {"q": "x"})
        for _ in range(2):
            await core.execute_call({"server_id": "docs-pub", "tool": "search", "arguments": {"q": "x"}, "user_token": "emp-a",
                                     "client": {"agent": "termination-probe", "task_id": "case-1"}})
    everything = await activity.analysis()
    business = await activity.analysis(source="business")
    checks = await activity.analysis(source="check")
    CHECKS.ok("without a source filter every call counts (audit view unchanged)", everything["total"] == 5, total=everything["total"])
    CHECKS.ok("business statistics leave the probes out", business["total"] == 3, total=business["total"])
    CHECKS.ok("probes show as a separate count", checks["total"] == 2, total=checks["total"])
    feed = await activity.recent(source="business")
    CHECKS.ok("business list has no probe rows", len(feed["rows"]) == 3 and all(r["source"] == "business" for r in feed["rows"]))
    own = await activity.recent(user_token="emp-a", source="business")
    CHECKS.ok("employee own calls leave probes out, including the unfiltered total", own["filtered_total"] == 3 and own["total"] == 3,
              filtered=own["filtered_total"], total=own["total"])
    marked = await activity.recent(source="check")
    CHECKS.ok("probe rows are marked with their source", len(marked["rows"]) == 2 and all(r["source"] == "check" for r in marked["rows"]))
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
