"""Policy behavior categories and adjustable values: 90 policies classified, tunables read from the running gateway."""
from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

from app import core, endpoint_plane, main, organization_policy, registry
from termination_lab_support import Checks

CHECKS = Checks("policy behaviors")
ROOT = Path(__file__).resolve().parents[2]
EXPECTED = {"adoption": 10, "auth": 23, "scope": 8, "input": 4, "transfer": 4, "volume": 5, "high_impact": 3, "change": 15, "record": 9, "end": 9}
JIT_TARGETS = {"POL-E-17"}


def rego_approvers() -> dict[str, str]:
    text = (ROOT / "policy" / "pac" / "catalog.rego").read_text(encoding="utf-8")
    return dict(re.findall(r'"(POL-[A-Z]-\d\d)": \{.*?"exception_approver": "(\w+)"', text))


def ledger_patches(servers: dict, mode: str = "enforce", activation: bool = True):
    return (patch.object(core, "opa_document", AsyncMock(return_value={})), patch.object(main.db, "fetch_one", AsyncMock(return_value=None)),
            patch.object(main.db, "fetch_all", AsyncMock(return_value=[])), patch.object(main, "policy_deployment_evidence", AsyncMock(return_value=None)),
            patch.object(registry, "servers", lambda: servers), patch.object(core, "enforcement_mode", AsyncMock(return_value=mode)),
            patch.object(endpoint_plane, "endpoint_settings", AsyncMock(return_value={"auto_activate": activation})))


async def main_check() -> int:
    catalog = organization_policy.catalog()
    policies = catalog["policies"]
    CHECKS.ok("catalog is available with 90 policies", catalog["source_state"] == "available" and len(policies) == 90)
    keys = ("behavior", "applies_to", "exception", "jit", "tunables")
    CHECKS.ok("every policy carries the five new fields", all(all(k in p for k in keys) for p in policies))
    ids = {b["id"] for b in catalog["behaviors"]}
    CHECKS.ok("every behavior is a defined category", all(p["behavior"] in ids for p in policies) and len(ids) == 10)
    counts = {b: sum(1 for p in policies if p["behavior"] == b) for b in ids}
    CHECKS.ok("category totals match the design and add up to 90", counts == EXPECTED and sum(counts.values()) == 90, counts=counts)
    CHECKS.ok("applies_to holds only r, w, x", all(set(p["applies_to"]) <= {"r", "w", "x"} and isinstance(p["applies_to"], list) for p in policies))
    by = {p["id"]: p for p in policies}
    CHECKS.ok("call-time policies name their tool actions", by["POL-E-17"]["applies_to"] == ["r"] and by["POL-E-22"]["applies_to"] == ["w"]
              and by["POL-E-20"]["applies_to"] == ["w", "x"] and by["POL-E-21"]["applies_to"] == ["w", "x"] and by["POL-E-23"]["applies_to"] == ["r", "w", "x"])
    call_time = {"POL-I-03", "POL-I-10", "POL-O-19"}
    CHECKS.ok("adoption, change and end policies are not call-time", all(not p["applies_to"] for p in policies if p["id"][4] in "IOD" and p["id"] not in call_time))
    CHECKS.ok("per-policy exceptions follow the design", by["POL-I-10"]["behavior"] == "high_impact" and by["POL-E-06"]["behavior"] == "auth" and by["POL-E-09"]["behavior"] == "scope")
    approvers = rego_approvers()
    CHECKS.ok("rego catalog lists all 90 approvers", len(approvers) == 90)
    CHECKS.ok("exception equals the rego exception_approver for every policy", all(p["exception"] == approvers[p["id"]] for p in policies))
    CHECKS.ok("exception values are the three known ones", {p["exception"] for p in policies} <= set(organization_policy.EXCEPTION_APPROVERS))
    CHECKS.ok("jit is true exactly for the time-limited exception targets", {p["id"] for p in policies if p["jit"]} == JIT_TARGETS)
    defs = {t["key"]: t for t in organization_policy.behaviors()["tunables"]}
    CHECKS.ok("each tunable has name, where and when", all(t["name"] and t["where"] and t["when"] for t in defs.values()) and len(defs) == 16)
    CHECKS.ok("policy tunables point at defined values", all(k in defs for p in policies for k in p["tunables"]))
    CHECKS.ok("tunable policy lists and policy tunable keys agree", all((k in by[i]["tunables"]) for k, t in defs.items() for i in t["policies"])
              and all(p["id"] in defs[k]["policies"] for p in policies for k in p["tunables"]))
    with patch.object(organization_policy, "behaviors", lambda: {"behaviors": [], "tunables": [], "policies": {}}):
        plain = organization_policy.catalog()
    CHECKS.ok("without the behavior file the list still loads unchanged", plain["source_state"] == "available" and len(plain["policies"]) == 90
              and "behavior" not in plain["policies"][0])
    CHECKS.ok("the policy bundle does not include the display file", "policy_behaviors.json" not in core.POLICY_BUNDLE)

    servers = {"docs": {"tools": {"search": "r", "export": "w"}, "intake_id": "x", "allowed_principals": ["emp-1"],
                        "tool_reviews": {"search": {"window_document_limit": 100, "window_minutes": 30, "confirm": False},
                                         "export": {"confirm": True, "mask": True, "grade": "public"}},
                        "blocked_tools": ["old"]},
               "wiki": {"tools": {"read": "r"}, "intake_id": "y", "allowed_principals": ["*"], "tool_reviews": {"read": {}}}}
    with patch.object(registry, "servers", lambda: servers), patch.object(registry, "allowed_principals", lambda s: servers[s]["allowed_principals"]), \
            patch.object(core, "enforcement_mode", AsyncMock(return_value="monitor")), \
            patch.object(endpoint_plane, "endpoint_settings", AsyncMock(return_value={"auto_activate": False})):
        values = {t["key"]: t for t in await organization_policy.tunables()}
        CHECKS.ok("all 16 values are reported", len(values) == 16)
        CHECKS.ok("global values come from the running gateway", values["call_limit"]["current"] == f"{core.RATE_LIMIT_CALLS}회 / {core.RATE_LIMIT_WINDOW_SECONDS}초"
                  and values["concurrency_limit"]["current"] == f"{core.CONCURRENCY_LIMIT}건" and values["window_documents"]["current"] == "5000건 / 10분",
                  call=values["call_limit"]["current"])
        CHECKS.ok("approval windows list one use, 10 and 30 minutes", values["approval_window"]["current"] == "1회 · 10분 · 30분")
        CHECKS.ok("enforcement mode and new-PC activation come from settings", values["enforcement"]["current"] == "관찰" and values["endpoint_activation"]["current"] == "관리자 확인 후")
        window = values["window_documents"]["overrides"]
        CHECKS.ok("tool-level window replaces the default and is counted", window["count"] == 1 and window["items"][0] == {"server_id": "docs", "server_name": "docs", "tool": "search", "value": "100건 / 30분"}, window=window)
        scope = values["tool_scope"]["overrides"]
        CHECKS.ok("tool scope overrides list blocked and reviewed tools", scope["count"] == 2 and {i["tool"] for i in scope["items"]} == {"export", "old"}
                  and next(i for i in scope["items"] if i["tool"] == "export")["value"] == "본인 확인 · 가림", scope=scope)
        audience = values["audience"]["overrides"]
        CHECKS.ok("narrowed audiences are counted, open ones are not", audience["count"] == 1 and audience["items"][0]["server_id"] == "docs")
        CHECKS.ok("values without tool-level form have none", values["call_limit"]["overrides"] == {"count": 0, "items": []})
    with patch.object(registry, "servers", dict), patch.object(core, "enforcement_mode", AsyncMock(side_effect=RuntimeError("db down"))):
        down = {t["key"]: t for t in await organization_policy.tunables()}
        CHECKS.ok("a failed settings lookup blanks only those two values", down["enforcement"]["current"] is None and down["endpoint_activation"]["current"] is None
                  and down["call_limit"]["current"] is not None)

    patches = ledger_patches({})
    for p in patches:
        p.start()
    try:
        for mode in ("default", "overlay", "replace", "unexpected"):
            with patch.dict(main.os.environ, MINT_POLICY_MODE=mode):
                ledger = await main.policy_ledger_view(user={"principal": "root"})
            CHECKS.ok(f"configured source {mode}", ledger["configured_mode"] == (None if mode == "unexpected" else mode))
        CHECKS.ok("the ledger response carries tunables and the merged catalog", len(ledger["tunables"]) == 16 and ledger["organization"]["policies"][0]["behavior"]
                  and ledger["organization"]["behaviors"])
        with patch.object(organization_policy, "tunables", AsyncMock(side_effect=ValueError("bad"))):
            broken = await main.policy_ledger_view(user={"principal": "root"})
        CHECKS.ok("a failing value lookup leaves the rest of the ledger intact", broken["tunables"] == [] and len(broken["organization"]["policies"]) == 90)
    finally:
        for p in patches:
            p.stop()
    return CHECKS.finish()


if __name__ == "__main__":
    sys.exit(asyncio.run(main_check()))
