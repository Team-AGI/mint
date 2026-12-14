"""Observation mode: the first decision and the recheck right before dispatch use one rule (core.monitor_lets_through).
A finding observed on the first pass is not blocked again at dispatch; always-enforced findings, now including an
expired approval, are blocked in both places; enforcement mode is untouched."""
from __future__ import annotations

import ast
import json
from pathlib import Path

from app import core

failed = 0


def check(name: str, ok: bool) -> None:
    global failed
    failed += not ok
    print(json.dumps({"check": name, "ok": ok}, ensure_ascii=False))


verdict = lambda decision, pid, conflicts=None: {"decision": decision, "policy_id": pid, "conflicts": conflicts or []}  # noqa: E731
check("an observed approval rule lets the call through", core.monitor_lets_through("monitor", verdict("Approval", "P-VOLUME-001")))
check("an observed block lets the call through", core.monitor_lets_through("monitor", verdict("Block", "P-DLP-001")))
check("an expired approval is enforced while observing", not core.monitor_lets_through("monitor", verdict("Block", "P-APPROVAL-EXPIRY-001")))
check("an always-enforced conflict is enforced", not core.monitor_lets_through(
    "monitor", verdict("Alert", "P-SHADOW-001", [{"decision": "Block", "policy_id": "PAC-01"}])))
check("an allow needs nothing", not core.monitor_lets_through("monitor", verdict("Allow", "P-AUTHZ-ALLOW-001")))
check("enforcement mode never relaxes", not core.monitor_lets_through("enforce", verdict("Block", "P-DLP-001")))

tree = ast.parse((Path(core.__file__)).read_text(encoding="utf-8"))
upstream = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_call_upstream")
execute = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "execute_call")
uses = lambda fn: any(isinstance(c, ast.Call) and getattr(c.func, "id", "") == "monitor_lets_through" for c in ast.walk(fn))  # noqa: E731
check("the dispatch recheck applies the rule", uses(upstream))
check("the first decision applies the same rule", uses(execute))
print(json.dumps({"title": "observation mode", "failed": failed}))
raise SystemExit(1 if failed else 0)
