"""Harnesses send unused optional arguments as null or empty ({"page": null}, {"labels": []}). Such a call stays inside
the approved arguments: an empty list or object gets a binding of its own, and a null value bound to null is valid.
A key that is absent still needs `optional`, and a value that differs from the bound one is still refused.
When an OPA binary is at hand (OPA_BIN or ~/bin/opa) the policy functions are evaluated."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from app import pac

REGO = Path(__file__).resolve().parents[1] / "opa" / "pac15.rego"
failed = 0


def check(name: str, ok: bool, **detail) -> None:
    global failed
    failed += not ok
    print(json.dumps({"check": name, "ok": ok, **detail}, ensure_ascii=False))


paths = {tuple(p): v for p, v in pac.leaves({"q": "x", "labels": [], "filter": {}, "page": None, "opts": {"size": 5}})}
check("an empty list and an empty object are leaves with their own path",
      paths.get(("labels",)) == [] and paths.get(("filter",)) == {}, paths=str(paths))
check("null and nested values keep their paths", ("page",) in paths and paths[("page",)] is None and paths.get(("opts", "size")) == 5)
check("arguments with no keys give no leaf (no binding with an empty path)", list(pac.leaves({})) == [])

opa = os.getenv("OPA_BIN") or shutil.which("opa") or str(Path.home() / "bin" / "opa")
if Path(opa).exists():
    def valid(arguments: dict, binding: dict) -> bool:
        out = subprocess.run([opa, "eval", "-f", "json", "-d", str(REGO), "-I",
                              "data.mcp.pac15.binding_valid(" + json.dumps(binding) + ")"],
                             input=json.dumps({"request": {"arguments": arguments}}), capture_output=True, text=True, check=True)
        result = json.loads(out.stdout).get("result") or []
        return bool(result and result[0]["expressions"][0]["value"] is True)

    scalar = lambda path, allowed: {"argument_path": path, "target_type": "scalar", "allowed_values": allowed}  # noqa: E731
    check("a null value bound to null is valid", valid({"page": None}, scalar(["page"], [None])))
    check("a null value is refused when the binding allows another value", not valid({"page": None}, scalar(["page"], [2])))
    check("an absent key is refused unless optional", not valid({}, scalar(["page"], [None])))
    check("an absent optional key stays valid", valid({}, {**scalar(["page"], [None]), "optional": True}))
    check("an empty list bound to the empty list is valid", valid({"labels": []}, scalar(["labels"], [[]])))
    check("a different value is still refused", not valid({"page": 3}, scalar(["page"], [None])))
else:
    print(json.dumps({"check": "opa binary not found, policy functions not evaluated", "ok": True}))

print(json.dumps({"title": "PAC null and empty arguments", "failed": failed}))
raise SystemExit(1 if failed else 0)
