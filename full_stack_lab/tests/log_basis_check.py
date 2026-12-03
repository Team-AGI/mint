"""Every log names the policy it rests on: each runtime rule a decision can record and each kind of recorded
action maps to existing team policies, so no row in the console is left without a governing policy."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gateway"))
from app import organization_policy  # noqa: E402

results = []


def check(name: str, ok: bool, **detail) -> None:
    results.append(ok)
    print(json.dumps({"check": name, "ok": ok, **({"detail": detail} if detail and not ok else {})}, ensure_ascii=False))


policies = {p["id"] for p in organization_policy.catalog()["policies"]}
rules = json.loads((ROOT / "opa" / "policy_ledger.json").read_text(encoding="utf-8"))["policy_ledger"]
basis = organization_policy.rule_basis()
check("every runtime rule names a policy", not [r for r in rules if not basis.get(r)], missing=[r for r in rules if not basis.get(r)])
bad = sorted({i for ids in [*basis.values(), *organization_policy.EVENT_BASIS.values()] for i in ids} - policies)
check("every basis is an existing policy", not bad, unknown=bad)

source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "gateway" / "app").glob("*.py"))
recorded = set(re.findall(r'record_event\(\s*"([a-z0-9-]+)"', source))
missing = sorted(recorded - set(organization_policy.EVENT_BASIS))
check("every recorded action kind names a policy", not missing, missing=missing)

console = (ROOT / "gateway" / "app" / "agent_static" / "console.js").read_text(encoding="utf-8")
block = console[console.index("const REVIEW_KIND"):]
block = block[:block.index("};")]
shown = set(re.findall(r'"([a-z0-9-]+)":', block))
missing = sorted(shown - set(organization_policy.EVENT_BASIS))
check("every action kind the console names has a policy", not missing, missing=missing)



def keys(name: str) -> set:
    rest = console[console.index(f"const {name} = {{"):]
    return set(re.findall(r'"?([a-z][a-z0-9-]+)"?:', rest[:rest.index("};")]))


missing = sorted(keys("ALERT_KIND") - keys("SIGNAL_BASIS"))
check("every alert kind names a policy", not missing, missing=missing)

print(json.dumps({"title": "log basis", "checks": len(results), "failed": [i for i, ok in enumerate(results) if not ok]}))
sys.exit(0 if all(results) else 1)
