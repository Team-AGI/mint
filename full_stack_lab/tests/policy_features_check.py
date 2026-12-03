"""Policy feature ledger: every one of the 90 policies is tied to a product feature, with coverage and evidence that exist."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE.parent / "gateway" / "app"
ROOT = HERE.parents[1]
AREAS = {"도입 심사", "등록·연결", "호출 통제", "기록·경보", "변경 관리", "종료·폐기"}
WHERES = {"#/intake", "#/servers", "#/servers?t=termination", "#/servers?t=supply", "#/activity", "#/activity?t=alerts",
          "#/activity?t=audit", "#/policy", "#/policy?t=exceptions", "#/connections", "#/people", "#/endpoints",
          "#/settings", "#/overview"}
APPLIES = {"all", "remote", "local", "write-tools", "exec-tools"}
COVERAGE = {"enforced", "recorded", "partial"}
KEBAB = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
failed = 0


def check(name: str, ok: bool, **detail) -> None:
    global failed
    failed += 0 if ok else 1
    print(json.dumps({"check": name, "ok": bool(ok), **({} if ok else detail)}, ensure_ascii=False))


def main() -> int:
    ledger = json.loads((APP / "policy_features.json").read_text(encoding="utf-8"))
    catalog = json.loads((APP / "organization_policies.json").read_text(encoding="utf-8"))
    policy_ids = {p["id"] for p in catalog["policies"]}
    features = ledger["features"]
    check("schema is 1", ledger.get("schema") == 1)
    ids = [f["id"] for f in features]
    check("feature ids are unique kebab-case", len(ids) == len(set(ids)) and all(KEBAB.fullmatch(i) for i in ids))
    check("feature count is 18 to 26", 18 <= len(features) <= 26, count=len(features))
    check("features carry every text field", all(all(isinstance(f.get(k), str) and f[k].strip() for k in
          ("name", "name_en", "summary", "summary_en")) for f in features))
    check("area values are allowed", all(f["area"] in AREAS for f in features), bad=[f["id"] for f in features if f["area"] not in AREAS])
    check("where values are allowed", all(f["where"] in WHERES for f in features), bad=[f["id"] for f in features if f["where"] not in WHERES])
    check("applies values are allowed", all(f["applies"] in APPLIES for f in features), bad=[f["id"] for f in features if f["applies"] not in APPLIES])
    entries = [(f["id"], pid, e) for f in features for pid, e in f["policies"].items()]
    check("coverage values are allowed", all(e["coverage"] in COVERAGE for _, _, e in entries),
          bad=[(f, p) for f, p, e in entries if e["coverage"] not in COVERAGE])
    unknown = sorted({p for _, p, _ in entries} - policy_ids)
    check("every ledger policy id exists in the catalog", not unknown, unknown=unknown)
    covered = {p for _, p, _ in entries}
    check("all 90 policies are covered", len(policy_ids) == 90 and covered >= policy_ids, missing=sorted(policy_ids - covered))
    counts = Counter(p for _, p, _ in entries)
    check("no policy appears in more than two features", max(counts.values()) <= 2, over=[p for p, n in counts.items() if n > 2])
    check("every entry has how and how_en", all(e["how"].strip() and e["how_en"].strip() for _, _, e in entries))
    check("partial entries state what remains outside", all(e["outside"].strip() and e["outside_en"].strip()
          for _, _, e in entries if e["coverage"] == "partial"), bad=[(f, p) for f, p, e in entries
          if e["coverage"] == "partial" and not (e["outside"].strip() and e["outside_en"].strip())])
    check("outside and outside_en are given together", all(bool(e["outside"].strip()) == bool(e["outside_en"].strip()) for _, _, e in entries))
    check("every entry has one to three evidence items", all(1 <= len(e["evidence"]) <= 3 for _, _, e in entries),
          bad=[(f, p) for f, p, e in entries if not 1 <= len(e["evidence"]) <= 3])
    bad = []
    for f, p, e in entries:
        for item in e["evidence"]:
            path, _, symbol = item.partition(":")
            file = ROOT / path
            if not file.is_file() or not symbol or symbol not in file.read_text(encoding="utf-8", errors="replace"):
                bad.append((f, p, item))
    check("evidence files exist and contain the named symbol", not bad, bad=bad)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
