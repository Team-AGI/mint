"""PAC-13 and the single root operator (ROOT_SOLO_APPROVAL, on by default). The console lets root approve its own
high-risk request and records it as forced execution; the policy must accept that approval instead of refusing the
retry forever. Anyone else approving their own request, or a root approval of another person's request marked solo,
stays as before. Needs an OPA binary (OPA_BIN or ~/bin/opa); the gateway side is read from pac.py."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGO = ROOT / "opa" / "pac15.rego"
failed = 0


def check(name: str, ok: bool, **detail) -> None:
    global failed
    failed += not ok
    print(json.dumps({"check": name, "ok": ok, **detail}, ensure_ascii=False))


source = (ROOT / "gateway" / "app" / "pac.py").read_text(encoding="utf-8")
check("the gateway states solo root only in solo mode, for an active root approving root's own call",
      '"solo_root": bool(review.solo_mode_enabled() and reviewer and reviewer["user_id"] == "root"' in source
      and 'principal.get("user_id") == "root")' in source)

opa = os.getenv("OPA_BIN") or shutil.which("opa") or str(Path.home() / "bin" / "opa")
if Path(opa).exists():
    def independent(approval: dict, requester: str) -> bool:
        out = subprocess.run([opa, "eval", "-f", "json", "-d", str(REGO), "-I",
                              "data.mcp.pac15.approver_independent(" + json.dumps(approval) + ")"],
                             input=json.dumps({"facts": {"identity": {"user_id": requester}}}), capture_output=True, text=True, check=True)
        result = json.loads(out.stdout).get("result") or []
        return bool(result and result[0]["expressions"][0]["value"] is True)

    check("another administrator's approval is independent", independent({"approver_id": "admin-2"}, "emp-1"))
    check("an employee-admin approving their own call is refused", not independent({"approver_id": "admin-2", "solo_root": False}, "admin-2"))
    check("the solo root approving its own call is accepted", independent({"approver_id": "root", "solo_root": True}, "root"))
    check("root approving its own call without solo mode is refused", not independent({"approver_id": "root", "solo_root": False}, "root"))
    check("solo is not a pass for anyone else approving their own call",
          not independent({"approver_id": "admin-2", "solo_root": True}, "admin-2"))
else:
    print(json.dumps({"check": "opa binary not found, policy functions not evaluated", "ok": True}))

print(json.dumps({"title": "PAC-13 solo root approval", "failed": failed}))
raise SystemExit(1 if failed else 0)
