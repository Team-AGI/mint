"""A one-use high-risk approval (PAC-13) survives the PC's token renewal (QA-SA-019).

The PC broker renews the harness token every minute, so the retry after an administrator's approval comes
with another token id. The approval digest the Gateway stores and the one the policy recomputes must not
depend on it, and must still change with the arguments. When an OPA binary is at hand (OPA_BIN or ~/bin/opa),
the policy's own request_digest is compared with the Gateway's.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
from pathlib import Path

from app import pac

REGO = Path(__file__).resolve().parents[1] / "opa" / "pac15.rego"
DOCUMENT = {
    "request": {"id": "req-1", "approval_nonce": "nonce-1", "server_id": "docs", "feature_type": "tool",
                "feature_id": "share_document", "action": "x", "arguments": {"doc_id": "DOC-1001", "email": "kim@partner.example"},
                "targets": {"files": [], "commands": [], "recipients": []}, "data": {"class": "nonimportant"},
                "transfer": {"enabled": False, "destination_id": ""}, "environment": "production", "automated": False,
                "on_behalf_of": "", "high_risk": True},
    "facts": {"identity": {"user_id": "pj3", "agent_id": "gateway-broker", "session_id": "token-a"},
              "connection": {"endpoint_id": "docs", "final_target_id": "docs"}, "approval": {"baseline": "b1"},
              "transfer": {"final_destination_id": ""}},
}
failed = 0


def check(name: str, ok: bool, **detail) -> None:
    global failed
    failed += not ok
    print(json.dumps({"check": name, "ok": ok, **detail}, ensure_ascii=False))


first = pac.digest(DOCUMENT)
renewed = copy.deepcopy(DOCUMENT)
renewed["facts"]["identity"]["session_id"] = "token-b"
check("renewed token keeps the approval digest", pac.digest(renewed) == first)
changed = copy.deepcopy(DOCUMENT)
changed["request"]["arguments"]["email"] = "other@partner.example"
check("other arguments change the digest", pac.digest(changed) != first)
other_user = copy.deepcopy(DOCUMENT)
other_user["facts"]["identity"]["user_id"] = "pj4"
check("another requester changes the digest", pac.digest(other_user) != first)

opa = os.getenv("OPA_BIN") or shutil.which("opa") or str(Path.home() / "bin" / "opa")
if Path(opa).is_file():
    for label, document in (("first", DOCUMENT), ("renewed", renewed)):
        done = subprocess.run([opa, "eval", "-f", "json", "-d", str(REGO), "-I", "data.mcp.pac15.request_digest"],
                              input=json.dumps(document), capture_output=True, text=True, timeout=60)
        value = json.loads(done.stdout or "{}").get("result", [{}])[0].get("expressions", [{}])[0].get("value")
        check(f"policy digest equals the Gateway's ({label})", value == first, policy=value, gateway=first,
              stderr=done.stderr[-200:])
else:
    print(json.dumps({"check": "policy digest comparison", "skipped": "no OPA binary"}))

print(json.dumps({"title": "PAC-13 approval binding", "failed": failed}))
raise SystemExit(1 if failed else 0)
