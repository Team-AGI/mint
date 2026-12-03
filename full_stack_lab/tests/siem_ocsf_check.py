"""SIEM events use OCSF 1.4 classes; identifiers can be pseudonymized; no payload or free text leaves."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

from app import siem
from termination_lab_support import Checks

CHECKS = Checks("SIEM OCSF classes")
NOW = datetime(2026, 12, 3, 1, 2, 3, tzinfo=timezone.utc)
CHAIN = "a" * 64


def decision(kind="Allow", action="r", **extra):
    return {"id": 7, "created_at": NOW, "request_id": "r-1", "trace_id": "t-1", "user_token": "alice", "server_id": "srv1",
            "tool_name": "read_file", "action": action, "decision": kind, "policy_id": "POL-O-18", "upstream_attempted": True,
            "upstream_executed": False, "prev_sha256": "b" * 64, "entry_sha256": CHAIN, **extra}


def refused(source, row):
    try:
        siem.event(source, row)
    except ValueError:
        return True
    return False


os.environ.pop("SIEM_PSEUDONYMIZE", None)
e = siem.event("decisions", decision())
CHECKS.ok("decision is API Activity", (e["class_uid"], e["category_uid"], e["activity_id"], e["type_uid"]) == (6003, 6, 2, 600302), event=e)
CHECKS.ok("plain identifiers", e["actor"]["user"]["uid"] == "alice" and e["api"] == {"operation": "read_file", "service": {"name": "srv1"}}
          and e["policy"] == {"uid": "POL-O-18"} and e["metadata"]["correlation_uid"] == "t-1")
CHECKS.ok("uid keeps the old formula", e["metadata"]["uid"] == f"mint:decisions:7:{CHAIN}")
CHECKS.ok("activity from action class", [siem.event("decisions", decision(action=a))["type_uid"] for a in ("r", "w", "x", None)] == [600302, 600303, 600399, 600399])
table = {k: (siem.event("decisions", decision(k))["action_id"], siem.event("decisions", decision(k))["disposition_id"])
         for k in ("Allow", "Alert", "Restrict", "Approval", "Block")}
CHECKS.ok("action and disposition per decision", table == {"Allow": (1, 1), "Alert": (1, 19), "Restrict": (1, 99), "Approval": (2, 99), "Block": (2, 2)}, table=table)
CHECKS.ok("unknown decision refused", refused("decisions", decision("Maybe")))
CHECKS.ok("bad policy id becomes null", siem.event("decisions", decision(policy_id="x y"))["policy"]["uid"] is None)

os.environ["SIEM_PSEUDONYMIZE"] = "1"
p = siem.event("decisions", decision())
ids = [p["actor"]["user"]["uid"], p["api"]["operation"], p["api"]["service"]["name"], p["resources"][0]["uid"], p["metadata"]["correlation_uid"]]
CHECKS.ok("pseudonymized identifiers are SHA-256", all(re.fullmatch(r"[0-9a-f]{64}", i) for i in ids)
          and p["actor"]["user"]["uid"] == siem.reference("alice") and p["metadata"]["uid"] == e["metadata"]["uid"])
approval = {"id": 3, "created_at": NOW, "kind": "tool-approved", "outcome": "approved", "target_kind": "server", "target_id": "srv1", "actor": "admin1"}
a = siem.event("approval_events", approval)
CHECKS.ok("approval is Entity Management", (a["class_uid"], a["category_uid"], a["type_uid"], a["activity_name"], a["status_id"]) == (3004, 3, 300499, "tool-approved", 1)
          and a["actor"]["user"]["uid"] == siem.reference("admin1") and a["entity"] == {"uid": siem.reference("srv1"), "type": "server"})
os.environ.pop("SIEM_PSEUDONYMIZE")
alert = {"id": 5, "created_at": NOW, "kind": "new-tool", "origin": "lab", "origin_id": "o1", "synthetic": False}
f = siem.event("ops_alerts", alert)
CHECKS.ok("alert is Detection Finding", (f["class_uid"], f["category_uid"], f["type_uid"], f["activity_id"], f["status_id"]) == (2004, 2, 200401, 1, 1)
          and f["finding_info"]["types"] == ["new-tool"] and f["finding_info"]["title"] == "new-tool")
CHECKS.ok("synthetic alert refused", refused("ops_alerts", {**alert, "synthetic": True}))
CHECKS.ok("naive timestamp refused", refused("decisions", decision(created_at=datetime(2026, 12, 3))))
text = json.dumps([e, p, a, f])
CHECKS.ok("no argument or payload keys", not any(k in text for k in ("request_payload", "arguments", "result_preview", "reason", "error", "restrictions")))
raise SystemExit(CHECKS.finish())
