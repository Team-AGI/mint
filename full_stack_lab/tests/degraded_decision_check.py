"""Degraded decisions while the policy engine cannot be reached (P-CONTROL-DEGRADED-001): which calls qualify.

An approved read with no destination, no sensitive or cross-server marker, the approved contract and arguments,
inside its approval period and the call ceilings qualifies; changing any one of those makes it not qualify. Only a
failure to reach the engine counts as an outage; an answer the gateway cannot use does not."""
from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta

import httpx

from app import core

failed = 0


def check(name: str, ok: bool, **detail) -> None:
    global failed
    failed += not ok
    print(json.dumps({"check": name, "ok": ok, **detail}, ensure_ascii=False))


NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
GOOD = {
    "tool": {"server": "docs", "name": "search", "action": "r", "base_action": "r"},
    "destinations": [],
    "request": {"dlp": [], "pii_types": [], "untrusted_markers": [], "sequence_flags": [], "flow_sources": []},
    "contract": {**{k: True for k in core.DEGRADED_CONTRACT}, "critical_vulnerabilities": 0, "lifecycle": "OPERATING",
                 "approval_valid_until": (NOW + timedelta(days=30)).isoformat()},
    "context": {"recent_calls": 3, "call_limit": 60, "active_calls": 1, "concurrency_limit": 4, "duplicate_in_flight": False},
    "pac": {"facts": {
        "approval": {"status": "APPROVED", "data_scopes": [{"asset_id": "docs:search", "grade": "nonimportant"}],
                     "valid_until_ns": int((NOW + timedelta(days=30)).timestamp() * 1e9)},
        **{k: {"verified": True} for k in ("identity", "auth", "connection", "catalog_feature", "data")},
        "parameters": {"verified": True, "schema_valid": True},
        "revocation": {"verified": True, "user": False, "agent": False, "server": False, "feature": False, "approval": False},
        "classification": {"high_risk": False, "transfer_required": False, "on_behalf_of": False}}},
}


def changed(path: list, value):
    doc = copy.deepcopy(GOOD)
    node = doc
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return doc


def main() -> int:
    check("an approved read with nothing the engine alone checks qualifies", core.degraded_gap(GOOD, NOW) == "")
    for name, path, value in (
            ("a write", ["tool", "action"], "w"),
            ("a read the classifier raised to a write", ["tool", "base_action"], "x"),
            ("a call naming a destination", ["destinations"], [{"host": "example.com", "category": "external"}]),
            ("a personal-data finding", ["request", "pii_types"], ["KR_RRN"]),
            ("a secret finding", ["request", "dlp"], ["gitleaks:generic-api-key"]),
            ("untrusted content", ["request", "untrusted_markers"], ["instruction"]),
            ("a read after an important read elsewhere", ["request", "flow_sources"], ["other-server"]),
            ("a changed tool schema", ["contract", "schema_hash_match"], False),
            ("a supplier no longer approved", ["contract", "supplier_approved"], False),
            ("an unallowed endpoint", ["contract", "endpoint_allowed"], False),
            ("critical vulnerabilities", ["contract", "critical_vulnerabilities"], 2),
            ("a server being terminated", ["contract", "lifecycle"], "TERMINATING"),
            ("an expired approval", ["contract", "approval_valid_until"], (NOW - timedelta(minutes=1)).isoformat()),
            ("arguments outside the approved schema", ["pac", "facts", "parameters", "schema_valid"], False),
            ("arguments outside the approved scope", ["pac", "facts", "parameters", "verified"], False),
            ("an unverified identity", ["pac", "facts", "identity", "verified"], False),
            ("a revoked approval", ["pac", "facts", "revocation", "approval"], True),
            ("no approval", ["pac", "facts", "approval", "status"], "UNAPPROVED"),
            ("a high-risk call", ["pac", "facts", "classification", "high_risk"], True),
            ("the call ceiling reached", ["context", "recent_calls"], 60),
            ("the concurrency ceiling passed", ["context", "active_calls"], 5),
            ("the same call already in flight", ["context", "duplicate_in_flight"], True)):
        check(f"{name} does not qualify", core.degraded_gap(changed(path, value), NOW) != "")

    request = httpx.Request("POST", "http://opa:8181/v1/data/mcp/authz/decision")
    check("a refused connection is an outage", core.engine_unreachable(httpx.ConnectError("refused", request=request)))
    check("a timeout is an outage", core.engine_unreachable(httpx.ReadTimeout("slow", request=request)))
    check("a 503 is an outage", core.engine_unreachable(httpx.HTTPStatusError("x", request=request, response=httpx.Response(503, request=request))))
    check("a 400 is not an outage", not core.engine_unreachable(httpx.HTTPStatusError("x", request=request, response=httpx.Response(400, request=request))))
    check("an unusable answer is not an outage", not core.engine_unreachable(RuntimeError("OPA returned an invalid decision contract")))

    print(json.dumps({"title": "degraded decision conditions", "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
