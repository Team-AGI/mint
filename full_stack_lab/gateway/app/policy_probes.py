"""Synthetic execution-policy inputs shared by deployment and runtime checks."""

import copy


def self_test_cases(base: dict, *, mode: str = "default") -> list[dict]:
    cases = []
    for name, patch, decision, policy in (
        ("normal", {}, "Allow", "P-AUTHZ-ALLOW-001"),
        ("new-tool", {"contract": {"registered": False}}, "Block", "MCP-REGISTRY-001"),
        ("unapproved-connection", {"principal": {"shadow_endpoints": 1}}, "Alert", "MCP-SHADOW-001"),
        ("unapproved-listener", {"principal": {"shadow_listeners": 1}}, "Alert", "MCP-SHADOW-002"),
        ("call-burst", {"resource": {"data_class": "important"}, "context": {"recent_important": 10, "important_limit": 10}},
         "Approval", "P-VOLUME-001"),
        ("repeated-denials", {"context": {"recent_blocks": 5, "block_limit": 5}}, "Alert", "P-ANOMALY-001"),
    ):
        value = copy.deepcopy(base)
        for key, fields in patch.items():
            value[key] = {**value.get(key, {}), **fields}
        value["synthetic"] = True
        expected = {} if mode == "replace" else {"decision": decision, "policy_id": policy}
        cases.append({"name": name, "input": value, "expected": expected})
    return cases
