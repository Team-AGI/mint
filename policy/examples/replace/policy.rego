package mcp.authz

import rego.v1

decision := {
    "decision": "Block",
    "policy_id": "ORG-DEFAULT-001",
    "reason": "조직 실행 정책의 기본 차단",
    "restrictions": {},
    "policy_version": data.policy_ledger["ORG-DEFAULT-001"].version,
    "policy_set_version": data.policy_set.version,
}
