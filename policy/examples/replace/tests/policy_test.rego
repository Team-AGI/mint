package mcp.authz_test

import rego.v1

test_default_block if {
    result := data.mcp.authz.decision with input as {}
    result.decision == "Block"
    result.policy_id == "ORG-DEFAULT-001"
}
