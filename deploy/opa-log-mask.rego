package system.log

# The health and policy views read whole catalog documents on each verification.
# Keep the lookup event and decision ID without copying the document into stdout.
mask contains "/result" if {
	input.path in {"authorization", "restrictions", "egress", "policy_set", "policy_ledger", "residency"}
}

# POL-E-28: a call decision's input carries the call's arguments. The decision log keeps the decision ID,
# path and result; the input stays in the gateway's minimized ledger row only.
mask contains "/input" if {
	startswith(input.path, "mcp/")
}
