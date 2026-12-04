# 경계 입력 회귀 시험. 2026-12-04 독립 감사가 경계 입력 48건을 OPA로 판정해 찾은 허용 20건
# (정책 취지 위반 14건, 입력 계약 위반 6건)을 막는지와 그 대조 입력이 그대로 통과하는지 본다.
# 시험 이름의 xNN은 감사 사례 ID(X01~X43)다. 이름 규칙: test_xNN_block_* / test_xNN_pass_*.
package mcp.pol.boundary_test

import data.mcp.pol.call
import data.mcp.pol.connect
import data.mcp.pol.intake
import data.mcp.pol.lib
import data.mcp.pol.ops
import data.mcp.pol.resource
import rego.v1

now := 1793000000000000000

day := 86400000000000

until := now + day

admin_ok := {"status": "approved", "approved_by": "admin-1", "approved_by_role": "security_admin", "not_after_ns": until}

owner_ok := {"status": "approved", "approved_by": "owner-1", "approved_by_role": "data_owner", "not_after_ns": until}

tools := {
	"search": {
		"state": "active", "approved_contract_sha256": "c1", "document_scoped": true, "roots": ["/srv/data"],
		"result_limit": {"max_items": 50, "max_bytes": 100000}, "window_document_limit": 200,
	},
	"mail": {
		"state": "active", "approved_contract_sha256": "c2", "sensitive": true, "requires_confirmation": true,
		"egress_hosts": ["mail.partner.com"],
	},
	"fetch": {
		"state": "active", "approved_contract_sha256": "c4", "fetches_url": true,
		"url_destinations": ["docs.vendor.com"], "window_document_limit": 200,
	},
	"export": {"state": "retired"},
}

server(state) := {
	"state": state, "identity": "sha256:srv", "approval": admin_ok,
	"launch": {"executable": "/opt/mcp/srv", "args": ["--stdio"], "env": {"MODE": "ro"}, "sha256": "abc"},
	"permissions": ["fs:read:/srv/data"],
	"auth_servers": [{"address": "https://idp.corp", "id": "corp-idp"}], "metadata_hosts": ["idp.corp"],
	"approved_scopes": ["repo:read"], "prompts": {"summarize": {"sha256": "p1"}}, "tools": tools,
}

grant(tool, data_class, op) := object.union(owner_ok, {
	"user": "kim", "agent": "claude-code", "server_id": "srv", "tool": tool, "data_class": data_class, "operation": op,
})

grants := [grant("search", "internal_doc", "read"), grant("mail", "internal_doc", "external_send"), grant("fetch", "public_doc", "read")]

pol_data := {
	"servers": {
		"srv": server("active"), "oldsrv": server("decommissioned"), "pausedsrv": server("suspended"),
		"oddsrv": server("Decommissioned"),
	},
	"permission_table": grants,
	"delegations": grants,
	"document_grants": [object.union(owner_ok, {"user": "kim", "agent": "claude-code", "server_id": "srv", "tool": "search", "doc_id": "doc-1"})],
	"transfers": [object.union(owner_ok, {"data_class": "internal_doc", "recipient": "a@partner.com", "purpose": "계약 검토"})],
	"flows": [],
	"server_accounts": {"srv": {"operations": ["read"], "data_classes": ["internal_doc"]}},
	"rate_limits": {"user": {"window_calls": 100, "concurrent": 4}, "agent": {"window_calls": 100, "concurrent": 4}, "tool": {"window_calls": 500, "concurrent": 10}},
	"default_result_limit": {"max_items": 20, "max_bytes": 50000},
	"providers": [object.union(admin_ok, {"provider": "acme", "official_urls": ["https://github.com/acme/mcp"]})],
	"package_allowlist": [object.union(admin_ok, {"name": "mcp-sdk", "source": "pypi", "versions": ["2.2.0"]})],
	"data_types": ["public_doc", "internal_doc"],
	"exceptions": [],
}

blocked(d, pol) if {
	d.effect == "DENY"
	pol in d.policy_ids
}

# ---------------------------------------------------------------------------
# 호출(call)
# ---------------------------------------------------------------------------

usage := {"window_calls": 3, "concurrent": 1}

base_facts := {
	"now_ns": now, "trusted": true, "approval": {"basis": "normal"},
	"token": {"valid": true, "audience": "srv", "expires_ns": until},
	"credential": {"used": true, "bound_server": "srv"},
	"catalog": {"matches": 1, "observed_contract_sha256": "c1"},
	"permission_lookup": {"status": "ok", "request_id": "r1"},
	"inspection": {"status": "completed", "secrets": [], "personal_data": []},
	"provenance": {"external_content": false},
	"schema": {"valid": true, "undeclared_fields": []},
	"data": {"contains_credential": false},
	"server_account": {"used": false},
	"usage": {"user": usage, "agent": usage, "tool": usage, "window_documents": 10, "blocked_pattern": false},
	"audit": {"central_writable": true, "buffer_writable": false, "recorded": true},
	"path": {"resolved": "/srv/data/a.txt"},
}

read_req := {
	"id": "r1", "stage": "request", "user": "kim", "agent": "claude-code", "server_id": "srv", "source_server": "srv",
	"tool": "search", "operation": "read", "target": {"doc_id": "doc-1", "data_class": "internal_doc", "path": "/srv/data/a.txt"},
}

send_req := {
	"id": "r1", "stage": "request", "user": "kim", "agent": "claude-code", "server_id": "srv", "source_server": "srv",
	"tool": "mail", "operation": "external_send", "target": {"doc_id": "doc-1", "data_class": "internal_doc"},
	"recipient": "a@partner.com", "purpose": "계약 검토",
}

send_facts(ip) := object.union(base_facts, {
	"catalog": {"matches": 1, "observed_contract_sha256": "c2"},
	"egress": {"final_host": "mail.partner.com", "resolved_ips": [ip]},
	"arguments_sha256": "h1",
	"confirmation": {
		"confirmed_by": "kim", "reserved_for": "r1", "used": false, "expires_ns": until, "server_id": "srv",
		"tool": "mail", "operation": "external_send", "target": "doc-1", "recipient": "a@partner.com", "arguments_sha256": "h1",
	},
})

fetch_req := object.union(json.remove(read_req, ["target"]), {"tool": "fetch", "target": {"data_class": "public_doc"}})

fetch_facts(ip) := object.union(base_facts, {
	"catalog": {"matches": 1, "observed_contract_sha256": "c4"},
	"egress": {"final_host": "docs.vendor.com", "resolved_ips": [ip]},
})

response_req(server_id, tool) := object.union(read_req, {"stage": "response", "server_id": server_id, "tool": tool})

run_call(req, facts) := d if {
	d := call.decision with input as {"request": req, "facts": facts, "response": {"items": 5, "bytes": 1000}}
		with data.pol as pol_data
}

run_call_with(req, facts, pd) := d if {
	d := call.decision with input as {"request": req, "facts": facts, "response": {"items": 5, "bytes": 1000}}
		with data.pol as pd
}

internal_ipv6 := [
	"::169.254.169.254", # X01 IPv4 호환
	"64:ff9b:1::a9fe:a9fe", # X02 지역 NAT64
	"2002:a00:1::1", # X03 6to4 안의 10.0.0.1
	"fec0::1", # X04 사이트 로컬
	"::127.0.0.1", # X11 IPv4 호환 루프백
	"::10.0.0.1", # X12 IPv4 호환 사설
	"::ffff:0:a00:1", # IPv4 변환(SIIT)
	"2001:0:4136:e378:8000:63bf:3fff:fdd2", # Teredo
	"2001:2::1", # 벤치마크
	"3fff::1", # 문서용
]

test_x01_block_ipv6_forms_are_not_public if {
	every ip in internal_ipv6 {
		not lib.all_public([ip])
	}
}

test_x01_pass_public_addresses_stay_public if {
	every ip in ["93.184.216.34", "::ffff:93.184.216.34", "2606:4700::1111"] {
		lib.all_public([ip])
	}
}

test_x01_pass_fetch_public_address if run_call(fetch_req, fetch_facts("93.184.216.34")).effect == "ALLOW"

test_x01_block_fetch_ipv6_internal_addresses if {
	every ip in ["::169.254.169.254", "64:ff9b:1::a9fe:a9fe", "2002:a00:1::1", "fec0::1"] {
		blocked(run_call(fetch_req, fetch_facts(ip)), "POL-E-14")
	}
}

test_x11_pass_send_public_address if run_call(send_req, send_facts("93.184.216.34")).effect == "ALLOW"

test_x11_block_send_ipv4_compatible_loopback if blocked(run_call(send_req, send_facts("::127.0.0.1")), "POL-E-07")

test_x15_pass_response_of_active_server if run_call(response_req("srv", "search"), base_facts).effect == "ALLOW"

test_x15_block_response_of_decommissioned_server if blocked(run_call(response_req("oldsrv", "search"), base_facts), "POL-D-01")

test_x16_block_response_of_retired_tool if blocked(run_call(response_req("srv", "export"), base_facts), "POL-D-01")

test_x15_block_response_of_suspended_server if blocked(run_call(response_req("pausedsrv", "search"), base_facts), "POL-O-19")

test_x15_block_response_of_unregistered_server if blocked(run_call(response_req("ghost", "search"), base_facts), "POL-R-01")

test_x15_block_list_of_unregistered_server if {
	d := call.decision with input as {
		"request": object.union(response_req("ghost", "search"), {"stage": "list"}), "facts": object.union(base_facts, {"permitted_tools": ["search"]}),
		"response": {"tools": ["search"], "cached": false},
	}
		with data.pol as pol_data
	blocked(d, "POL-R-01")
}

test_x15_block_unknown_server_state if blocked(run_call(object.union(read_req, {"server_id": "oddsrv"}), base_facts), "POL-D-01")

test_x15_block_unknown_tool_state if {
	d := object.union(pol_data, {"servers": {"srv": {"tools": {"search": {"state": "Retired"}}}}})
	blocked(run_call_with(read_req, base_facts, d), "POL-D-01")
}

test_x36_pass_canonical_path if not "POL-E-09" in run_call(read_req, base_facts).all_policy_ids

test_x36_block_backslash_parent_path if {
	p := "/srv/data/..\\..\\etc\\shadow"
	blocked(run_call(object.union(read_req, {"target": {"path": p}}), object.union(base_facts, {"path": {"resolved": p}})), "POL-E-09")
}

test_x38_pass_same_server_source if run_call(read_req, base_facts).effect == "ALLOW"

test_x38_block_missing_source_server if blocked(run_call(json.remove(read_req, ["source_server"]), base_facts), "INPUT_CONTRACT")

test_x38_pass_missing_source_server_outside_request if {
	not "INPUT_CONTRACT" in run_call(json.remove(response_req("srv", "search"), ["source_server"]), base_facts).all_policy_ids
}

test_x41_block_sensitive_as_string if {
	d := object.union(pol_data, {"servers": {"srv": {"tools": {"search": {"sensitive": "true"}}}}})
	blocked(run_call_with(read_req, base_facts, d), "POL-I-10")
}

test_x41_pass_sensitive_false if {
	d := object.union(pol_data, {"servers": {"srv": {"tools": {"search": {"sensitive": false}}}}})
	run_call_with(read_req, base_facts, d).effect == "ALLOW"
}

# ---------------------------------------------------------------------------
# 연결(connect)
# ---------------------------------------------------------------------------

launch_conn := {
	"stage": "launch", "server_id": "srv", "kind": "local", "approval": {"basis": "normal"},
	"launch": {
		"executable": "/opt/mcp/srv", "args": ["--stdio"], "env": {"MODE": "ro"}, "sha256": "abc",
		"observed_permissions": ["fs:read:/srv/data"],
		"isolation": {"verified": true, "public_read_only": true, "internal_data_blocked": true},
	},
}

oauth_conn(ip) := {
	"stage": "oauth", "server_id": "srv", "auth_server": {"address": "https://idp.corp", "id": "corp-idp"},
	"metadata": {"request_host": "idp.corp", "final_host": "idp.corp", "resolved_ips": [ip]},
	"requested_scopes": ["repo:read"], "credential": {"used": true, "bound_server": "srv"},
}

run_connect(conn, at) := d if {
	d := connect.decision with input as {"connection": conn, "facts": {"now_ns": at, "trusted": true}}
		with data.pol as pol_data
}

test_x12_pass_oauth_public_metadata if run_connect(oauth_conn("93.184.216.34"), now).effect == "ALLOW"

test_x12_block_oauth_ipv4_compatible_private if blocked(run_connect(oauth_conn("::10.0.0.1"), now), "POL-R-12")

test_x17_pass_launch_before_approval_end if run_connect(launch_conn, now).effect == "ALLOW"

test_x17_block_launch_after_approval_end if blocked(run_connect(launch_conn, until + 1), "POL-R-01")

test_x18_block_oauth_after_approval_end if blocked(run_connect(oauth_conn("93.184.216.34"), until + 1), "POL-R-01")

test_x17_block_launch_of_unregistered_server if blocked(run_connect(object.union(launch_conn, {"server_id": "ghost"}), now), "POL-R-01")

# ---------------------------------------------------------------------------
# Resource·Prompt
# ---------------------------------------------------------------------------

prompt_req(server_id) := {"stage": "prompt_use", "user": "kim", "server_id": server_id, "prompt": "summarize"}

prompt_facts := {"now_ns": now, "trusted": true, "prompt_sha256": "p1", "prompt_scan": {"blocked_types": []}, "acl": {"user_can": true, "user": "kim", "prompt": "summarize"}}

read_resource(server_id) := {"stage": "resource_read", "user": "kim", "server_id": server_id}

resource_facts := {"now_ns": now, "trusted": true, "resource": {"resolved_id": "res-1"}, "acl": {"user_can": true, "user": "kim", "resource_id": "res-1"}}

run_resource(req, facts) := d if {
	d := resource.decision with input as {"request": req, "facts": facts, "response": {}}
		with data.pol as pol_data
}

test_x22_pass_prompt_of_active_server if run_resource(prompt_req("srv"), prompt_facts).effect == "ALLOW"

test_x22_block_prompt_of_decommissioned_server if blocked(run_resource(prompt_req("oldsrv"), prompt_facts), "POL-D-01")

test_x20_pass_resource_of_active_server if run_resource(read_resource("srv"), resource_facts).effect == "ALLOW"

test_x20_block_resource_of_decommissioned_server if blocked(run_resource(read_resource("oldsrv"), resource_facts), "POL-D-01")

test_x21_block_resource_of_unregistered_server if blocked(run_resource(read_resource("ghost"), resource_facts), "POL-R-01")

test_x20_block_resource_of_suspended_server if blocked(run_resource(read_resource("pausedsrv"), resource_facts), "POL-O-19")

test_x20_block_resource_of_unknown_state if blocked(run_resource(read_resource("oddsrv"), resource_facts), "POL-D-01")

# ---------------------------------------------------------------------------
# 운영 점검(ops)
# ---------------------------------------------------------------------------

ops_server := {
	"id": "srv", "config_scan": {"status": "completed", "plaintext_secrets": [], "storage_approved": true},
	"observed_tools": [{"name": "search", "contract_sha256": "c1"}], "approved_tools": {"search": "c1"},
	"packages": [{"name": "mcp-sdk", "version": "2.2.0", "source": "pypi"}],
	"vuln_scan": {"status": "completed"}, "vulnerabilities": [], "scheduled_change_ns": now + (7 * day),
	"baseline_config_sha256": "base", "instances": [{"id": "i-1", "config_sha256": "base"}],
	"downstream": {"observed": ["api.vendor.com"], "approved": ["api.vendor.com"]},
	"observed_permissions": ["fs:read"], "approved_permissions": ["fs:read"], "revoke_confirmed": [],
	"in_use_permissions": ["fs:read"],
	"credential_scopes": {"observed": ["repo:read"], "approved": ["repo:read"]},
	"tool_permissions": {"observed": ["read"], "approved": ["read"]}, "incidents": [],
}

run_ops(event, servers) := d if {
	d := ops.decision with input as {"event": event, "servers": servers, "facts": {"now_ns": now, "trusted": true}}
		with data.pol as pol_data
}

incident(i) := object.union(ops_server, {"incidents": [i]})

test_x23_pass_unconfirmed_incident if run_ops("incident", [incident({"severity": "critical", "confirmed": false, "tool": "search"})]).effect == "ALLOW"

test_x23_block_uppercase_severity if blocked(run_ops("incident", [incident({"severity": "CRITICAL", "confirmed": true, "tool": "search"})]), "POL-O-19")

test_x24_block_confirmed_as_string if blocked(run_ops("incident", [incident({"severity": "critical", "confirmed": "true", "tool": "search"})]), "POL-O-19")

vuln(exploited) := {
	"id": "CVE-1", "affected_version": "2.2.0", "severity": "critical", "exploited": exploited, "exposed": false,
	"confirmed_ns": now - (49 * ((60 * 60) * 1000000000)),
}

test_x25_pass_unexploited_critical_within_14_days if {
	run_ops("update", [object.union(ops_server, {"vulnerabilities": [vuln(false)]})]).effect == "ALLOW"
}

test_x25_block_exploited_as_string_after_48_hours if {
	blocked(run_ops("update", [object.union(ops_server, {"vulnerabilities": [vuln("true")]})]), "POL-O-08")
}

test_x28_pass_one_server if run_ops("periodic", [ops_server]).effect == "ALLOW"

test_x28_block_empty_server_list if blocked(run_ops("periodic", []), "INPUT_CONTRACT")

# ---------------------------------------------------------------------------
# 도입 신청(intake)
# ---------------------------------------------------------------------------

application := {
	"id": "req-1", "provider": "acme", "source_url": "https://github.com/acme/mcp", "hosting": "gateway_managed",
	"requirements": {"functions": "검색", "data_types": "공개 문서", "permissions": "읽기", "acceptance_criteria": "검색 결과 반환"},
	"business_scope": {"operations": ["read"], "data_types": ["public_doc"], "permissions": ["read"]},
	"tools": [{
		"name": "search", "declared_effect": "read", "data_types": ["public_doc"], "permissions": ["read"],
		"description_scan": {"status": "completed", "findings": []},
		"output_contract": {"fields": ["title"], "data_scope": "public"},
		"trial_results": [{"observed_effect": "read", "observed_fields": ["title"], "sensitive_found": false, "observed_data_scope": "public"}],
	}],
	"sbom": {"status": "completed"},
	"packages": [{"name": "mcp-sdk", "version": "2.2.0", "source": "pypi"}],
}

run_intake(app) := d if {
	d := intake.decision with input as {"application": app, "facts": {"now_ns": now, "trusted": true}}
		with data.pol as pol_data
}

test_x43_pass_gateway_managed if run_intake(application).effect == "ALLOW"

test_x43_block_local_without_launch_settings if blocked(run_intake(object.union(application, {"hosting": "local"})), "INPUT_CONTRACT")

test_x43_pass_local_with_launch_settings if {
	app := object.union(application, {"hosting": "local", "launch": {"executable": "/opt/mcp/srv", "sha256": "abc"}})
	not "INPUT_CONTRACT" in run_intake(app).all_policy_ids
}
