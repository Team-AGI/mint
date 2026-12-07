# 정책별 판정 행렬 시험 — ops 패키지(운영 중 서버 상태 점검). 정책마다 「위반을 내는 입력」과 「내지 않는 입력」을 한 쌍 이상 고정한다.
# 이름 규칙: test_pol_<단계>_<번호>_block_* (규칙 본문을 하나씩 발동) / test_pol_<단계>_<번호>_pass_* (정상·경계 대조).
# 정상 기준 입력은 서버 한 대의 스냅숏이며(모든 사건에서 위반 없음), 막는 시험은 그 입력에서 한 곳만 바꾼다.
# 위반 항목은 정책 ID·조치·세부 내용까지 그대로 비교해, 같은 정책의 다른 본문이 대신 걸린 것이 아님을 보인다.
# 사건(event) 조건은 「걸리는 사건 모두에서 걸림」과 「걸리지 않는 사건에서는 같은 입력도 위반 없음」으로 각각 고정한다.
package mcp.pol.matrix_ops_test

import data.mcp.pol.boundary_test as bt
import data.mcp.pol.ops
import rego.v1

now := bt.now

day := bt.day

hour := 3600000000000

admin_ok := bt.admin_ok

owner_ok := bt.owner_ok

pdata := bt.pol_data

all_events := ["periodic", "update", "restore", "package_change", "config_change", "incident", "provider_termination"]

# 서버 한 대의 정상 스냅숏. 어느 사건에서도 위반이 없다.
srv := object.union(bt.ops_server, {
	"restore": {"version": "1.2.0", "risky_settings": [], "approval": admin_ok},
	"provider_termination": {"requested_complete": true, "evidence_verified": true, "new_transfer_blocked": true},
})

# ---------------------------------------------------------------------------
# 도구
# ---------------------------------------------------------------------------

inp(ev, servers) := {"event": ev, "servers": servers, "facts": {"now_ns": now, "trusted": true}}

evi(i, pd) := {"d": d, "v": v, "f": f} if {
	d := ops.decision with input as i
		with data.pol as pd
	v := ops.violations with input as i
		with data.pol as pd
	f := ops.findings with input as i
		with data.pol as pd
}

go(ev, s) := evi(inp(ev, [s]), pdata)

go_d(ev, s, pd) := evi(inp(ev, [s]), pd)

mut(o) := object.union(srv, o)

# 위반 항목 한 건(서버 ID는 srv)
viol(res, pol, action, detail) if {
	{"policy_id": pol, "server": "srv", "action": action, "detail": detail} in res.v
}

has_pol(res, pol) if {
	some x in res.v
	x.policy_id == pol
}

no_viol(res, pol) if not has_pol(res, pol)

# 정책이 걸리는 사건 모두에서 같은 위반이 나온다.
in_all(events, s, pol, action, detail) if {
	every ev in events {
		viol(go(ev, s), pol, action, detail)
	}
}

# 정책이 걸리지 않는 사건(전체에서 events를 뺀 것)에서는 같은 입력도 그 정책의 위반이 없다.
silent_elsewhere(events, s, pol) if {
	every ev in all_events {
		ev_silent(ev, events, s, pol)
	}
}

ev_silent(ev, events, _, _) if ev in events

ev_silent(ev, events, s, pol) if {
	not ev in events
	no_viol(go(ev, s), pol)
}

# ---------------------------------------------------------------------------
# 입력 계약
# ---------------------------------------------------------------------------

test_input_contract_pass_baseline_every_event if {
	every ev in all_events {
		r := go(ev, srv)
		r.d.effect == "ALLOW"
		count(r.v) == 0
	}
}

hit_contract(res) if {
	"INPUT_CONTRACT" in res.d.policy_ids
	res.d.effect == "DENY"
}

test_input_contract_block_untrusted_false if {
	hit_contract(evi(object.union(inp("periodic", [srv]), {"facts": {"trusted": false}}), pdata))
}

test_input_contract_block_trusted_missing if {
	hit_contract(evi(json.remove(inp("periodic", [srv]), ["facts/trusted"]), pdata))
}

test_input_contract_block_now_not_number if {
	hit_contract(evi(object.union(inp("periodic", [srv]), {"facts": {"now_ns": "1793000000000000000"}}), pdata))
}

test_input_contract_block_event_missing if {
	hit_contract(evi(json.remove(inp("periodic", [srv]), ["event"]), pdata))
}

test_input_contract_block_event_unknown_value if {
	hit_contract(go("Periodic", srv))
}

test_input_contract_block_servers_missing if {
	hit_contract(evi(json.remove(inp("periodic", [srv]), ["servers"]), pdata))
}

test_input_contract_block_servers_not_array if {
	hit_contract(evi(inp("periodic", "srv"), pdata))
}

test_input_contract_block_servers_as_object if {
	hit_contract(evi(inp("periodic", {"a": srv}), pdata))
}

test_input_contract_block_servers_empty if {
	hit_contract(evi(inp("periodic", []), pdata))
}

test_input_contract_block_server_id_missing if {
	hit_contract(go("periodic", json.remove(srv, ["id"])))
}

test_input_contract_block_server_id_empty if {
	hit_contract(go("periodic", mut({"id": ""})))
}

test_input_contract_block_server_id_not_string if {
	hit_contract(go("periodic", mut({"id": 5})))
}

test_input_contract_block_one_bad_server_among_good if {
	hit_contract(evi(inp("periodic", [srv, json.remove(srv, ["id"])]), pdata))
}

# ---------------------------------------------------------------------------
# POL-R-13 평문 인증정보
# ---------------------------------------------------------------------------

e13 := ["periodic", "config_change", "update"]

cs(o) := mut({"config_scan": o})

test_pol_R_13_pass_clean_scan_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-R-13")
	}
}

test_pol_R_13_block_scan_not_completed_in_every_applicable_event if {
	in_all(e13, cs({"status": "running"}), "POL-R-13", "block_deploy", "평문 인증정보 검사 미완료")
}

test_pol_R_13_pass_defective_scan_ignored_in_other_events if {
	s := mut({"config_scan": {"status": "running", "plaintext_secrets": ["a.yaml:1"], "storage_approved": false}})
	silent_elsewhere(e13, s, "POL-R-13")
}

test_pol_R_13_pass_missing_result_list_ignored_in_other_events if {
	silent_elsewhere(e13, json.remove(srv, ["config_scan/plaintext_secrets"]), "POL-R-13")
}

test_pol_R_13_block_scan_status_missing if {
	viol(go("periodic", json.remove(srv, ["config_scan/status"])), "POL-R-13", "block_deploy", "평문 인증정보 검사 미완료")
}

test_pol_R_13_block_scan_missing_entirely if {
	r := go("config_change", json.remove(srv, ["config_scan"]))
	viol(r, "POL-R-13", "block_deploy", "평문 인증정보 검사 미완료")
	viol(r, "POL-R-13", "block_deploy", "평문 검사 결과 목록 없음")
	viol(r, "POL-R-13", "block_deploy", "승인 보관소 밖의 인증정보")
}

test_pol_R_13_block_scan_status_wrong_case if {
	viol(go("update", cs({"status": "Completed"})), "POL-R-13", "block_deploy", "평문 인증정보 검사 미완료")
}

test_pol_R_13_block_result_list_missing_in_every_applicable_event if {
	in_all(e13, json.remove(srv, ["config_scan/plaintext_secrets"]), "POL-R-13", "block_deploy", "평문 검사 결과 목록 없음")
}

test_pol_R_13_block_result_list_null if {
	viol(go("periodic", cs({"plaintext_secrets": null})), "POL-R-13", "block_deploy", "평문 검사 결과 목록 없음")
}

test_pol_R_13_block_result_list_is_object_not_array if {
	r := go("periodic", cs({"plaintext_secrets": {"k": "pw=1"}}))
	viol(r, "POL-R-13", "block_deploy", "평문 검사 결과 목록 없음")
	not viol(r, "POL-R-13", "block_deploy", "평문 인증정보: pw=1")
}

test_pol_R_13_block_storage_not_approved_in_every_applicable_event if {
	in_all(e13, cs({"storage_approved": false}), "POL-R-13", "block_deploy", "승인 보관소 밖의 인증정보")
}

test_pol_R_13_block_storage_flag_missing if {
	viol(go("periodic", json.remove(srv, ["config_scan/storage_approved"])), "POL-R-13", "block_deploy", "승인 보관소 밖의 인증정보")
}

test_pol_R_13_block_storage_flag_as_string if {
	viol(go("periodic", cs({"storage_approved": "true"})), "POL-R-13", "block_deploy", "승인 보관소 밖의 인증정보")
}

test_pol_R_13_block_plaintext_secret_found_in_every_applicable_event if {
	in_all(e13, cs({"plaintext_secrets": ["config.yaml:3"]}), "POL-R-13", "block_deploy", "평문 인증정보: config.yaml:3")
}

test_pol_R_13_block_every_listed_secret_is_reported if {
	r := go("periodic", cs({"plaintext_secrets": ["a.yaml:1", "b.env:2"]}))
	viol(r, "POL-R-13", "block_deploy", "평문 인증정보: a.yaml:1")
	viol(r, "POL-R-13", "block_deploy", "평문 인증정보: b.env:2")
}

test_pol_R_13_block_effect_is_deny if {
	r := go("periodic", cs({"plaintext_secrets": ["config.yaml:3"]}))
	r.d.effect == "DENY"
	"POL-R-13" in r.d.policy_ids
}

# ---------------------------------------------------------------------------
# POL-O-01 운영 중 Tool 명세 변경
# ---------------------------------------------------------------------------

e01 := ["periodic", "update"]

obs(tools) := mut({"observed_tools": tools})

test_pol_O_01_pass_observed_tools_match_approved_hash if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-01")
	}
}

test_pol_O_01_pass_no_tool_observed_and_unobserved_approved_tool if {
	no_viol(go("periodic", obs([])), "POL-O-01")
	no_viol(go("update", mut({"approved_tools": {"search": "c1", "gone": "c9"}})), "POL-O-01")
}

test_pol_O_01_block_definition_hash_changed_in_every_applicable_event if {
	in_all(e01, obs([{"name": "search", "contract_sha256": "c-changed"}]), "POL-O-01", "block", "search")
}

test_pol_O_01_pass_changed_definition_ignored_in_other_events if {
	silent_elsewhere(e01, obs([{"name": "search", "contract_sha256": "c-changed"}]), "POL-O-01")
}

test_pol_O_01_block_new_tool_not_in_approved_list if {
	r := go("periodic", obs([{"name": "search", "contract_sha256": "c1"}, {"name": "exfil", "contract_sha256": "c9"}]))
	viol(r, "POL-O-01", "block", "exfil")
	not viol(r, "POL-O-01", "block", "search")
}

test_pol_O_01_block_hash_blank_even_if_equal_to_approved_blank if {
	r := go("periodic", mut({"observed_tools": [{"name": "search", "contract_sha256": ""}], "approved_tools": {"search": ""}}))
	viol(r, "POL-O-01", "block", "search")
}

test_pol_O_01_block_observed_hash_missing if {
	viol(go("periodic", obs([{"name": "search"}])), "POL-O-01", "block", "search")
}

test_pol_O_01_block_approved_tools_missing if {
	viol(go("update", json.remove(srv, ["approved_tools"])), "POL-O-01", "block", "search")
}

test_pol_O_01_block_tool_without_name if {
	viol(go("periodic", obs([{"contract_sha256": "c1"}])), "POL-O-01", "block", "이름 없는 Tool")
}

test_pol_O_01_block_tool_with_blank_name if {
	viol(go("periodic", obs([{"name": " ", "contract_sha256": "c1"}])), "POL-O-01", "block", "이름 없는 Tool")
}

test_pol_O_01_block_tool_list_missing_in_every_applicable_event if {
	in_all(e01, json.remove(srv, ["observed_tools"]), "POL-O-01", "block", "Tool 목록 관측 불가")
}

test_pol_O_01_block_tool_list_null if {
	viol(go("periodic", obs(null)), "POL-O-01", "block", "Tool 목록 관측 불가")
}

test_pol_O_01_block_tool_list_not_array if {
	viol(go("update", obs("search")), "POL-O-01", "block", "Tool 목록 관측 불가")
}

test_pol_O_01_block_tool_list_unobserved_ignored_in_other_events if {
	silent_elsewhere(e01, json.remove(srv, ["observed_tools"]), "POL-O-01")
}

# ---------------------------------------------------------------------------
# POL-O-06 업데이트로 추가·변경된 패키지
# ---------------------------------------------------------------------------

e06 := ["package_change", "update"]

pk(n, v, s) := {"name": n, "version": v, "source": s}

pkgs(l) := mut({"packages": l})

pd_pkg(entries) := object.union(pdata, {"package_allowlist": entries})

pkg_entry := pdata.package_allowlist[0]

test_pol_O_06_pass_approved_package_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-06")
	}
}

test_pol_O_06_pass_no_package_declared if {
	no_viol(go("update", pkgs([])), "POL-O-06")
}

test_pol_O_06_pass_entry_expires_one_ns_after_now if {
	no_viol(go_d("package_change", srv, pd_pkg([object.union(pkg_entry, {"not_after_ns": now + 1})])), "POL-O-06")
}

test_pol_O_06_block_unapproved_name_in_every_applicable_event if {
	in_all(e06, pkgs([pk("evil", "1.0.0", "pypi")]), "POL-O-06", "block", "evil@1.0.0")
}

test_pol_O_06_pass_unapproved_package_ignored_in_other_events if {
	silent_elsewhere(e06, pkgs([pk("evil", "1.0.0", "pypi")]), "POL-O-06")
}

test_pol_O_06_block_version_not_listed if {
	viol(go("package_change", pkgs([pk("mcp-sdk", "2.3.0", "pypi")])), "POL-O-06", "block", "mcp-sdk@2.3.0")
}

test_pol_O_06_block_source_differs if {
	viol(go("package_change", pkgs([pk("mcp-sdk", "2.2.0", "npm")])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_source_missing if {
	viol(go("update", pkgs([{"name": "mcp-sdk", "version": "2.2.0"}])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_second_package_unapproved if {
	r := go("package_change", pkgs([pk("mcp-sdk", "2.2.0", "pypi"), pk("left-pad", "1.0.0", "npm")]))
	viol(r, "POL-O-06", "block", "left-pad@1.0.0")
	not viol(r, "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_version_blank if {
	viol(go("package_change", pkgs([pk("mcp-sdk", " ", "pypi")])), "POL-O-06", "block", "식별 불가 패키지")
}

test_pol_O_06_block_name_differs_while_version_and_source_match if {
	viol(go("package_change", pkgs([pk("evil", "2.2.0", "pypi")])), "POL-O-06", "block", "evil@2.2.0")
}

test_pol_O_06_block_package_without_name if {
	viol(go("package_change", pkgs([{"version": "1.0.0", "source": "pypi"}])), "POL-O-06", "block", "식별 불가 패키지")
}

test_pol_O_06_block_package_without_version if {
	viol(go("package_change", pkgs([{"name": "mcp-sdk", "source": "pypi"}])), "POL-O-06", "block", "식별 불가 패키지")
}

test_pol_O_06_block_package_name_blank if {
	viol(go("update", pkgs([pk(" ", "1.0.0", "pypi")])), "POL-O-06", "block", "식별 불가 패키지")
}

test_pol_O_06_block_package_list_missing_in_every_applicable_event if {
	in_all(e06, json.remove(srv, ["packages"]), "POL-O-06", "block", "구성요소 목록 확인 불가")
}

test_pol_O_06_block_package_list_not_array if {
	viol(go("package_change", pkgs("mcp-sdk")), "POL-O-06", "block", "구성요소 목록 확인 불가")
}

test_pol_O_06_pass_missing_package_list_ignored_in_other_events if {
	silent_elsewhere(e06, json.remove(srv, ["packages"]), "POL-O-06")
}

test_pol_O_06_block_allowlist_entry_ended_exactly_now if {
	viol(go_d("package_change", srv, pd_pkg([object.union(pkg_entry, {"not_after_ns": now})])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_entry_not_started if {
	viol(go_d("package_change", srv, pd_pkg([object.union(pkg_entry, {"not_before_ns": now + 1})])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_entry_status_not_approved if {
	viol(go_d("package_change", srv, pd_pkg([object.union(pkg_entry, {"status": "revoked"})])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_entry_approver_blank if {
	viol(go_d("package_change", srv, pd_pkg([object.union(pkg_entry, {"approved_by": ""})])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_entry_approved_by_data_owner if {
	viol(go_d("package_change", srv, pd_pkg([object.union(pkg_entry, {"approved_by_role": "data_owner"})])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_entry_without_versions if {
	viol(go_d("package_change", srv, pd_pkg([json.remove(pkg_entry, ["versions"])])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_missing if {
	viol(go_d("package_change", srv, json.remove(pdata, ["package_allowlist"])), "POL-O-06", "block", "mcp-sdk@2.2.0")
}

# ---------------------------------------------------------------------------
# POL-O-07 정기 취약점 점검의 완료 기록
# ---------------------------------------------------------------------------

vuln_ok := {"id": "CVE-1", "affected_version": "2.2.0", "severity": "low", "exploited": false, "exposed": false, "confirmed_ns": now - day}

vs(l) := mut({"vulnerabilities": l})

o07 := "mark_unverified"

test_pol_O_07_pass_completed_scan_with_complete_records_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-07")
	}
	r := go("periodic", vs([vuln_ok]))
	no_viol(r, "POL-O-07")
	r.d.effect == "ALLOW"
}

test_pol_O_07_block_scan_not_completed if {
	r := go("periodic", mut({"vuln_scan": {"status": "failed"}}))
	viol(r, "POL-O-07", o07, "점검 미완료·조회 실패")
	r.d.effect == "ALERT"
}

test_pol_O_07_block_scan_missing if {
	viol(go("periodic", json.remove(srv, ["vuln_scan"])), "POL-O-07", o07, "점검 미완료·조회 실패")
}

test_pol_O_07_block_scan_status_wrong_case if {
	viol(go("periodic", mut({"vuln_scan": {"status": "Completed"}})), "POL-O-07", o07, "점검 미완료·조회 실패")
}

test_pol_O_07_block_vulnerability_list_missing if {
	viol(go("periodic", json.remove(srv, ["vulnerabilities"])), "POL-O-07", o07, "취약점 목록 없음")
}

test_pol_O_07_block_vulnerability_list_not_array if {
	viol(go("periodic", vs("none")), "POL-O-07", o07, "취약점 목록 없음")
}

test_pol_O_07_pass_incomplete_record_ignored_in_other_events if {
	s := mut({"vuln_scan": {"status": "failed"}, "vulnerabilities": [{"id": "CVE-9"}]})
	silent_elsewhere(["periodic"], s, "POL-O-07")
}

test_pol_O_07_pass_missing_vulnerability_list_ignored_in_other_events if {
	silent_elsewhere(["periodic"], json.remove(srv, ["vulnerabilities"]), "POL-O-07")
}

test_pol_O_07_block_id_missing if {
	viol(go("periodic", vs([json.remove(vuln_ok, ["id"])])), "POL-O-07", o07, "필수 정보 누락: 식별 불가 항목")
}

test_pol_O_07_block_id_blank if {
	viol(go("periodic", vs([object.union(vuln_ok, {"id": " "})])), "POL-O-07", o07, "필수 정보 누락: 식별 불가 항목")
}

test_pol_O_07_block_affected_version_missing if {
	viol(go("periodic", vs([json.remove(vuln_ok, ["affected_version"])])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_severity_missing if {
	viol(go("periodic", vs([json.remove(vuln_ok, ["severity"])])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_severity_wrong_case if {
	viol(go("periodic", vs([object.union(vuln_ok, {"severity": "HIGH"})])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_exploited_missing if {
	viol(go("periodic", vs([json.remove(vuln_ok, ["exploited"])])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_exploited_as_string if {
	viol(go("periodic", vs([object.union(vuln_ok, {"exploited": "false"})])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_exposed_missing if {
	viol(go("periodic", vs([json.remove(vuln_ok, ["exposed"])])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_exposed_as_string if {
	viol(go("periodic", vs([object.union(vuln_ok, {"exposed": "false"})])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_confirmed_time_missing if {
	viol(go("periodic", vs([json.remove(vuln_ok, ["confirmed_ns"])])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

test_pol_O_07_block_confirmed_time_as_string if {
	viol(go("periodic", vs([object.union(vuln_ok, {"confirmed_ns": "1792913600000000000"})])), "POL-O-07", o07, "필수 정보 누락: CVE-1")
}

# ---------------------------------------------------------------------------
# POL-O-08 확인된 취약점의 등급별 조치 기한
# ---------------------------------------------------------------------------

e08 := ["periodic", "update"]

# 영향 확인 시각이 age_ns 전인 취약점. 기한은 확인 시각 + 등급별 기간이고, 기한에 도달하면(포함) 차단한다.
vl(sev, exploited, exposed, age_ns) := {"id": "CVE-1", "affected_version": "2.2.0", "severity": sev, "exploited": exploited, "exposed": exposed, "confirmed_ns": now - age_ns}

b08(ev, v) if viol(go(ev, vs([v])), "POL-O-08", "block", "CVE-1")

test_pol_O_08_pass_no_vulnerability_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-08")
	}
}

test_pol_O_08_pass_critical_exploited_one_ns_before_48_hours if {
	no_viol(go("periodic", vs([vl("critical", true, false, (48 * hour) - 1)])), "POL-O-08")
}

test_pol_O_08_block_critical_exploited_at_48_hours_in_every_applicable_event if {
	every ev in e08 {
		b08(ev, vl("critical", true, false, 48 * hour))
	}
}

test_pol_O_08_pass_overdue_vulnerability_ignored_in_other_events if {
	silent_elsewhere(e08, vs([vl("critical", true, true, 100 * day)]), "POL-O-08")
}

test_pol_O_08_block_critical_exposed_only_at_48_hours if {
	b08("periodic", vl("critical", false, true, 48 * hour))
}

test_pol_O_08_pass_critical_exposed_only_before_48_hours if {
	no_viol(go("update", vs([vl("critical", false, true, (48 * hour) - 1)])), "POL-O-08")
}

test_pol_O_08_block_critical_exploited_flag_missing_uses_48_hours if {
	b08("periodic", json.remove(vl("critical", false, false, 49 * hour), ["exploited"]))
}

test_pol_O_08_block_critical_exposed_flag_missing_uses_48_hours if {
	b08("periodic", json.remove(vl("critical", false, false, 49 * hour), ["exposed"]))
}

test_pol_O_08_block_critical_exploited_flag_as_string_uses_48_hours if {
	b08("update", vl("critical", "false", false, 49 * hour))
}

test_pol_O_08_block_critical_exposed_flag_as_string_uses_48_hours if {
	b08("update", vl("critical", false, "false", 49 * hour))
}

test_pol_O_08_pass_critical_not_exploited_not_exposed_after_48_hours if {
	no_viol(go("periodic", vs([vl("critical", false, false, 49 * hour)])), "POL-O-08")
}

test_pol_O_08_pass_critical_unexposed_one_ns_before_14_days if {
	no_viol(go("periodic", vs([vl("critical", false, false, (14 * day) - 1)])), "POL-O-08")
}

test_pol_O_08_block_critical_unexposed_at_14_days if {
	b08("periodic", vl("critical", false, false, 14 * day))
}

test_pol_O_08_pass_high_one_ns_before_30_days if {
	no_viol(go("update", vs([vl("high", true, true, (30 * day) - 1)])), "POL-O-08")
}

test_pol_O_08_block_high_at_30_days if {
	b08("update", vl("high", false, false, 30 * day))
}

test_pol_O_08_pass_medium_one_ns_before_90_days if {
	no_viol(go("periodic", vs([vl("medium", false, false, (90 * day) - 1)])), "POL-O-08")
}

test_pol_O_08_block_medium_at_90_days if {
	b08("periodic", vl("medium", false, false, 90 * day))
}

test_pol_O_08_pass_low_before_next_scheduled_change if {
	no_viol(go("periodic", vs([vl("low", false, false, 400 * day)])), "POL-O-08")
}

test_pol_O_08_pass_low_scheduled_change_one_ns_after_now if {
	no_viol(go("periodic", object.union(vs([vl("low", false, false, day)]), {"scheduled_change_ns": now + 1})), "POL-O-08")
}

test_pol_O_08_block_low_scheduled_change_is_now if {
	b08_s := object.union(vs([vl("low", false, false, day)]), {"scheduled_change_ns": now})
	viol(go("periodic", b08_s), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_low_without_scheduled_change if {
	s := json.remove(vs([vl("low", false, false, day)]), ["scheduled_change_ns"])
	viol(go("update", s), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_low_scheduled_change_as_string if {
	s := object.union(vs([vl("low", false, false, day)]), {"scheduled_change_ns": "1793600000000000000"})
	viol(go("update", s), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_unknown_severity if {
	b08("periodic", vl("urgent", false, false, 0))
}

test_pol_O_08_block_severity_missing if {
	b08("update", json.remove(vl("high", false, false, 0), ["severity"]))
}

test_pol_O_08_block_confirmed_time_missing if {
	b08("periodic", json.remove(vl("high", false, false, 0), ["confirmed_ns"]))
}

test_pol_O_08_block_confirmed_time_as_string if {
	b08("periodic", object.union(vl("high", false, false, 0), {"confirmed_ns": "1792999999999999999"}))
}

test_pol_O_08_pass_patched_vulnerability_is_kept if {
	no_viol(go("periodic", vs([object.union(vl("critical", true, true, 100 * day), {"patched": true})])), "POL-O-08")
}

test_pol_O_08_block_patched_flag_as_string if {
	b08("periodic", object.union(vl("critical", true, true, 100 * day), {"patched": "true"}))
}

test_pol_O_08_pass_verified_compensating_control_is_kept if {
	v := object.union(vl("critical", true, true, 100 * day), {"compensating_control": {"verified": true}})
	no_viol(go("update", vs([v])), "POL-O-08")
}

test_pol_O_08_block_compensating_control_not_verified if {
	b08("update", object.union(vl("critical", true, true, 100 * day), {"compensating_control": {"verified": false}}))
}

test_pol_O_08_block_compensating_control_verified_as_string if {
	b08("update", object.union(vl("critical", true, true, 100 * day), {"compensating_control": {"verified": "true"}}))
}

ext08(o) := object.union(admin_ok, object.union({"policy_id": "POL-O-08", "target": "srv", "scope": ["CVE-1"]}, o))

pd_exc(entries) := object.union(pdata, {"exceptions": entries})

overdue := vs([vl("critical", true, true, 100 * day)])

test_pol_O_08_pass_deadline_extended_by_security_admin_exception if {
	no_viol(go_d("periodic", overdue, pd_exc([ext08({})])), "POL-O-08")
}

test_pol_O_08_pass_exception_expires_one_ns_after_now if {
	no_viol(go_d("update", overdue, pd_exc([ext08({"not_after_ns": now + 1})])), "POL-O-08")
}

test_pol_O_08_block_exception_for_other_server if {
	viol(go_d("periodic", overdue, pd_exc([ext08({"target": "other"})])), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_exception_for_other_vulnerability if {
	viol(go_d("periodic", overdue, pd_exc([ext08({"scope": ["CVE-2"]})])), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_exception_for_other_policy if {
	viol(go_d("periodic", overdue, pd_exc([ext08({"policy_id": "POL-O-06"})])), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_exception_ended_exactly_now if {
	viol(go_d("periodic", overdue, pd_exc([ext08({"not_after_ns": now})])), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_exception_approved_by_data_owner if {
	viol(go_d("periodic", overdue, pd_exc([ext08({"approved_by_role": "data_owner"})])), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_exception_status_not_approved if {
	viol(go_d("periodic", overdue, pd_exc([ext08({"status": "pending"})])), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_exception_scope_missing if {
	viol(go_d("periodic", overdue, pd_exc([json.remove(ext08({}), ["scope"])])), "POL-O-08", "block", "CVE-1")
}

test_pol_O_08_block_only_overdue_one_of_two_vulnerabilities if {
	r := go("periodic", vs([vl("critical", true, true, 100 * day), object.union(vl("low", false, false, day), {"id": "CVE-2"})]))
	viol(r, "POL-O-08", "block", "CVE-1")
	not viol(r, "POL-O-08", "block", "CVE-2")
}

# ---------------------------------------------------------------------------
# POL-O-09 서버 인스턴스별 설정
# ---------------------------------------------------------------------------

e09 := ["periodic", "config_change", "update"]

inst(l) := mut({"instances": l})

test_pol_O_09_pass_instances_equal_baseline_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-09")
	}
}

test_pol_O_09_pass_no_instance_running if {
	no_viol(go("periodic", inst([])), "POL-O-09")
}

test_pol_O_09_block_instance_config_differs_in_every_applicable_event if {
	in_all(e09, inst([{"id": "i-1", "config_sha256": "drifted"}]), "POL-O-09", "stop_traffic", "i-1")
}

test_pol_O_09_pass_drifted_instance_ignored_in_other_events if {
	silent_elsewhere(e09, inst([{"id": "i-1", "config_sha256": "drifted"}]), "POL-O-09")
}

test_pol_O_09_block_only_the_drifted_instance_is_reported if {
	r := go("periodic", inst([{"id": "i-1", "config_sha256": "base"}, {"id": "i-2", "config_sha256": "drifted"}]))
	viol(r, "POL-O-09", "stop_traffic", "i-2")
	not viol(r, "POL-O-09", "stop_traffic", "i-1")
}

test_pol_O_09_block_instance_hash_missing if {
	viol(go("update", inst([{"id": "i-1"}])), "POL-O-09", "stop_traffic", "i-1")
}

test_pol_O_09_block_baseline_missing if {
	viol(go("periodic", json.remove(srv, ["baseline_config_sha256"])), "POL-O-09", "stop_traffic", "i-1")
}

test_pol_O_09_block_baseline_blank_even_if_instance_blank if {
	s := mut({"baseline_config_sha256": "", "instances": [{"id": "i-1", "config_sha256": ""}]})
	viol(go("periodic", s), "POL-O-09", "stop_traffic", "i-1")
}

test_pol_O_09_block_instance_without_id if {
	viol(go("config_change", inst([{"config_sha256": "drifted"}])), "POL-O-09", "stop_traffic", "식별 불가 인스턴스")
}

test_pol_O_09_block_instance_list_missing_in_every_applicable_event if {
	in_all(e09, json.remove(srv, ["instances"]), "POL-O-09", "stop_traffic", "인스턴스 관측 불가")
}

test_pol_O_09_block_instance_list_not_array if {
	viol(go("periodic", inst("i-1")), "POL-O-09", "stop_traffic", "인스턴스 관측 불가")
}

test_pol_O_09_pass_unobserved_instances_ignored_in_other_events if {
	silent_elsewhere(e09, json.remove(srv, ["instances"]), "POL-O-09")
}

# ---------------------------------------------------------------------------
# POL-O-10 이전 버전 복원
# ---------------------------------------------------------------------------

rst(o) := mut({"restore": o})

pd_blocked(m) := object.union(pdata, {"blocked_versions": m})

abort := "abort_restore"

test_pol_O_10_pass_valid_restore_request if {
	r := go("restore", srv)
	no_viol(r, "POL-O-10")
	r.d.effect == "ALLOW"
}

test_pol_O_10_pass_version_not_in_blocked_list_of_server if {
	no_viol(go_d("restore", srv, pd_blocked({"srv": ["1.0.0", "1.1.0"]})), "POL-O-10")
}

test_pol_O_10_pass_blocked_list_of_other_server_is_irrelevant if {
	no_viol(go_d("restore", srv, pd_blocked({"other": ["1.2.0"]})), "POL-O-10")
}

test_pol_O_10_pass_approval_expires_one_ns_after_now if {
	no_viol(go("restore", rst({"approval": {"not_after_ns": now + 1}})), "POL-O-10")
}

test_pol_O_10_block_version_in_blocked_list if {
	r := go_d("restore", srv, pd_blocked({"srv": ["1.2.0"]}))
	viol(r, "POL-O-10", abort, "1.2.0")
	r.d.effect == "DENY"
}

test_pol_O_10_block_blocked_list_not_array if {
	viol(go_d("restore", srv, pd_blocked({"srv": "1.2.0"})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_restore_section_missing if {
	viol(go("restore", json.remove(srv, ["restore"])), "POL-O-10", abort, "버전 확인 불가")
}

test_pol_O_10_block_version_blank if {
	viol(go("restore", rst({"version": " "})), "POL-O-10", abort, "버전 확인 불가")
}

test_pol_O_10_block_version_missing if {
	viol(go("restore", json.remove(srv, ["restore/version"])), "POL-O-10", abort, "버전 확인 불가")
}

test_pol_O_10_block_risky_settings_present if {
	viol(go("restore", rst({"risky_settings": ["debug_port_open"]})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_risky_settings_missing if {
	viol(go("restore", json.remove(srv, ["restore/risky_settings"])), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_risky_settings_not_a_list if {
	viol(go("restore", rst({"risky_settings": "none"})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_restore_approval_missing if {
	viol(go("restore", json.remove(srv, ["restore/approval"])), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_restore_approval_ended_exactly_now if {
	viol(go("restore", rst({"approval": {"not_after_ns": now}})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_restore_approval_not_started if {
	viol(go("restore", rst({"approval": {"not_before_ns": now + 1}})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_restore_approval_status_not_approved if {
	viol(go("restore", rst({"approval": {"status": "pending"}})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_restore_approver_blank if {
	viol(go("restore", rst({"approval": {"approved_by": ""}})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_block_restore_approved_by_data_owner if {
	viol(go("restore", rst({"approval": {"approved_by_role": "data_owner"}})), "POL-O-10", abort, "1.2.0")
}

test_pol_O_10_pass_defective_restore_ignored_in_other_events if {
	silent_elsewhere(["restore"], rst({"risky_settings": ["debug_port_open"]}), "POL-O-10")
}

# ---------------------------------------------------------------------------
# POL-O-12 서버의 하위 서비스 전송 목적지
# ---------------------------------------------------------------------------

e12 := ["periodic", "update"]

dn(o) := mut({"downstream": o})

test_pol_O_12_pass_destinations_within_approved_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-12")
	}
}

test_pol_O_12_pass_no_destination_observed if {
	no_viol(go("periodic", dn({"observed": [], "approved": ["api.vendor.com"]})), "POL-O-12")
}

test_pol_O_12_block_unapproved_destination_in_every_applicable_event if {
	in_all(e12, dn({"observed": ["api.vendor.com", "evil.example"], "approved": ["api.vendor.com"]}), "POL-O-12", "block_egress", "evil.example")
}

test_pol_O_12_pass_unapproved_destination_ignored_in_other_events if {
	silent_elsewhere(e12, dn({"observed": ["evil.example"], "approved": ["api.vendor.com"]}), "POL-O-12")
}

test_pol_O_12_pass_missing_observation_ignored_in_other_events if {
	silent_elsewhere(e12, json.remove(srv, ["downstream"]), "POL-O-12")
}

test_pol_O_12_block_only_the_unapproved_destination_is_reported if {
	r := go("periodic", dn({"observed": ["api.vendor.com", "evil.example"], "approved": ["api.vendor.com"]}))
	not viol(r, "POL-O-12", "block_egress", "api.vendor.com")
}

test_pol_O_12_block_approved_list_missing if {
	viol(go("periodic", json.remove(srv, ["downstream/approved"])), "POL-O-12", "block_egress", "api.vendor.com")
}

test_pol_O_12_block_approved_list_not_array if {
	viol(go("update", dn({"approved": "api.vendor.com"})), "POL-O-12", "block_egress", "api.vendor.com")
}

test_pol_O_12_block_observed_list_missing_in_every_applicable_event if {
	in_all(e12, json.remove(srv, ["downstream/observed"]), "POL-O-12", "block_egress", "하위 전송 관측 불가")
}

test_pol_O_12_block_downstream_section_missing if {
	viol(go("periodic", json.remove(srv, ["downstream"])), "POL-O-12", "block_egress", "하위 전송 관측 불가")
}

test_pol_O_12_block_observed_list_not_array if {
	viol(go("update", dn({"observed": "api.vendor.com"})), "POL-O-12", "block_egress", "하위 전송 관측 불가")
}

# ---------------------------------------------------------------------------
# POL-O-13 업데이트 뒤 실행 권한 확대
# ---------------------------------------------------------------------------

test_pol_O_13_pass_permissions_within_approved_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-13")
	}
}

test_pol_O_13_pass_fewer_permissions_than_approved if {
	no_viol(go("update", mut({"observed_permissions": [], "approved_permissions": ["fs:read", "net:out"]})), "POL-O-13")
}

test_pol_O_13_block_new_permission_after_update if {
	r := go("update", mut({"observed_permissions": ["fs:read", "fs:write"]}))
	viol(r, "POL-O-13", "block", "fs:write")
	not viol(r, "POL-O-13", "block", "fs:read")
}

test_pol_O_13_pass_new_permission_ignored_in_other_events if {
	silent_elsewhere(["update"], mut({"observed_permissions": ["fs:write"]}), "POL-O-13")
}

test_pol_O_13_block_approved_permissions_missing if {
	viol(go("update", json.remove(srv, ["approved_permissions"])), "POL-O-13", "block", "fs:read")
}

test_pol_O_13_block_approved_permissions_not_array if {
	viol(go("update", mut({"approved_permissions": "fs:read"})), "POL-O-13", "block", "fs:read")
}

test_pol_O_13_block_observed_permissions_missing if {
	viol(go("update", json.remove(srv, ["observed_permissions"])), "POL-O-13", "block", "실행 권한 관측 불가")
}

test_pol_O_13_block_observed_permissions_not_array if {
	viol(go("update", mut({"observed_permissions": "fs:read"})), "POL-O-13", "block", "실행 권한 관측 불가")
}

test_pol_O_13_pass_unobserved_permissions_ignored_in_other_events if {
	silent_elsewhere(["update"], json.remove(srv, ["observed_permissions"]), "POL-O-13")
}

# ---------------------------------------------------------------------------
# POL-O-14 정기 권한 점검의 회수 대상
# ---------------------------------------------------------------------------

test_pol_O_14_pass_nothing_to_revoke_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-14")
	}
}

test_pol_O_14_pass_revoke_list_absent_is_not_a_violation if {
	no_viol(go("periodic", json.remove(srv, ["revoke_confirmed"])), "POL-O-14")
}

test_pol_O_14_block_confirmed_permission_is_revoked if {
	r := go("periodic", mut({"revoke_confirmed": ["fs:write"]}))
	viol(r, "POL-O-14", "revoke", "fs:write")
	r.d.effect == "DENY"
}

test_pol_O_14_block_every_confirmed_permission_is_revoked if {
	r := go("periodic", mut({"revoke_confirmed": ["fs:write", "net:out"]}))
	viol(r, "POL-O-14", "revoke", "fs:write")
	viol(r, "POL-O-14", "revoke", "net:out")
}

test_pol_O_14_block_revoked_even_if_permission_in_use if {
	viol(go("periodic", mut({"revoke_confirmed": ["fs:read"], "in_use_permissions": ["fs:read"]})), "POL-O-14", "revoke", "fs:read")
}

test_pol_O_14_pass_revoke_list_ignored_in_other_events if {
	silent_elsewhere(["periodic"], mut({"revoke_confirmed": ["fs:write"]}), "POL-O-14")
}

test_pol_O_14_block_revoke_list_null if {
	viol(go("periodic", mut({"revoke_confirmed": null})), "POL-O-14", "revoke", "회수 확정 목록 확인 불가")
}

test_pol_O_14_block_revoke_list_not_array if {
	viol(go("periodic", mut({"revoke_confirmed": "fs:write"})), "POL-O-14", "revoke", "회수 확정 목록 확인 불가")
}

test_pol_O_14_pass_unreadable_revoke_list_ignored_in_other_events if {
	silent_elsewhere(["periodic"], mut({"revoke_confirmed": "fs:write"}), "POL-O-14")
}

# ---------------------------------------------------------------------------
# POL-O-15 인증정보 사용 범위·Tool 권한 확대
# ---------------------------------------------------------------------------

e15 := ["periodic", "update"]

test_pol_O_15_pass_scopes_and_permissions_within_approved_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-15")
	}
}

test_pol_O_15_block_credential_scope_expanded_in_every_applicable_event if {
	s := mut({"credential_scopes": {"observed": ["repo:read", "repo:write"], "approved": ["repo:read"]}})
	in_all(e15, s, "POL-O-15", "block", "credential_scopes: repo:write")
}

test_pol_O_15_pass_expansion_ignored_in_other_events if {
	s := mut({"credential_scopes": {"observed": ["repo:write"], "approved": ["repo:read"]}, "tool_permissions": {"observed": ["write"], "approved": ["read"]}})
	silent_elsewhere(e15, s, "POL-O-15")
}

test_pol_O_15_block_tool_permission_expanded_in_every_applicable_event if {
	s := mut({"tool_permissions": {"observed": ["read", "write"], "approved": ["read"]}})
	in_all(e15, s, "POL-O-15", "block", "tool_permissions: write")
}

test_pol_O_15_block_only_the_expanded_scope_is_reported if {
	r := go("periodic", mut({"credential_scopes": {"observed": ["repo:read", "repo:write"], "approved": ["repo:read"]}}))
	not viol(r, "POL-O-15", "block", "credential_scopes: repo:read")
}

test_pol_O_15_block_credential_scopes_approved_missing if {
	viol(go("periodic", json.remove(srv, ["credential_scopes/approved"])), "POL-O-15", "block", "credential_scopes: repo:read")
}

test_pol_O_15_block_tool_permissions_approved_not_array if {
	viol(go("update", mut({"tool_permissions": {"approved": "read"}})), "POL-O-15", "block", "tool_permissions: read")
}

test_pol_O_15_block_credential_scopes_observed_missing_in_every_applicable_event if {
	in_all(e15, json.remove(srv, ["credential_scopes/observed"]), "POL-O-15", "block", "credential_scopes 관측 불가")
}

test_pol_O_15_block_credential_scopes_section_missing if {
	viol(go("periodic", json.remove(srv, ["credential_scopes"])), "POL-O-15", "block", "credential_scopes 관측 불가")
}

test_pol_O_15_block_tool_permissions_observed_missing_in_every_applicable_event if {
	in_all(e15, json.remove(srv, ["tool_permissions/observed"]), "POL-O-15", "block", "tool_permissions 관측 불가")
}

test_pol_O_15_block_tool_permissions_observed_not_array if {
	viol(go("update", mut({"tool_permissions": {"observed": "read"}})), "POL-O-15", "block", "tool_permissions 관측 불가")
}

test_pol_O_15_pass_unobserved_scopes_ignored_in_other_events if {
	silent_elsewhere(e15, json.remove(srv, ["credential_scopes", "tool_permissions"]), "POL-O-15")
}

# ---------------------------------------------------------------------------
# POL-O-19 심각한 미승인 변경·비정상 호출의 즉시 중지
# ---------------------------------------------------------------------------

e19 := ["incident", "periodic"]

inc(l) := mut({"incidents": l})

pd_stop(l) := object.union(pdata, {"stop_severities": l})

test_pol_O_19_pass_no_incident_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-O-19")
	}
}

test_pol_O_19_pass_unconfirmed_critical_incident if {
	no_viol(go("incident", inc([{"severity": "critical", "confirmed": false, "tool": "search"}])), "POL-O-19")
}

test_pol_O_19_pass_high_incident_when_stop_criteria_not_configured if {
	no_viol(go("incident", inc([{"severity": "high", "confirmed": true}])), "POL-O-19")
}

test_pol_O_19_block_confirmed_critical_stops_tool_in_every_applicable_event if {
	in_all(e19, inc([{"severity": "critical", "confirmed": true, "tool": "search"}]), "POL-O-19", "stop", "search")
}

test_pol_O_19_pass_confirmed_critical_ignored_in_other_events if {
	silent_elsewhere(e19, inc([{"severity": "critical", "confirmed": true}]), "POL-O-19")
}

test_pol_O_19_block_confirmed_critical_without_tool_stops_whole_server if {
	r := go("incident", inc([{"severity": "critical", "confirmed": true}]))
	viol(r, "POL-O-19", "stop", "서버 전체")
	r.d.effect == "DENY"
}

test_pol_O_19_block_high_incident_when_data_widens_stop_criteria if {
	viol(go_d("incident", inc([{"severity": "high", "confirmed": true}]), pd_stop(["critical", "high"])), "POL-O-19", "stop", "서버 전체")
}

test_pol_O_19_pass_critical_incident_when_data_narrows_stop_criteria_to_high if {
	r := go_d("incident", inc([{"severity": "critical", "confirmed": true}]), pd_stop(["high"]))
	no_viol(r, "POL-O-19")
}

test_pol_O_19_block_confirmed_flag_as_string if {
	viol(go("incident", inc([{"severity": "critical", "confirmed": "true"}])), "POL-O-19", "stop", "사고 기록 확인 불가")
}

test_pol_O_19_block_confirmed_flag_missing if {
	viol(go("periodic", inc([{"severity": "critical"}])), "POL-O-19", "stop", "사고 기록 확인 불가")
}

test_pol_O_19_block_severity_uppercase if {
	viol(go("incident", inc([{"severity": "CRITICAL", "confirmed": true}])), "POL-O-19", "stop", "사고 기록 확인 불가")
}

test_pol_O_19_block_severity_missing if {
	viol(go("incident", inc([{"confirmed": false}])), "POL-O-19", "stop", "사고 기록 확인 불가")
}

test_pol_O_19_block_incident_record_not_an_object if {
	viol(go("incident", inc(["critical"])), "POL-O-19", "stop", "사고 기록 확인 불가")
}

test_pol_O_19_pass_unreadable_incident_ignored_in_other_events if {
	silent_elsewhere(e19, inc([{"severity": "CRITICAL", "confirmed": "true"}]), "POL-O-19")
}

# ---------------------------------------------------------------------------
# POL-D-07 외부 제공자 이용 종료의 완료 표시
# ---------------------------------------------------------------------------

pt(o) := mut({"provider_termination": o})

test_pol_D_07_pass_evidence_verified_and_new_transfer_blocked_in_every_event if {
	every ev in all_events {
		no_viol(go(ev, srv), "POL-D-07")
	}
}

test_pol_D_07_pass_not_requested_complete_but_transfer_blocked if {
	r := go("provider_termination", pt({"requested_complete": false, "evidence_verified": false}))
	no_viol(r, "POL-D-07")
}

test_pol_D_07_block_evidence_not_verified_keeps_incomplete if {
	r := go("provider_termination", pt({"evidence_verified": false}))
	viol(r, "POL-D-07", "keep_incomplete", "삭제 증빙 미확인 또는 새 전송 차단 미확인")
	not has_pol_action(r, "block_transfer")
	r.d.effect == "DENY"
}

has_pol_action(res, action) if {
	some x in res.v
	x.policy_id == "POL-D-07"
	x.action == action
}

test_pol_D_07_block_evidence_flag_missing if {
	viol(go("provider_termination", json.remove(srv, ["provider_termination/evidence_verified"])), "POL-D-07", "keep_incomplete", "삭제 증빙 미확인 또는 새 전송 차단 미확인")
}

test_pol_D_07_block_evidence_flag_as_string if {
	viol(go("provider_termination", pt({"evidence_verified": "true"})), "POL-D-07", "keep_incomplete", "삭제 증빙 미확인 또는 새 전송 차단 미확인")
}

test_pol_D_07_block_new_transfer_not_blocked if {
	r := go("provider_termination", pt({"new_transfer_blocked": false}))
	viol(r, "POL-D-07", "block_transfer", "이용 종료 제공자로의 새 전송")
	viol(r, "POL-D-07", "keep_incomplete", "삭제 증빙 미확인 또는 새 전송 차단 미확인")
}

test_pol_D_07_block_new_transfer_not_blocked_even_if_not_requested_complete if {
	r := go("provider_termination", pt({"requested_complete": false, "new_transfer_blocked": false}))
	viol(r, "POL-D-07", "block_transfer", "이용 종료 제공자로의 새 전송")
	not has_pol_action(r, "keep_incomplete")
}

test_pol_D_07_block_new_transfer_flag_missing if {
	viol(go("provider_termination", json.remove(srv, ["provider_termination/new_transfer_blocked"])), "POL-D-07", "block_transfer", "이용 종료 제공자로의 새 전송")
}

test_pol_D_07_block_new_transfer_flag_as_string if {
	viol(go("provider_termination", pt({"new_transfer_blocked": "true"})), "POL-D-07", "block_transfer", "이용 종료 제공자로의 새 전송")
}

test_pol_D_07_block_termination_section_missing if {
	viol(go("provider_termination", json.remove(srv, ["provider_termination"])), "POL-D-07", "block_transfer", "이용 종료 제공자로의 새 전송")
}

test_pol_D_07_pass_defective_termination_ignored_in_other_events if {
	s := pt({"requested_complete": true, "evidence_verified": false, "new_transfer_blocked": false})
	silent_elsewhere(["provider_termination"], s, "POL-D-07")
}
