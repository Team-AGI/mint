# 정책별 결정적 회귀 시험 — mcp.pol.resource. 규칙 본문마다 막는 입력(block)과 지나가는 입력(pass)을 고정한다.
# 기준 입력은 boundary_test.rego의 Prompt 사용·Resource 읽기 정상 입력이며, 목록·변경 단계는 이 파일에서 만든다.
# 이름 규칙: test_pol_<ID, POL- 제외·- 는 _>_block_* / test_pol_<ID>_pass_* / test_input_contract_*.
package mcp.pol.matrix_resource_test

import data.mcp.pol.boundary_test as bt
import data.mcp.pol.resource
import rego.v1

pd := bt.pol_data

# 변경 단계의 기준 데이터는 srv에 승인 출처를 더한 것이다.
upd_d := object.union(pd, {"servers": {"srv": {"resource_sources": ["https://docs.corp"]}}})

bare := {"trusted": true, "now_ns": bt.now}

run(req, facts, resp, d) := fs if {
	fs := resource.findings with input as {"request": req, "facts": facts, "response": resp}
		with data.pol as d
}

fnd(req, facts) := run(req, facts, {}, pd)

fnd_d(req, facts, d) := run(req, facts, {}, d)

has(fs, pol) if {
	some f in fs
	f.policy_id == pol
}

# 요청·사실 기준 입력
preq := bt.prompt_req("srv")

pf := bt.prompt_facts

rreq := bt.read_resource("srv")

rf := bt.resource_facts

lreq := {"stage": "resource_list", "user": "kim", "server_id": "srv"}

lf := object.union(bare, {"permitted_resources": ["r1", "r2"], "deleted_resources": []})

lresp := {"resources": ["r1"]}

ureq := {"stage": "resource_update", "user": "kim", "server_id": "srv"}

uf := object.union(bare, {"change": {"source": "https://docs.corp", "within_approved_scope": true}})

pp(p) := object.union(pf, p)

rr(p) := object.union(rf, p)

fnd_l(req, facts, resp) := run(req, facts, resp, pd)

fnd_u(req, facts) := run(req, facts, {}, upd_d)

srv_d(p) := object.union(pd, {"servers": {"srv": p}})

# ---------------------------------------------------------------------------
# 기준 입력
# ---------------------------------------------------------------------------

test_baseline_prompt_use_allow if count(fnd(preq, pf)) == 0

test_baseline_resource_read_allow if count(fnd(rreq, rf)) == 0

test_baseline_resource_list_allow if count(fnd_l(lreq, lf, lresp)) == 0

test_baseline_resource_update_allow if count(fnd_u(ureq, uf)) == 0

# ---------------------------------------------------------------------------
# INPUT_CONTRACT
# ---------------------------------------------------------------------------

test_input_contract_pass_every_stage if {
	not has(fnd(preq, pf), "INPUT_CONTRACT")
	not has(fnd(rreq, rf), "INPUT_CONTRACT")
	not has(fnd_l(lreq, lf, lresp), "INPUT_CONTRACT")
	not has(fnd_u(ureq, uf), "INPUT_CONTRACT")
}

test_input_contract_block_untrusted if has(fnd(rreq, object.union(rf, {"trusted": false})), "INPUT_CONTRACT")

test_input_contract_block_trusted_missing if has(fnd(rreq, json.remove(rf, ["trusted"])), "INPUT_CONTRACT")

test_input_contract_block_now_ns_missing if has(fnd(rreq, json.remove(rf, ["now_ns"])), "INPUT_CONTRACT")

test_input_contract_block_now_ns_string if has(fnd(rreq, object.union(rf, {"now_ns": "1"})), "INPUT_CONTRACT")

test_input_contract_block_request_missing if {
	fs := resource.findings with input as {"facts": rf} with data.pol as pd
	has(fs, "INPUT_CONTRACT")
}

test_input_contract_block_request_not_object if {
	fs := resource.findings with input as {"request": "x", "facts": rf} with data.pol as pd
	has(fs, "INPUT_CONTRACT")
}

test_input_contract_block_unknown_stage if has(fnd(object.union(rreq, {"stage": "resource_delete"}), rf), "INPUT_CONTRACT")

test_input_contract_block_stage_missing if has(fnd(json.remove(rreq, ["stage"]), rf), "INPUT_CONTRACT")

test_input_contract_block_user_missing if has(fnd(json.remove(rreq, ["user"]), rf), "INPUT_CONTRACT")

test_input_contract_block_user_empty if has(fnd(object.union(rreq, {"user": ""}), rf), "INPUT_CONTRACT")

test_input_contract_block_user_not_string if has(fnd(object.union(rreq, {"user": 1}), rf), "INPUT_CONTRACT")

test_input_contract_block_server_id_missing if has(fnd(json.remove(rreq, ["server_id"]), rf), "INPUT_CONTRACT")

test_input_contract_block_server_id_empty if has(fnd(object.union(rreq, {"server_id": ""}), rf), "INPUT_CONTRACT")

# ---------------------------------------------------------------------------
# POL-O-05 Prompt 템플릿 승인본
# ---------------------------------------------------------------------------

test_pol_O_05_pass_hash_matches_approved if not has(fnd(preq, pf), "POL-O-05")

test_pol_O_05_pass_other_stage_not_checked if {
	not has(fnd(rreq, bare), "POL-O-05")
	not has(fnd_l(lreq, bare, lresp), "POL-O-05")
	not has(fnd_u(ureq, bare), "POL-O-05")
}

test_pol_O_05_block_hash_differs if has(fnd(preq, pp({"prompt_sha256": "p9"})), "POL-O-05")

test_pol_O_05_block_hash_missing if has(fnd(preq, json.remove(pf, ["prompt_sha256"])), "POL-O-05")

test_pol_O_05_block_hash_blank if has(fnd(preq, pp({"prompt_sha256": " "})), "POL-O-05")

test_pol_O_05_block_hash_not_string if has(fnd(preq, pp({"prompt_sha256": 1})), "POL-O-05")

test_pol_O_05_block_prompt_not_registered if has(fnd(object.union(preq, {"prompt": "unknown"}), pf), "POL-O-05")

test_pol_O_05_block_prompt_name_missing if has(fnd(json.remove(preq, ["prompt"]), pf), "POL-O-05")

test_pol_O_05_block_prompt_name_blank if has(fnd(object.union(preq, {"prompt": "  "}), pf), "POL-O-05")

test_pol_O_05_block_server_has_no_prompts if has(fnd_d(preq, pf, json.remove(pd, ["servers/srv/prompts"])), "POL-O-05")

test_pol_O_05_block_approved_hash_missing if has(fnd_d(preq, pf, json.remove(pd, ["servers/srv/prompts/summarize/sha256"])), "POL-O-05")

# ---------------------------------------------------------------------------
# POL-I-07 Prompt 지시 유형·사용 권한
# ---------------------------------------------------------------------------

test_pol_I_07_pass_clean_prompt_with_permission if not has(fnd(preq, pf), "POL-I-07")

test_pol_I_07_pass_other_stage_not_checked if {
	not has(fnd(rreq, bare), "POL-I-07")
	not has(fnd_l(lreq, bare, lresp), "POL-I-07")
	not has(fnd_u(ureq, bare), "POL-I-07")
}

test_pol_I_07_block_blocked_instruction_type if has(fnd(preq, pp({"prompt_scan": {"blocked_types": ["exfiltrate"]}})), "POL-I-07")

test_pol_I_07_block_scan_result_missing if has(fnd(preq, json.remove(pf, ["prompt_scan"])), "POL-I-07")

test_pol_I_07_block_scan_list_missing if has(fnd(preq, json.remove(pf, ["prompt_scan/blocked_types"])), "POL-I-07")

test_pol_I_07_block_scan_list_not_array if has(fnd(preq, pp({"prompt_scan": {"blocked_types": "none"}})), "POL-I-07")

test_pol_I_07_block_acl_missing if has(fnd(preq, json.remove(pf, ["acl"])), "POL-I-07")

test_pol_I_07_block_user_lacks_permission if has(fnd(preq, pp({"acl": {"user_can": false}})), "POL-I-07")

test_pol_I_07_block_permission_flag_as_string if has(fnd(preq, pp({"acl": {"user_can": "true"}})), "POL-I-07")

test_pol_I_07_block_acl_for_other_user if has(fnd(preq, pp({"acl": {"user": "lee"}})), "POL-I-07")

test_pol_I_07_block_acl_for_other_prompt if has(fnd(preq, pp({"acl": {"prompt": "other"}})), "POL-I-07")

test_pol_I_07_block_acl_prompt_missing if has(fnd(preq, json.remove(pf, ["acl/prompt"])), "POL-I-07")

test_pol_I_07_block_request_prompt_name_missing if has(fnd(json.remove(preq, ["prompt"]), pf), "POL-I-07")

test_pol_I_07_block_request_prompt_name_blank if has(fnd(object.union(preq, {"prompt": " "}), pp({"acl": {"prompt": " "}})), "POL-I-07")

# ---------------------------------------------------------------------------
# POL-E-10 Resource 반환의 사용자 권한
# ---------------------------------------------------------------------------

test_pol_E_10_pass_user_may_read_resolved_resource if not has(fnd(rreq, rf), "POL-E-10")

test_pol_E_10_pass_other_stage_not_checked if {
	not has(fnd(preq, bare), "POL-E-10")
	not has(fnd_l(lreq, bare, lresp), "POL-E-10")
	not has(fnd_u(ureq, bare), "POL-E-10")
}

test_pol_E_10_block_resolved_id_missing if has(fnd(rreq, json.remove(rf, ["resource/resolved_id"])), "POL-E-10")

test_pol_E_10_block_resolved_id_blank if has(fnd(rreq, rr({"resource": {"resolved_id": " "}, "acl": {"resource_id": " "}})), "POL-E-10")

test_pol_E_10_block_resolved_id_not_string if has(fnd(rreq, rr({"resource": {"resolved_id": 1}, "acl": {"resource_id": 1}})), "POL-E-10")

test_pol_E_10_block_acl_missing if has(fnd(rreq, json.remove(rf, ["acl"])), "POL-E-10")

test_pol_E_10_block_user_lacks_permission if has(fnd(rreq, rr({"acl": {"user_can": false}})), "POL-E-10")

test_pol_E_10_block_permission_flag_as_string if has(fnd(rreq, rr({"acl": {"user_can": "true"}})), "POL-E-10")

test_pol_E_10_block_acl_for_other_user if has(fnd(rreq, rr({"acl": {"user": "lee"}})), "POL-E-10")

test_pol_E_10_block_acl_for_other_resource if has(fnd(rreq, rr({"acl": {"resource_id": "res-2"}})), "POL-E-10")

test_pol_E_10_block_acl_resource_missing if has(fnd(rreq, json.remove(rf, ["acl/resource_id"])), "POL-E-10")

# ---------------------------------------------------------------------------
# POL-O-03 Resource 목록 노출
# ---------------------------------------------------------------------------

lfp(p) := object.union(lf, p)

test_pol_O_03_pass_permitted_and_not_deleted if not has(fnd_l(lreq, lf, lresp), "POL-O-03")

test_pol_O_03_pass_empty_list if not has(fnd_l(lreq, lf, {"resources": []}), "POL-O-03")

test_pol_O_03_pass_deleted_resource_not_listed if not has(fnd_l(lreq, lfp({"deleted_resources": ["r9"]}), lresp), "POL-O-03")

test_pol_O_03_pass_other_stage_not_checked if {
	not has(run(rreq, bare, {"resources": ["x"]}, pd), "POL-O-03")
	not has(run(preq, bare, {"resources": ["x"]}, pd), "POL-O-03")
	not has(run(ureq, bare, {"resources": ["x"]}, pd), "POL-O-03")
}

test_pol_O_03_block_resource_outside_permission if has(fnd_l(lreq, lf, {"resources": ["r1", "r3"]}), "POL-O-03")

test_pol_O_03_block_deleted_resource_listed if has(fnd_l(lreq, lfp({"deleted_resources": ["r1"]}), lresp), "POL-O-03")

test_pol_O_03_block_deleted_list_missing if has(fnd_l(lreq, json.remove(lf, ["deleted_resources"]), lresp), "POL-O-03")

test_pol_O_03_block_deleted_list_not_array if has(fnd_l(lreq, lfp({"deleted_resources": "none"}), lresp), "POL-O-03")

test_pol_O_03_block_permitted_list_missing if has(fnd_l(lreq, json.remove(lf, ["permitted_resources"]), lresp), "POL-O-03")

test_pol_O_03_block_permitted_list_not_array if has(fnd_l(lreq, lfp({"permitted_resources": "all"}), lresp), "POL-O-03")

test_pol_O_03_block_listed_resources_missing if has(fnd_l(lreq, lf, {}), "POL-O-03")

test_pol_O_03_block_listed_resources_not_array if has(fnd_l(lreq, lf, {"resources": "r1"}), "POL-O-03")

# ---------------------------------------------------------------------------
# POL-O-04 중요 Resource의 출처·변경 범위
# ---------------------------------------------------------------------------

ufp(p) := object.union(uf, {"change": p})

test_pol_O_04_pass_approved_source_within_scope if not has(fnd_u(ureq, uf), "POL-O-04")

test_pol_O_04_pass_other_stage_not_checked if {
	not has(fnd(rreq, bare), "POL-O-04")
	not has(fnd(preq, bare), "POL-O-04")
	not has(fnd_l(lreq, bare, lresp), "POL-O-04")
}

test_pol_O_04_block_source_not_approved if has(fnd_u(ureq, ufp({"source": "https://evil.example"})), "POL-O-04")

test_pol_O_04_block_source_missing if has(fnd_u(ureq, json.remove(uf, ["change/source"])), "POL-O-04")

test_pol_O_04_block_outside_approved_scope if has(fnd_u(ureq, ufp({"within_approved_scope": false})), "POL-O-04")

test_pol_O_04_block_scope_flag_as_string if has(fnd_u(ureq, ufp({"within_approved_scope": "true"})), "POL-O-04")

test_pol_O_04_block_scope_flag_missing if has(fnd_u(ureq, json.remove(uf, ["change/within_approved_scope"])), "POL-O-04")

test_pol_O_04_block_change_missing if has(fnd_u(ureq, json.remove(uf, ["change"])), "POL-O-04")

test_pol_O_04_block_server_has_no_approved_sources if has(fnd(ureq, uf), "POL-O-04")

# ---------------------------------------------------------------------------
# POL-R-01 등록부에 없는 서버
# ---------------------------------------------------------------------------

ghost := {"server_id": "ghost"}

test_pol_R_01_pass_registered_server_every_stage if {
	not has(fnd(preq, pf), "POL-R-01")
	not has(fnd(rreq, rf), "POL-R-01")
	not has(fnd_l(lreq, lf, lresp), "POL-R-01")
	not has(fnd_u(ureq, uf), "POL-R-01")
}

test_pol_R_01_block_unregistered_server_prompt_use if has(fnd(object.union(preq, ghost), pf), "POL-R-01")

test_pol_R_01_block_unregistered_server_resource_read if has(fnd(object.union(rreq, ghost), rf), "POL-R-01")

test_pol_R_01_block_unregistered_server_resource_list if has(fnd_l(object.union(lreq, ghost), lf, lresp), "POL-R-01")

test_pol_R_01_block_unregistered_server_resource_update if has(fnd_u(object.union(ureq, ghost), uf), "POL-R-01")

test_pol_R_01_block_registry_entry_not_object if has(fnd_d(rreq, rf, object.union(pd, {"servers": {"srv": "x"}})), "POL-R-01")

# ---------------------------------------------------------------------------
# POL-O-19 긴급 중지된 서버
# ---------------------------------------------------------------------------

test_pol_O_19_pass_active_server if not has(fnd(rreq, rf), "POL-O-19")

test_pol_O_19_pass_decommissioned_server_is_not_suspension if not has(fnd_d(rreq, rf, srv_d({"state": "decommissioned"})), "POL-O-19")

test_pol_O_19_block_suspended_server_resource_read if has(fnd_d(rreq, rf, srv_d({"state": "suspended"})), "POL-O-19")

test_pol_O_19_block_suspended_server_prompt_use if has(fnd_d(preq, pf, srv_d({"state": "suspended"})), "POL-O-19")

test_pol_O_19_block_suspended_server_resource_list if has(run(lreq, lf, lresp, srv_d({"state": "suspended"})), "POL-O-19")

# ---------------------------------------------------------------------------
# POL-D-01 폐기된 서버
# ---------------------------------------------------------------------------

test_pol_D_01_pass_active_server if not has(fnd(rreq, rf), "POL-D-01")

test_pol_D_01_pass_suspended_server_is_not_retirement if not has(fnd_d(rreq, rf, srv_d({"state": "suspended"})), "POL-D-01")

test_pol_D_01_block_server_decommissioning if has(fnd_d(rreq, rf, srv_d({"state": "decommissioning"})), "POL-D-01")

test_pol_D_01_block_server_decommissioned if has(fnd_d(rreq, rf, srv_d({"state": "decommissioned"})), "POL-D-01")

test_pol_D_01_block_server_state_unknown_value if has(fnd_d(rreq, rf, srv_d({"state": "Active"})), "POL-D-01")

test_pol_D_01_block_server_state_null if has(fnd_d(rreq, rf, srv_d({"state": null})), "POL-D-01")

test_pol_D_01_block_decommissioned_server_prompt_use if has(fnd_d(preq, pf, srv_d({"state": "decommissioned"})), "POL-D-01")

test_pol_O_05_block_blank_prompt_name_even_if_registered if {
	d := object.union(pd, {"servers": {"srv": {"prompts": {"  ": {"sha256": "p1"}}}}})
	has(fnd_d(object.union(preq, {"prompt": "  "}), pf, d), "POL-O-05")
}

test_pol_O_05_block_blank_hash_even_if_equal if {
	d := object.union(pd, {"servers": {"srv": {"prompts": {"summarize": {"sha256": " "}}}}})
	has(fnd_d(preq, pp({"prompt_sha256": " "}), d), "POL-O-05")
}
