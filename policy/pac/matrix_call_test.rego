# 정책별 결정적 회귀 시험 — mcp.pol.call. 규칙 본문마다 막는 입력(block)과 지나가는 입력(pass)을 한 건씩 고정한다.
# 기준 입력은 boundary_test.rego의 정상 호출(ALLOW)이며, 시험마다 한 가지만 바꿔 해당 규칙이 걸리는지 본다.
# 이름 규칙: test_pol_<ID, POL- 제외·- 는 _>_block_* / test_pol_<ID>_pass_* / test_input_contract_*.
package mcp.pol.matrix_call_test

import data.mcp.pol.boundary_test as bt
import data.mcp.pol.call
import rego.v1

pd := bt.pol_data

rq := bt.read_req

bf := bt.base_facts

resp0 := {"items": 5, "bytes": 1000}

pub := "93.184.216.34"

bare := {"trusted": true, "now_ns": bt.now}

run(req, facts, resp, d) := fs if {
	fs := call.findings with input as {"request": req, "facts": facts, "response": resp}
		with data.pol as d
}

fnd(req, facts) := run(req, facts, resp0, pd)

fnd_d(req, facts, d) := run(req, facts, resp0, d)

fnd_r(req, facts, resp) := run(req, facts, resp, pd)

has(fs, pol) if {
	some f in fs
	f.policy_id == pol
}

hasx(fs, pol, eff) if {
	some f in fs
	f.policy_id == pol
	f.effect == eff
}

n_pol(fs, pol) := count({f | some f in fs; f.policy_id == pol})

# 요청·사실·데이터 변형 도구
rp(p) := object.union(rq, p)

rx(paths) := json.remove(rq, paths)

fp(p) := object.union(bf, p)

fx(paths) := json.remove(bf, paths)

dp(p) := object.union(pd, p)

dx(paths) := json.remove(pd, paths)

tool_d(p) := dp({"servers": {"srv": {"tools": {"search": p}}}})

mail_d(p) := dp({"servers": {"srv": {"tools": {"mail": p}}}})

fetch_d(p) := dp({"servers": {"srv": {"tools": {"fetch": p}}}})

srv_d(p) := dp({"servers": {"srv": p}})

# 외부 전송·URL 조회 기준 입력
sr := bt.send_req

sf := bt.send_facts(pub)

sfp(p) := object.union(sf, p)

fr := bt.fetch_req

ff := bt.fetch_facts(pub)

# 응답·목록 단계
rs(p) := object.union(rp({"stage": "response"}), p)

at_resp(p, f) := fnd(rs(p), object.union(bare, f))

lreq := object.union(json.remove(rq, ["operation", "target"]), {"stage": "list"})

lfacts := fp({"permitted_tools": ["search"]})

lresp := {"tools": ["search"], "cached": false}

fnd_l(req, facts, resp) := run(req, facts, resp, pd)

# ---------------------------------------------------------------------------
# 기준 입력
# ---------------------------------------------------------------------------

test_baseline_read_allow if bt.run_call(rq, bf).effect == "ALLOW"

test_baseline_send_allow if bt.run_call(sr, sf).effect == "ALLOW"

test_baseline_fetch_allow if bt.run_call(fr, ff).effect == "ALLOW"

test_baseline_list_allow if count(fnd_l(lreq, lfacts, lresp)) == 0

test_baseline_response_allow if count(fnd(rs({}), bf)) == 0

# ---------------------------------------------------------------------------
# INPUT_CONTRACT
# ---------------------------------------------------------------------------

test_input_contract_pass_baseline if not has(fnd(rq, bf), "INPUT_CONTRACT")

test_input_contract_block_untrusted if has(fnd(rq, fp({"trusted": false})), "INPUT_CONTRACT")

test_input_contract_block_trusted_missing if has(fnd(rq, fx(["trusted"])), "INPUT_CONTRACT")

test_input_contract_block_now_ns_missing if has(fnd(rq, fx(["now_ns"])), "INPUT_CONTRACT")

test_input_contract_block_now_ns_string if has(fnd(rq, fp({"now_ns": "1793000000000000000"})), "INPUT_CONTRACT")

test_input_contract_block_request_missing if {
	fs := call.findings with input as {"facts": bf} with data.pol as pd
	has(fs, "INPUT_CONTRACT")
}

test_input_contract_block_request_not_object if {
	fs := call.findings with input as {"request": "x", "facts": bf} with data.pol as pd
	has(fs, "INPUT_CONTRACT")
}

test_input_contract_block_unknown_stage if has(fnd(rp({"stage": "other"}), bf), "INPUT_CONTRACT")

test_input_contract_block_stage_missing if has(fnd(rx(["stage"]), bf), "INPUT_CONTRACT")

test_input_contract_pass_response_and_list_stage if {
	not has(fnd(rs({}), bf), "INPUT_CONTRACT")
	not has(fnd_l(lreq, lfacts, lresp), "INPUT_CONTRACT")
}

test_input_contract_block_id_missing if has(fnd(rx(["id"]), bf), "INPUT_CONTRACT")

test_input_contract_block_id_empty if has(fnd(rp({"id": ""}), bf), "INPUT_CONTRACT")

test_input_contract_block_id_not_string if has(fnd(rp({"id": 1}), bf), "INPUT_CONTRACT")

test_input_contract_block_user_missing if has(fnd(rx(["user"]), bf), "INPUT_CONTRACT")

test_input_contract_block_agent_empty if has(fnd(rp({"agent": ""}), bf), "INPUT_CONTRACT")

test_input_contract_block_server_id_missing if has(fnd(rx(["server_id"]), bf), "INPUT_CONTRACT")

test_input_contract_block_tool_empty if has(fnd(rp({"tool": ""}), bf), "INPUT_CONTRACT")

test_input_contract_block_operation_missing if has(fnd(rx(["operation"]), bf), "INPUT_CONTRACT")

test_input_contract_block_operation_unknown if has(fnd(rp({"operation": "destroy"}), bf), "INPUT_CONTRACT")

test_input_contract_pass_every_known_operation if {
	every op in ["read", "write", "delete", "share", "external_send", "execute"] {
		not has(fnd(rp({"operation": op}), bf), "INPUT_CONTRACT")
	}
}

test_input_contract_pass_list_without_operation if not has(fnd_l(lreq, lfacts, lresp), "INPUT_CONTRACT")

test_input_contract_block_source_server_missing_at_request if has(fnd(rx(["source_server"]), bf), "INPUT_CONTRACT")

test_input_contract_block_source_server_blank_at_request if has(fnd(rp({"source_server": "  "}), bf), "INPUT_CONTRACT")

test_input_contract_pass_source_server_missing_at_response if not has(fnd(json.remove(rs({}), ["source_server"]), bf), "INPUT_CONTRACT")

# ---------------------------------------------------------------------------
# POL-I-03 권한표
# ---------------------------------------------------------------------------

pt(p) := dp({"permission_table": [object.union(bt.grant("search", "internal_doc", "read"), p)]})

test_pol_I_03_pass_baseline_grant if not has(fnd(rq, bf), "POL-I-03")

test_pol_I_03_pass_second_entry_matches if {
	d := dp({"permission_table": [bt.grant("search", "internal_doc", "write"), bt.grant("search", "internal_doc", "read")]})
	not has(fnd_d(rq, bf, d), "POL-I-03")
}

test_pol_I_03_pass_entry_started_exactly_now if not has(fnd_d(rq, bf, pt({"not_before_ns": bt.now})), "POL-I-03")

test_pol_I_03_pass_response_stage_not_checked if not has(at_resp({"user": "lee"}, {}), "POL-I-03")

test_pol_I_03_block_user_not_in_table if has(fnd(rp({"user": "lee"}), bf), "POL-I-03")

test_pol_I_03_block_entry_server_differs if has(fnd_d(rq, bf, pt({"server_id": "other"})), "POL-I-03")

test_pol_I_03_block_entry_tool_differs if has(fnd_d(rq, bf, pt({"tool": "fetch"})), "POL-I-03")

test_pol_I_03_block_entry_data_class_differs if has(fnd_d(rq, bf, pt({"data_class": "public_doc"})), "POL-I-03")

test_pol_I_03_block_entry_operation_differs if has(fnd_d(rq, bf, pt({"operation": "write"})), "POL-I-03")

test_pol_I_03_block_request_data_class_missing if has(fnd(rx(["target/data_class"]), bf), "POL-I-03")

test_pol_I_03_block_empty_table if has(fnd_d(rq, bf, dp({"permission_table": []})), "POL-I-03")

test_pol_I_03_block_table_missing if has(fnd_d(rq, bf, dx(["permission_table"])), "POL-I-03")

test_pol_I_03_block_entry_expired_exactly_now if has(fnd_d(rq, bf, pt({"not_after_ns": bt.now})), "POL-I-03")

test_pol_I_03_block_entry_end_missing if has(fnd_d(rq, bf, json.remove(pt({}), ["permission_table/0/not_after_ns"])), "POL-I-03")

test_pol_I_03_block_entry_not_yet_valid if has(fnd_d(rq, bf, pt({"not_before_ns": bt.now + 1})), "POL-I-03")

test_pol_I_03_block_entry_status_pending if has(fnd_d(rq, bf, pt({"status": "pending"})), "POL-I-03")

test_pol_I_03_block_entry_approver_empty if has(fnd_d(rq, bf, pt({"approved_by": ""})), "POL-I-03")

test_pol_I_03_block_entry_wrong_approver_role if has(fnd_d(rq, bf, pt({"approved_by_role": "security_admin"})), "POL-I-03")

# ---------------------------------------------------------------------------
# POL-E-01 위임 범위
# ---------------------------------------------------------------------------

dl(p) := dp({"delegations": [object.union(bt.grant("search", "internal_doc", "read"), p)]})

test_pol_E_01_pass_baseline_delegation if not has(fnd(rq, bf), "POL-E-01")

test_pol_E_01_pass_response_stage_not_checked if not has(at_resp({"user": "lee"}, {}), "POL-E-01")

test_pol_E_01_block_user_differs if has(fnd_d(rq, bf, dl({"user": "lee"})), "POL-E-01")

test_pol_E_01_block_agent_differs if has(fnd_d(rq, bf, dl({"agent": "other-agent"})), "POL-E-01")

test_pol_E_01_block_server_differs if has(fnd_d(rq, bf, dl({"server_id": "other"})), "POL-E-01")

test_pol_E_01_block_tool_differs if has(fnd_d(rq, bf, dl({"tool": "fetch"})), "POL-E-01")

test_pol_E_01_block_data_class_differs if has(fnd_d(rq, bf, dl({"data_class": "public_doc"})), "POL-E-01")

test_pol_E_01_block_operation_differs if has(fnd_d(rq, bf, dl({"operation": "write"})), "POL-E-01")

test_pol_E_01_block_agent_in_request_differs if has(fnd(rp({"agent": "other-agent"}), bf), "POL-E-01")

test_pol_E_01_block_no_delegations if has(fnd_d(rq, bf, dp({"delegations": []})), "POL-E-01")

test_pol_E_01_block_delegation_expired if has(fnd_d(rq, bf, dl({"not_after_ns": bt.now})), "POL-E-01")

# ---------------------------------------------------------------------------
# POL-E-02 호출마다 새 판정
# ---------------------------------------------------------------------------

test_pol_E_02_pass_fresh_lookup if not has(fnd(rq, bf), "POL-E-02")

test_pol_E_02_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-E-02")

test_pol_E_02_block_lookup_failed if has(fnd(rq, fp({"permission_lookup": {"status": "error"}})), "POL-E-02")

test_pol_E_02_block_lookup_for_other_request if has(fnd(rq, fp({"permission_lookup": {"request_id": "r0"}})), "POL-E-02")

test_pol_E_02_block_lookup_missing if has(fnd(rq, fx(["permission_lookup"])), "POL-E-02")

# ---------------------------------------------------------------------------
# POL-E-03 문서 단위 권한
# ---------------------------------------------------------------------------

dg(p) := dp({"document_grants": [object.union(pd.document_grants[0], p)]})

doc9 := rp({"target": {"doc_id": "doc-9"}})

test_pol_E_03_pass_granted_document if not has(fnd(rq, bf), "POL-E-03")

test_pol_E_03_pass_tool_not_document_scoped if not has(fnd_d(doc9, bf, tool_d({"document_scoped": false})), "POL-E-03")

test_pol_E_03_pass_scope_flag_absent if not has(fnd_d(doc9, bf, dx(["servers/srv/tools/search/document_scoped"])), "POL-E-03")

test_pol_E_03_pass_grant_approver_role_not_checked if not has(fnd_d(rq, bf, dg({"approved_by_role": "other"})), "POL-E-03")

test_pol_E_03_pass_response_stage_not_checked if not has(at_resp({"target": {"doc_id": "doc-9"}}, {}), "POL-E-03")

test_pol_E_03_block_other_document if has(fnd(doc9, bf), "POL-E-03")

test_pol_E_03_block_grant_user_differs if has(fnd_d(rq, bf, dg({"user": "lee"})), "POL-E-03")

test_pol_E_03_block_grant_agent_differs if has(fnd_d(rq, bf, dg({"agent": "other-agent"})), "POL-E-03")

test_pol_E_03_block_grant_server_differs if has(fnd_d(rq, bf, dg({"server_id": "other"})), "POL-E-03")

test_pol_E_03_block_grant_tool_differs if has(fnd_d(rq, bf, dg({"tool": "fetch"})), "POL-E-03")

test_pol_E_03_block_grant_document_differs if has(fnd_d(rq, bf, dg({"doc_id": "doc-2"})), "POL-E-03")

test_pol_E_03_block_no_grants if has(fnd_d(rq, bf, dp({"document_grants": []})), "POL-E-03")

test_pol_E_03_block_grant_expired if has(fnd_d(rq, bf, dg({"not_after_ns": bt.now})), "POL-E-03")

test_pol_E_03_block_document_id_missing if has(fnd(rx(["target/doc_id"]), bf), "POL-E-03")

test_pol_E_03_block_document_id_not_string if {
	d := dp({"document_grants": [object.union(pd.document_grants[0], {"doc_id": 1})]})
	has(fnd_d(rp({"target": {"doc_id": 1}}), bf, d), "POL-E-03")
}

# ---------------------------------------------------------------------------
# POL-R-02 예외 승인 만료
# ---------------------------------------------------------------------------

exc(p) := dp({"exceptions": [object.union(object.union(bt.admin_ok, {"policy_id": "POL-R-02", "target": "srv", "scope": ["search"]}), p)]})

exfacts := fp({"approval": {"basis": "exception"}})

test_pol_R_02_pass_normal_basis if not has(fnd(rq, bf), "POL-R-02")

test_pol_R_02_pass_valid_exception if not has(fnd_d(rq, exfacts, exc({})), "POL-R-02")

test_pol_R_02_pass_response_stage_not_checked if {
	not has(at_resp({}, {"approval": {"basis": "exception"}}), "POL-R-02")
	not has(at_resp({}, {}), "POL-R-02")
}

test_pol_R_02_block_exception_without_entry if has(fnd(rq, exfacts), "POL-R-02")

test_pol_R_02_block_exception_target_differs if has(fnd_d(rq, exfacts, exc({"target": "other"})), "POL-R-02")

test_pol_R_02_block_exception_scope_lacks_tool if has(fnd_d(rq, exfacts, exc({"scope": ["fetch"]})), "POL-R-02")

test_pol_R_02_block_exception_for_other_policy if has(fnd_d(rq, exfacts, exc({"policy_id": "POL-O-08"})), "POL-R-02")

test_pol_R_02_block_exception_expired if has(fnd_d(rq, exfacts, exc({"not_after_ns": bt.now})), "POL-R-02")

test_pol_R_02_block_exception_wrong_role if has(fnd_d(rq, exfacts, exc({"approved_by_role": "data_owner"})), "POL-R-02")

test_pol_R_02_block_exception_not_approved if has(fnd_d(rq, exfacts, exc({"status": "pending"})), "POL-R-02")

test_pol_R_02_block_basis_missing if has(fnd(rq, fx(["approval"])), "POL-R-02")

test_pol_R_02_block_basis_unknown_value if has(fnd(rq, fp({"approval": {"basis": "other"}})), "POL-R-02")

# ---------------------------------------------------------------------------
# POL-R-04 서버·Tool 정확한 조합
# ---------------------------------------------------------------------------

test_pol_R_04_pass_exact_match if not has(fnd(rq, bf), "POL-R-04")

test_pol_R_04_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-R-04")

test_pol_R_04_block_tool_not_registered if has(fnd(rp({"tool": "ghost"}), bf), "POL-R-04")

test_pol_R_04_block_two_catalog_matches if has(fnd(rq, fp({"catalog": {"matches": 2}})), "POL-R-04")

test_pol_R_04_block_zero_catalog_matches if has(fnd(rq, fp({"catalog": {"matches": 0}})), "POL-R-04")

test_pol_R_04_block_catalog_matches_missing if has(fnd(rq, fx(["catalog/matches"])), "POL-R-04")

test_pol_R_04_block_catalog_matches_string if has(fnd(rq, fp({"catalog": {"matches": "1"}})), "POL-R-04")

test_pol_R_04_block_tool_entry_not_object if has(fnd_d(rq, bf, dp({"servers": {"srv": {"tools": {"search": "x"}}}})), "POL-R-04")

# ---------------------------------------------------------------------------
# POL-R-05 토큰
# ---------------------------------------------------------------------------

tok(p) := fp({"token": p})

local_only := fx(["token"])

test_pol_R_05_pass_valid_token if not has(fnd(rq, bf), "POL-R-05")

test_pol_R_05_pass_token_valid_until_next_ns if not has(fnd(rq, tok({"expires_ns": bt.now + 1})), "POL-R-05")

test_pol_R_05_pass_local_server_without_token if {
	f := object.union(local_only, {"token": {"used": false}})
	not has(fnd_d(rq, f, srv_d({"kind": "local"})), "POL-R-05")
}

test_pol_R_05_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-R-05")

test_pol_R_05_block_token_invalid if has(fnd(rq, tok({"valid": false})), "POL-R-05")

test_pol_R_05_block_token_valid_as_string if has(fnd(rq, tok({"valid": "true"})), "POL-R-05")

test_pol_R_05_block_token_for_other_server if has(fnd(rq, tok({"audience": "other"})), "POL-R-05")

test_pol_R_05_block_token_expired_exactly_now if has(fnd(rq, tok({"expires_ns": bt.now})), "POL-R-05")

test_pol_R_05_block_token_expired_earlier if has(fnd(rq, tok({"expires_ns": bt.now - 1})), "POL-R-05")

test_pol_R_05_block_token_expiry_not_number if has(fnd(rq, tok({"expires_ns": "later"})), "POL-R-05")

test_pol_R_05_block_token_missing if has(fnd(rq, fx(["token"])), "POL-R-05")

test_pol_R_05_block_token_unused_on_remote_server if {
	f := object.union(local_only, {"token": {"used": false}})
	has(fnd(rq, f), "POL-R-05")
}

test_pol_R_05_block_token_unused_on_server_of_other_kind if {
	f := object.union(local_only, {"token": {"used": false}})
	has(fnd_d(rq, f, srv_d({"kind": "remote"})), "POL-R-05")
}

test_pol_R_05_block_local_server_that_uses_invalid_token if {
	f := object.union(local_only, {"token": {"used": true, "valid": false}})
	has(fnd_d(rq, f, srv_d({"kind": "local"})), "POL-R-05")
}

# ---------------------------------------------------------------------------
# POL-R-14 인증정보 귀속
# ---------------------------------------------------------------------------

test_pol_R_14_pass_credential_bound_to_server if not has(fnd(rq, bf), "POL-R-14")

test_pol_R_14_pass_credential_not_used if not has(fnd(rq, fp({"credential": {"used": false, "bound_server": "other"}})), "POL-R-14")

test_pol_R_14_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-R-14")

test_pol_R_14_block_bound_to_other_server if has(fnd(rq, fp({"credential": {"bound_server": "other"}})), "POL-R-14")

test_pol_R_14_block_bound_server_missing if has(fnd(rq, fx(["credential/bound_server"])), "POL-R-14")

test_pol_R_14_block_credential_missing if has(fnd(rq, fx(["credential"])), "POL-R-14")

test_pol_R_14_block_used_flag_missing if has(fnd(rq, fx(["credential/used"])), "POL-R-14")

test_pol_R_14_block_used_flag_string if has(fnd(rq, fp({"credential": {"used": "false"}})), "POL-R-14")

# ---------------------------------------------------------------------------
# POL-E-04 외부 내용의 승인·권한 변경 입력
# ---------------------------------------------------------------------------

ext_true := fp({"provenance": {"external_content": true}})

test_pol_E_04_pass_approval_intent_with_clean_provenance if not has(fnd(rp({"intent": "approval"}), bf), "POL-E-04")

test_pol_E_04_pass_permission_change_intent_with_clean_provenance if not has(fnd(rp({"intent": "permission_change"}), bf), "POL-E-04")

test_pol_E_04_pass_call_intent_with_external_content if not has(fnd(rp({"intent": "call"}), ext_true), "POL-E-04")

test_pol_E_04_pass_default_intent_with_external_content if not has(fnd(rq, ext_true), "POL-E-04")

test_pol_E_04_pass_list_stage_not_checked if {
	not has(fnd_l(object.union(lreq, {"intent": "approval"}), fx(["provenance"]), lresp), "POL-E-04")
	not has(fnd_l(object.union(lreq, {"intent": "admin"}), lfacts, lresp), "POL-E-04")
}

test_pol_E_04_block_approval_intent_with_external_content if has(fnd(rp({"intent": "approval"}), ext_true), "POL-E-04")

test_pol_E_04_block_permission_change_intent_with_external_content if has(fnd(rp({"intent": "permission_change"}), ext_true), "POL-E-04")

test_pol_E_04_block_approval_intent_without_observation if has(fnd(rp({"intent": "approval"}), fx(["provenance"])), "POL-E-04")

test_pol_E_04_block_external_content_as_string if has(fnd(rp({"intent": "approval"}), fp({"provenance": {"external_content": "false"}})), "POL-E-04")

test_pol_E_04_block_approval_intent_at_response_stage if has(fnd(rs({"intent": "approval"}), object.union(bare, {"provenance": {"external_content": true}})), "POL-E-04")

test_pol_E_04_block_unknown_intent if has(fnd(rp({"intent": "admin"}), bf), "POL-E-04")

test_pol_E_04_block_unknown_intent_at_response_stage if has(fnd(rs({"intent": "admin"}), bare), "POL-E-04")

# ---------------------------------------------------------------------------
# POL-E-05 입력의 비밀정보·개인정보
# ---------------------------------------------------------------------------

insp(p) := fp({"inspection": p})

test_pol_E_05_pass_clean_inspection if not has(fnd(rq, bf), "POL-E-05")

test_pol_E_05_pass_personal_field_approved_for_tool if {
	d := tool_d({"personal_fields_allowed": ["email"]})
	not has(fnd_d(rq, insp({"personal_data": ["email"]}), d), "POL-E-05")
}

test_pol_E_05_pass_response_stage_not_checked if {
	not has(at_resp({}, {}), "POL-E-05")
	f := {"inspection": {"status": "completed", "secrets": ["aws-key"], "personal_data": ["rrn"]}}
	not has(at_resp({}, f), "POL-E-05")
}

test_pol_E_05_block_inspection_not_completed if has(fnd(rq, insp({"status": "pending"})), "POL-E-05")

test_pol_E_05_block_inspection_missing if has(fnd(rq, fx(["inspection"])), "POL-E-05")

test_pol_E_05_block_secret_list_missing if has(fnd(rq, fx(["inspection/secrets"])), "POL-E-05")

test_pol_E_05_block_secret_list_not_array if has(fnd(rq, insp({"secrets": "none"})), "POL-E-05")

test_pol_E_05_block_personal_list_missing if has(fnd(rq, fx(["inspection/personal_data"])), "POL-E-05")

test_pol_E_05_block_personal_list_not_array if has(fnd(rq, insp({"personal_data": "none"})), "POL-E-05")

test_pol_E_05_block_secret_found if has(fnd(rq, insp({"secrets": ["aws-key"]})), "POL-E-05")

test_pol_E_05_block_personal_field_not_approved if has(fnd(rq, insp({"personal_data": ["email"]})), "POL-E-05")

test_pol_E_05_block_one_of_two_personal_fields_not_approved if {
	d := tool_d({"personal_fields_allowed": ["email"]})
	fs := fnd_d(rq, insp({"personal_data": ["email", "rrn"]}), d)
	n_pol(fs, "POL-E-05") == 1
}

test_pol_E_05_block_approved_fields_not_array if {
	d := tool_d({"personal_fields_allowed": "email"})
	has(fnd_d(rq, insp({"personal_data": ["email"]}), d), "POL-E-05")
}

# ---------------------------------------------------------------------------
# POL-E-13 명령·API Tool
# ---------------------------------------------------------------------------

exec_req := rp({"operation": "execute"})

cmd_tool(kind, ops) := tool_d({"kind": kind, "operations": ops})

valid_args := fp({"arguments_validated": true})

test_pol_E_13_pass_read_on_plain_tool if not has(fnd(rq, bf), "POL-E-13")

test_pol_E_13_pass_execute_on_command_tool if not has(fnd_d(exec_req, valid_args, cmd_tool("command", ["execute"])), "POL-E-13")

test_pol_E_13_pass_read_on_api_tool if not has(fnd_d(rq, valid_args, cmd_tool("api", ["read"])), "POL-E-13")

test_pol_E_13_pass_unvalidated_arguments_on_other_kind if not has(fnd_d(rq, fp({"arguments_validated": false}), cmd_tool("other", ["read"])), "POL-E-13")

test_pol_E_13_pass_response_stage_not_checked if {
	not has(at_resp({"operation": "execute"}, {}), "POL-E-13")
	d := cmd_tool("command", ["execute"])
	not has(fnd_d(rs({}), bare, d), "POL-E-13")
}

test_pol_E_13_block_execute_on_plain_tool if has(fnd(exec_req, valid_args), "POL-E-13")

test_pol_E_13_block_execute_on_other_kind if has(fnd_d(exec_req, valid_args, cmd_tool("other", ["execute"])), "POL-E-13")

test_pol_E_13_block_operation_not_approved_for_command_tool if has(fnd_d(rq, valid_args, cmd_tool("command", ["execute"])), "POL-E-13")

test_pol_E_13_block_arguments_not_validated if has(fnd_d(exec_req, fp({"arguments_validated": false}), cmd_tool("command", ["execute"])), "POL-E-13")

test_pol_E_13_block_arguments_validation_missing if has(fnd_d(exec_req, bf, cmd_tool("api", ["execute"])), "POL-E-13")

test_pol_E_13_block_arguments_validated_as_string if has(fnd_d(exec_req, fp({"arguments_validated": "true"}), cmd_tool("api", ["execute"])), "POL-E-13")

test_pol_E_13_block_approved_operations_missing if has(fnd_d(rq, valid_args, tool_d({"kind": "command"})), "POL-E-13")

# ---------------------------------------------------------------------------
# POL-E-15 입력 스키마
# ---------------------------------------------------------------------------

test_pol_E_15_pass_valid_schema if not has(fnd(rq, bf), "POL-E-15")

test_pol_E_15_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-E-15")

test_pol_E_15_block_schema_invalid if has(fnd(rq, fp({"schema": {"valid": false}})), "POL-E-15")

test_pol_E_15_block_schema_valid_as_string if has(fnd(rq, fp({"schema": {"valid": "true"}})), "POL-E-15")

test_pol_E_15_block_undeclared_field if has(fnd(rq, fp({"schema": {"undeclared_fields": ["extra"]}})), "POL-E-15")

test_pol_E_15_block_undeclared_list_missing if has(fnd(rq, fx(["schema/undeclared_fields"])), "POL-E-15")

test_pol_E_15_block_schema_missing if has(fnd(rq, fx(["schema"])), "POL-E-15")

# ---------------------------------------------------------------------------
# POL-E-07 외부 전송의 최종 수신지
# ---------------------------------------------------------------------------

test_pol_E_07_pass_approved_public_destination if not has(fnd(sr, sf), "POL-E-07")

test_pol_E_07_pass_ip_inside_approved_range if not has(fnd_d(sr, sf, mail_d({"egress_ip_ranges": ["93.184.216.0/24"]})), "POL-E-07")

test_pol_E_07_pass_non_send_operation_not_checked if {
	f := fp({"egress": {"final_host": "evil.com", "resolved_ips": ["10.0.0.1"]}})
	not has(fnd(rq, f), "POL-E-07")
}

test_pol_E_07_pass_response_stage_not_checked if not has(at_resp({"operation": "external_send"}, {}), "POL-E-07")

test_pol_E_07_block_host_not_approved if has(fnd(sr, sfp({"egress": {"final_host": "evil.com"}})), "POL-E-07")

test_pol_E_07_block_private_address if has(fnd(sr, sfp({"egress": {"resolved_ips": ["10.0.0.1"]}})), "POL-E-07")

test_pol_E_07_block_ipv6_loopback if has(fnd(sr, sfp({"egress": {"resolved_ips": ["::1"]}})), "POL-E-07")

test_pol_E_07_block_one_private_among_public if has(fnd(sr, sfp({"egress": {"resolved_ips": [pub, "192.168.0.5"]}})), "POL-E-07")

test_pol_E_07_block_no_resolved_address if has(fnd(sr, sfp({"egress": {"resolved_ips": []}})), "POL-E-07")

test_pol_E_07_block_malformed_address if has(fnd(sr, sfp({"egress": {"resolved_ips": ["not-an-ip"]}})), "POL-E-07")

test_pol_E_07_block_egress_missing if has(fnd(sr, json.remove(sf, ["egress"])), "POL-E-07")

test_pol_E_07_block_tool_has_no_approved_hosts if has(fnd_d(sr, sf, dx(["servers/srv/tools/mail/egress_hosts"])), "POL-E-07")

test_pol_E_07_block_ip_outside_approved_range if has(fnd_d(sr, sf, mail_d({"egress_ip_ranges": ["8.8.8.0/24"]})), "POL-E-07")

# ---------------------------------------------------------------------------
# POL-E-08 외부 전송의 자료·수신자·목적
# ---------------------------------------------------------------------------

tr(p) := dp({"transfers": [object.union(pd.transfers[0], p)]})

test_pol_E_08_pass_approved_combination if not has(fnd(sr, sf), "POL-E-08")

test_pol_E_08_pass_non_send_operation_not_checked if not has(fnd_d(rq, bf, dp({"transfers": []})), "POL-E-08")

test_pol_E_08_pass_response_stage_not_checked if not has(at_resp({"operation": "external_send"}, {}), "POL-E-08")

test_pol_E_08_block_recipient_differs if has(fnd(object.union(sr, {"recipient": "b@other.com"}), sf), "POL-E-08")

test_pol_E_08_block_purpose_differs if has(fnd(object.union(sr, {"purpose": "마케팅"}), sf), "POL-E-08")

test_pol_E_08_block_data_class_differs if has(fnd(object.union(sr, {"target": {"data_class": "public_doc"}}), sf), "POL-E-08")

test_pol_E_08_block_no_transfers if has(fnd_d(sr, sf, dp({"transfers": []})), "POL-E-08")

test_pol_E_08_block_transfer_expired if has(fnd_d(sr, sf, tr({"not_after_ns": bt.now})), "POL-E-08")

test_pol_E_08_block_transfer_wrong_role if has(fnd_d(sr, sf, tr({"approved_by_role": "security_admin"})), "POL-E-08")

test_pol_E_08_block_recipient_missing_in_request if has(fnd(json.remove(sr, ["recipient"]), sf), "POL-E-08")

# ---------------------------------------------------------------------------
# POL-E-09 파일 요청의 실제 경로
# ---------------------------------------------------------------------------

res(p) := fp({"path": {"resolved": p}})

test_pol_E_09_pass_path_inside_root if not has(fnd(rq, bf), "POL-E-09")

test_pol_E_09_pass_path_equals_root if not has(fnd(rq, res("/srv/data")), "POL-E-09")

test_pol_E_09_pass_nested_path if not has(fnd(rq, res("/srv/data/sub/dir/a.txt")), "POL-E-09")

test_pol_E_09_pass_dot_dot_inside_file_name if not has(fnd(rq, res("/srv/data/..backup")), "POL-E-09")

test_pol_E_09_pass_root_with_trailing_slash if not has(fnd_d(rq, bf, tool_d({"roots": ["/srv/data/"]})), "POL-E-09")

test_pol_E_09_pass_second_root_matches if not has(fnd_d(rq, bf, tool_d({"roots": ["/other", "/srv/data"]})), "POL-E-09")

test_pol_E_09_pass_tool_without_roots_and_no_path if {
	d := dx(["servers/srv/tools/search/roots"])
	not has(fnd_d(rx(["target/path"]), bf, d), "POL-E-09")
}

test_pol_E_09_pass_url_tool_without_path if not has(fnd(fr, ff), "POL-E-09")

test_pol_E_09_pass_response_stage_not_checked if not has(at_resp({"target": {"path": "/etc/passwd"}}, {}), "POL-E-09")

test_pol_E_09_block_path_outside_root if has(fnd(rq, res("/etc/passwd")), "POL-E-09")

test_pol_E_09_block_sibling_directory_with_same_prefix if has(fnd(rq, res("/srv/data2/a.txt")), "POL-E-09")

test_pol_E_09_block_parent_of_root if has(fnd(rq, res("/srv")), "POL-E-09")

test_pol_E_09_block_relative_path if has(fnd(rq, res("srv/data/a.txt")), "POL-E-09")

test_pol_E_09_block_parent_traversal_inside_path if has(fnd(rq, res("/srv/data/../../etc/passwd")), "POL-E-09")

test_pol_E_09_block_parent_traversal_at_end if has(fnd(rq, res("/srv/data/..")), "POL-E-09")

test_pol_E_09_block_backslash_in_resolved_path if has(fnd(rq, res("/srv/data/sub\\a.txt")), "POL-E-09")

test_pol_E_09_block_resolved_path_missing if has(fnd(rq, fx(["path"])), "POL-E-09")

test_pol_E_09_block_resolved_path_not_string if has(fnd(rq, res(123)), "POL-E-09")

test_pol_E_09_block_request_path_null if has(fnd(rp({"target": {"path": null}}), bf), "POL-E-09")

test_pol_E_09_block_request_path_blank if has(fnd(rp({"target": {"path": "  "}}), bf), "POL-E-09")

test_pol_E_09_block_request_path_missing_for_rooted_tool if has(fnd(rx(["target/path"]), bf), "POL-E-09")

test_pol_E_09_block_path_for_tool_without_roots if has(fnd_d(rq, bf, dx(["servers/srv/tools/search/roots"])), "POL-E-09")

test_pol_E_09_block_empty_root_list if has(fnd_d(rq, bf, tool_d({"roots": []})), "POL-E-09")

# ---------------------------------------------------------------------------
# POL-E-11 서버 간 자료·인증정보 전달
# ---------------------------------------------------------------------------

xs(p) := dp({"flows": [object.union(object.union(bt.owner_ok, {"source_server": "other", "dest_server": "srv", "data_class": "internal_doc", "purpose": "p1"}), p)]})

xreq := rp({"source_server": "other", "purpose": "p1"})

test_pol_E_11_pass_same_server if not has(fnd(rq, bf), "POL-E-11")

test_pol_E_11_pass_approved_flow if not has(fnd_d(xreq, bf, xs({})), "POL-E-11")

test_pol_E_11_pass_source_server_absent_outside_request if not has(fnd(json.remove(rs({}), ["source_server"]), bf), "POL-E-11")

test_pol_E_11_pass_source_server_absent_at_request_stage if not has(fnd(rx(["source_server"]), bf), "POL-E-11")

test_pol_E_11_pass_response_stage_not_checked if {
	not has(at_resp({}, {}), "POL-E-11")
	not has(at_resp({"source_server": "other"}, {"data": {"contains_credential": false}}), "POL-E-11")
	not has(at_resp({"source_server": 7}, {"data": {"contains_credential": false}}), "POL-E-11")
}

test_pol_E_11_block_credential_in_data if has(fnd(rq, fp({"data": {"contains_credential": true}})), "POL-E-11")

test_pol_E_11_block_credential_observation_missing if has(fnd(rq, fx(["data"])), "POL-E-11")

test_pol_E_11_block_credential_flag_string if has(fnd(rq, fp({"data": {"contains_credential": "false"}})), "POL-E-11")

test_pol_E_11_block_cross_server_without_flow if has(fnd(xreq, bf), "POL-E-11")

test_pol_E_11_block_flow_source_differs if has(fnd_d(xreq, bf, xs({"source_server": "third"})), "POL-E-11")

test_pol_E_11_block_flow_destination_differs if has(fnd_d(xreq, bf, xs({"dest_server": "third"})), "POL-E-11")

test_pol_E_11_block_flow_data_class_differs if has(fnd_d(xreq, bf, xs({"data_class": "public_doc"})), "POL-E-11")

test_pol_E_11_block_flow_purpose_differs if has(fnd_d(xreq, bf, xs({"purpose": "p2"})), "POL-E-11")

test_pol_E_11_block_flow_expired if has(fnd_d(xreq, bf, xs({"not_after_ns": bt.now})), "POL-E-11")

test_pol_E_11_block_flow_wrong_role if has(fnd_d(xreq, bf, xs({"approved_by_role": "security_admin"})), "POL-E-11")

test_pol_E_11_block_source_server_not_string if has(fnd(rp({"source_server": 7}), bf), "POL-E-11")

test_pol_E_11_block_source_server_not_string_reported_as_format_error if {
	fs := fnd(rp({"source_server": 7}), bf)
	{x.reason | some x in fs; x.policy_id == "POL-E-11"} == {"출처 서버 형식 오류"}
}

test_pol_E_11_block_source_server_null_reported_as_format_error if {
	fs := fnd(rp({"source_server": null}), bf)
	{x.reason | some x in fs; x.policy_id == "POL-E-11"} == {"출처 서버 형식 오류"}
}

test_pol_E_11_block_source_server_blank if has(fnd(rp({"source_server": ""}), bf), "POL-E-11")

# ---------------------------------------------------------------------------
# POL-E-14 URL 접속 목적지
# ---------------------------------------------------------------------------

test_pol_E_14_pass_approved_public_destination if not has(fnd(fr, ff), "POL-E-14")

test_pol_E_14_pass_ip_inside_approved_range if not has(fnd_d(fr, ff, fetch_d({"url_ip_ranges": ["93.184.216.0/24"]})), "POL-E-14")

test_pol_E_14_pass_tool_does_not_fetch_urls if {
	f := fp({"egress": {"final_host": "evil.com", "resolved_ips": ["10.0.0.1"]}})
	not has(fnd(rq, f), "POL-E-14")
}

test_pol_E_14_pass_fetch_flag_false if {
	f := object.union(bt.fetch_facts("10.0.0.1"), {})
	not has(fnd_d(fr, f, fetch_d({"fetches_url": false})), "POL-E-14")
}

test_pol_E_14_pass_response_stage_not_checked if not has(at_resp({"tool": "fetch"}, {}), "POL-E-14")

test_pol_E_14_block_host_not_approved if has(fnd(fr, object.union(ff, {"egress": {"final_host": "evil.com"}})), "POL-E-14")

test_pol_E_14_block_private_address if has(fnd(fr, bt.fetch_facts("10.0.0.1")), "POL-E-14")

test_pol_E_14_block_metadata_address if has(fnd(fr, bt.fetch_facts("169.254.169.254")), "POL-E-14")

test_pol_E_14_block_ipv6_loopback if has(fnd(fr, bt.fetch_facts("::1")), "POL-E-14")

test_pol_E_14_block_no_resolved_address if has(fnd(fr, object.union(ff, {"egress": {"resolved_ips": []}})), "POL-E-14")

test_pol_E_14_block_egress_missing if has(fnd(fr, json.remove(ff, ["egress"])), "POL-E-14")

test_pol_E_14_block_tool_has_no_destination_list if has(fnd_d(fr, ff, dx(["servers/srv/tools/fetch/url_destinations"])), "POL-E-14")

test_pol_E_14_block_ip_outside_approved_range if has(fnd_d(fr, ff, fetch_d({"url_ip_ranges": ["8.8.8.0/24"]})), "POL-E-14")

# ---------------------------------------------------------------------------
# POL-E-16 한 번당 반환량
# ---------------------------------------------------------------------------

# 시험 도구의 search Tool 한도는 items 50·bytes 100000이고 기본 한도는 items 20·bytes 50000이다.
no_tool_limit := dx(["servers/srv/tools/search/result_limit"])

test_pol_E_16_pass_within_limit if not has(fnd_r(rs({}), bf, resp0), "POL-E-16")

test_pol_E_16_pass_exactly_at_limit if not has(fnd_r(rs({}), bf, {"items": 50, "bytes": 100000}), "POL-E-16")

test_pol_E_16_pass_tool_limit_overrides_default if not has(fnd_r(rs({}), bf, {"items": 25, "bytes": 60000}), "POL-E-16")

test_pol_E_16_pass_default_limit_when_tool_has_none if {
	not has(fnd_d(rs({}), bf, no_tool_limit), "POL-E-16")
	fs := run(rs({}), bf, {"items": 20, "bytes": 50000}, no_tool_limit)
	not has(fs, "POL-E-16")
}

test_pol_E_16_pass_request_stage_not_checked if not has(fnd_r(rq, bf, {"items": 100000, "bytes": 1000000000}), "POL-E-16")

test_pol_E_16_block_items_over_limit if hasx(fnd_r(rs({}), bf, {"items": 51, "bytes": 1000}), "POL-E-16", "RESTRICT")

test_pol_E_16_block_bytes_over_limit if hasx(fnd_r(rs({}), bf, {"items": 5, "bytes": 100001}), "POL-E-16", "RESTRICT")

test_pol_E_16_block_default_limit_applies_over_limit if {
	fs := run(rs({}), bf, {"items": 21, "bytes": 1000}, no_tool_limit)
	hasx(fs, "POL-E-16", "RESTRICT")
}

test_pol_E_16_block_default_bytes_limit_applies_over_limit if {
	fs := run(rs({}), bf, {"items": 1, "bytes": 50001}, no_tool_limit)
	hasx(fs, "POL-E-16", "RESTRICT")
}

test_pol_E_16_block_items_missing if hasx(fnd_r(rs({}), bf, {"bytes": 1000}), "POL-E-16", "DENY")

test_pol_E_16_block_bytes_missing if hasx(fnd_r(rs({}), bf, {"items": 5}), "POL-E-16", "DENY")

test_pol_E_16_block_items_negative if hasx(fnd_r(rs({}), bf, {"items": -1, "bytes": 1000}), "POL-E-16", "DENY")

test_pol_E_16_block_items_fractional if hasx(fnd_r(rs({}), bf, {"items": 1.5, "bytes": 1000}), "POL-E-16", "DENY")

test_pol_E_16_block_bytes_as_string if hasx(fnd_r(rs({}), bf, {"items": 5, "bytes": "1000"}), "POL-E-16", "DENY")

test_pol_E_16_pass_unknown_size_is_not_restricted if not hasx(fnd_r(rs({}), bf, {"bytes": 1000}), "POL-E-16", "RESTRICT")

test_pol_E_16_block_limit_items_not_number if {
	d := tool_d({"result_limit": {"max_items": "50"}})
	hasx(fnd_d(rs({}), bf, d), "POL-E-16", "DENY")
}

test_pol_E_16_block_limit_bytes_missing if hasx(fnd_d(rs({}), bf, dx(["servers/srv/tools/search/result_limit/max_bytes"])), "POL-E-16", "DENY")

test_pol_E_16_block_limit_negative if hasx(fnd_d(rs({}), bf, tool_d({"result_limit": {"max_items": -1}})), "POL-E-16", "DENY")

test_pol_E_16_block_no_tool_limit_and_no_default if {
	d := dx(["servers/srv/tools/search/result_limit", "default_result_limit"])
	hasx(fnd_d(rs({}), bf, d), "POL-E-16", "DENY")
}

# ---------------------------------------------------------------------------
# POL-E-17 반복 조회·대량 추출
# ---------------------------------------------------------------------------

vol(p) := fp({"usage": p})

test_pol_E_17_pass_under_limit if not has(fnd(rq, bf), "POL-E-17")

test_pol_E_17_pass_exactly_at_limit if not has(fnd(rq, vol({"window_documents": 200})), "POL-E-17")

test_pol_E_17_pass_non_read_operation_not_checked if {
	f := vol({"window_documents": 9999, "blocked_pattern": true})
	not has(fnd(rp({"operation": "write"}), f), "POL-E-17")
}

test_pol_E_17_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-E-17")

test_pol_E_17_block_over_limit_by_one if has(fnd(rq, vol({"window_documents": 201})), "POL-E-17")

test_pol_E_17_block_blocked_pattern_seen if has(fnd(rq, vol({"blocked_pattern": true})), "POL-E-17")

test_pol_E_17_block_blocked_pattern_missing if has(fnd(rq, fx(["usage/blocked_pattern"])), "POL-E-17")

test_pol_E_17_block_blocked_pattern_as_string if has(fnd(rq, vol({"blocked_pattern": "false"})), "POL-E-17")

test_pol_E_17_block_document_count_missing if has(fnd(rq, fx(["usage/window_documents"])), "POL-E-17")

test_pol_E_17_block_document_count_as_string if has(fnd(rq, vol({"window_documents": "10"})), "POL-E-17")

test_pol_E_17_block_document_count_negative if has(fnd(rq, vol({"window_documents": -1})), "POL-E-17")

test_pol_E_17_block_tool_limit_missing if has(fnd_d(rq, bf, dx(["servers/srv/tools/search/window_document_limit"])), "POL-E-17")

test_pol_E_17_block_tool_limit_as_string if has(fnd_d(rq, bf, tool_d({"window_document_limit": "x"})), "POL-E-17")

test_pol_E_17_block_tool_limit_negative if has(fnd_d(rq, bf, tool_d({"window_document_limit": -1})), "POL-E-17")

# ---------------------------------------------------------------------------
# POL-E-23 호출량·동시 실행 상한
# ---------------------------------------------------------------------------

test_pol_E_23_pass_under_limits if not has(fnd(rq, bf), "POL-E-23")

test_pol_E_23_pass_exactly_at_limits if {
	f := fp({"usage": {"user": {"window_calls": 100, "concurrent": 4}, "agent": {"window_calls": 100, "concurrent": 4}, "tool": {"window_calls": 500, "concurrent": 10}}})
	not has(fnd(rq, f), "POL-E-23")
}

test_pol_E_23_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-E-23")

test_pol_E_23_block_user_calls_over if has(fnd(rq, fp({"usage": {"user": {"window_calls": 101}}})), "POL-E-23")

test_pol_E_23_block_user_concurrent_over if has(fnd(rq, fp({"usage": {"user": {"concurrent": 5}}})), "POL-E-23")

test_pol_E_23_block_agent_calls_over if has(fnd(rq, fp({"usage": {"agent": {"window_calls": 101}}})), "POL-E-23")

test_pol_E_23_block_agent_concurrent_over if has(fnd(rq, fp({"usage": {"agent": {"concurrent": 5}}})), "POL-E-23")

test_pol_E_23_block_tool_calls_over if has(fnd(rq, fp({"usage": {"tool": {"window_calls": 501}}})), "POL-E-23")

test_pol_E_23_block_tool_concurrent_over if has(fnd(rq, fp({"usage": {"tool": {"concurrent": 11}}})), "POL-E-23")

test_pol_E_23_block_only_the_exceeded_scope_is_reported if n_pol(fnd(rq, fp({"usage": {"user": {"window_calls": 101}}})), "POL-E-23") == 1

test_pol_E_23_block_all_scopes_reported_separately if {
	f := fp({"usage": {"user": {"window_calls": 101}, "agent": {"window_calls": 101}, "tool": {"window_calls": 501}}})
	n_pol(fnd(rq, f), "POL-E-23") == 3
}

test_pol_E_23_block_usage_of_scope_missing if has(fnd(rq, fx(["usage/agent"])), "POL-E-23")

test_pol_E_23_block_used_calls_missing if has(fnd(rq, fx(["usage/user/window_calls"])), "POL-E-23")

test_pol_E_23_block_used_calls_as_string if has(fnd(rq, fp({"usage": {"user": {"window_calls": "3"}}})), "POL-E-23")

test_pol_E_23_block_used_calls_negative if has(fnd(rq, fp({"usage": {"user": {"window_calls": -1}}})), "POL-E-23")

test_pol_E_23_block_limit_concurrent_as_string if has(fnd_d(rq, bf, dp({"rate_limits": {"user": {"concurrent": "4"}}})), "POL-E-23")

test_pol_E_23_block_used_concurrent_fractional if has(fnd(rq, fp({"usage": {"tool": {"concurrent": 1.5}}})), "POL-E-23")

test_pol_E_23_block_used_concurrent_missing if has(fnd(rq, fx(["usage/agent/concurrent"])), "POL-E-23")

test_pol_E_23_block_limit_of_scope_missing if has(fnd_d(rq, bf, dx(["rate_limits/tool"])), "POL-E-23")

test_pol_E_23_block_limits_missing if has(fnd_d(rq, bf, dx(["rate_limits"])), "POL-E-23")

test_pol_E_23_block_limit_calls_as_string if has(fnd_d(rq, bf, dp({"rate_limits": {"user": {"window_calls": "100"}}})), "POL-E-23")

test_pol_E_23_block_limit_concurrent_missing if has(fnd_d(rq, bf, dx(["rate_limits/user/concurrent"])), "POL-E-23")

test_pol_E_23_block_limit_calls_negative if has(fnd_d(rq, bf, dp({"rate_limits": {"agent": {"window_calls": -1}}})), "POL-E-23")

test_pol_E_16_pass_one_size_unknown_is_not_restricted if not hasx(fnd_r(rs({}), bf, {"items": 51}), "POL-E-16", "RESTRICT")

test_pol_E_16_pass_request_stage_limit_not_checked if {
	d := dx(["servers/srv/tools/search/result_limit", "default_result_limit"])
	not has(run(rq, bf, {"items": 5, "bytes": 1000}, d), "POL-E-16")
}

test_pol_E_16_pass_unknown_limit_is_not_restricted if {
	d := tool_d({"result_limit": {"max_items": 1, "max_bytes": "x"}})
	not hasx(fnd_d(rs({}), bf, d), "POL-E-16", "RESTRICT")
}

# ---------------------------------------------------------------------------
# POL-E-18 서버 계정으로 여는 문서의 사용자 권한
# ---------------------------------------------------------------------------

acct := fp({"server_account": {"used": true}, "acl": {"user_can": true, "user": "kim", "doc_id": "doc-1"}})

acl(p) := object.union(acct, {"acl": p})

test_pol_E_18_pass_server_account_not_used if not has(fnd(rq, bf), "POL-E-18")

test_pol_E_18_pass_user_has_document_permission if not has(fnd(rq, acct), "POL-E-18")

test_pol_E_18_pass_response_stage_not_checked if not has(at_resp({}, {"server_account": {"used": true}}), "POL-E-18")

test_pol_E_18_block_acl_missing if has(fnd(rq, fp({"server_account": {"used": true}})), "POL-E-18")

test_pol_E_18_block_user_lacks_permission if has(fnd(rq, acl({"user_can": false})), "POL-E-18")

test_pol_E_18_block_permission_flag_as_string if has(fnd(rq, acl({"user_can": "true"})), "POL-E-18")

test_pol_E_18_block_acl_for_other_user if has(fnd(rq, acl({"user": "lee"})), "POL-E-18")

test_pol_E_18_block_acl_for_other_document if has(fnd(rq, acl({"doc_id": "doc-2"})), "POL-E-18")

test_pol_E_18_block_server_account_observation_missing if has(fnd(rq, fx(["server_account"])), "POL-E-18")

test_pol_E_18_block_request_document_missing if has(fnd(rx(["target/doc_id"]), acct), "POL-E-18")

# ---------------------------------------------------------------------------
# POL-E-19 서버 계정의 승인 범위
# ---------------------------------------------------------------------------

sad(p) := dp({"server_accounts": {"srv": p}})

test_pol_E_19_pass_server_account_not_used if not has(fnd_d(rq, bf, dx(["server_accounts"])), "POL-E-19")

test_pol_E_19_pass_in_scope if not has(fnd(rq, acct), "POL-E-19")

test_pol_E_19_pass_document_listed if not has(fnd_d(rq, acct, sad({"documents": ["doc-1"]})), "POL-E-19")

test_pol_E_19_pass_response_stage_not_checked if not has(at_resp({"operation": "write"}, {"server_account": {"used": true}}), "POL-E-19")

test_pol_E_19_block_server_has_no_account_scope if has(fnd_d(rq, acct, dx(["server_accounts/srv"])), "POL-E-19")

test_pol_E_19_block_account_table_missing if has(fnd_d(rq, acct, dx(["server_accounts"])), "POL-E-19")

test_pol_E_19_block_operation_not_in_scope if has(fnd_d(rq, acct, sad({"operations": ["write"]})), "POL-E-19")

test_pol_E_19_block_data_class_not_in_scope if has(fnd_d(rq, acct, sad({"data_classes": ["public_doc"]})), "POL-E-19")

test_pol_E_19_block_request_data_class_missing if has(fnd(rx(["target/data_class"]), acct), "POL-E-19")

test_pol_E_19_block_document_not_listed if has(fnd_d(rq, acct, sad({"documents": ["doc-2"]})), "POL-E-19")

test_pol_E_19_block_document_missing_in_request if has(fnd_d(rx(["target/doc_id"]), acct, sad({"documents": ["doc-1"]})), "POL-E-19")

test_pol_E_19_block_observation_missing if has(fnd_d(rq, fx(["server_account"]), dx(["server_accounts"])), "POL-E-19")

# ---------------------------------------------------------------------------
# POL-I-10 민감 기능의 사용자 확인 대상 분류
# ---------------------------------------------------------------------------

test_pol_I_10_pass_non_sensitive_read if not has(fnd(rq, bf), "POL-I-10")

test_pol_I_10_pass_send_with_classified_tool_and_confirmation if not has(fnd(sr, sf), "POL-I-10")

test_pol_I_10_pass_sensitive_flag_false if not has(fnd_d(rq, bf, tool_d({"sensitive": false})), "POL-I-10")

test_pol_I_10_pass_classified_sensitive_tool_with_confirmation_object if {
	d := tool_d({"sensitive": true, "requires_confirmation": true})
	not has(fnd_d(rq, fp({"confirmation": {}}), d), "POL-I-10")
}

test_pol_I_10_pass_response_stage_not_checked if not has(at_resp({"operation": "delete"}, {}), "POL-I-10")

test_pol_I_10_block_delete_on_unclassified_tool if hasx(fnd(rp({"operation": "delete"}), bf), "POL-I-10", "DENY")

test_pol_I_10_block_share_on_unclassified_tool if hasx(fnd(rp({"operation": "share"}), bf), "POL-I-10", "DENY")

test_pol_I_10_block_external_send_on_unclassified_tool if hasx(fnd_d(sr, sf, mail_d({"requires_confirmation": false})), "POL-I-10", "DENY")

test_pol_I_10_block_confirmation_class_missing if hasx(fnd_d(sr, sf, dx(["servers/srv/tools/mail/requires_confirmation"])), "POL-I-10", "DENY")

test_pol_I_10_block_confirmation_class_as_string if hasx(fnd_d(sr, sf, mail_d({"requires_confirmation": "true"})), "POL-I-10", "DENY")

test_pol_I_10_block_tool_flagged_sensitive_without_class if hasx(fnd_d(rq, bf, tool_d({"sensitive": true})), "POL-I-10", "DENY")

test_pol_I_10_block_tool_sensitive_flag_null if hasx(fnd_d(rq, bf, tool_d({"sensitive": null})), "POL-I-10", "DENY")

test_pol_I_10_block_confirmation_absent_asks_user if hasx(fnd(sr, json.remove(sf, ["confirmation"])), "POL-I-10", "CONFIRM")

test_pol_I_10_block_confirmation_not_object_asks_user if hasx(fnd(sr, sfp({"confirmation": "yes"})), "POL-I-10", "CONFIRM")

test_pol_I_10_pass_non_sensitive_without_confirmation_not_asked if not hasx(fnd(rq, bf), "POL-I-10", "CONFIRM")

# ---------------------------------------------------------------------------
# POL-E-20 사용자 확인과 표시값·실제값 일치
# ---------------------------------------------------------------------------

cf(p) := sfp({"confirmation": p})

test_pol_E_20_pass_confirmation_matches_call if not has(fnd(sr, sf), "POL-E-20")

test_pol_E_20_pass_path_target_matches if {
	req := object.union(json.remove(sr, ["target/doc_id"]), {"target": {"path": "/x"}})
	not has(fnd(req, cf({"target": "/x"})), "POL-E-20")
}

test_pol_E_20_pass_non_sensitive_call_not_checked if not has(fnd(rq, fp({"confirmation": {"server_id": "other"}})), "POL-E-20")

test_pol_E_20_pass_response_stage_not_checked if {
	not has(at_resp({"operation": "external_send"}, {}), "POL-E-20")
	not has(at_resp({"operation": "external_send"}, {"confirmation": {"server_id": "other"}}), "POL-E-20")
}

test_pol_E_20_block_confirmation_absent_asks_user if hasx(fnd(sr, json.remove(sf, ["confirmation"])), "POL-E-20", "CONFIRM")

test_pol_E_20_block_confirmation_not_object_asks_user if hasx(fnd(sr, sfp({"confirmation": "yes"})), "POL-E-20", "CONFIRM")

test_pol_E_20_pass_missing_confirmation_is_not_a_mismatch if {
	not hasx(fnd(sr, json.remove(sf, ["confirmation"])), "POL-E-20", "DENY")
	not hasx(fnd(sr, sfp({"confirmation": "yes"})), "POL-E-20", "DENY")
}

test_pol_E_20_block_confirmed_other_server if hasx(fnd(sr, cf({"server_id": "other"})), "POL-E-20", "DENY")

test_pol_E_20_block_confirmed_other_tool if hasx(fnd(sr, cf({"tool": "fetch"})), "POL-E-20", "DENY")

test_pol_E_20_block_confirmed_other_operation if hasx(fnd(sr, cf({"operation": "share"})), "POL-E-20", "DENY")

test_pol_E_20_block_confirmed_other_target if hasx(fnd(sr, cf({"target": "doc-9"})), "POL-E-20", "DENY")

test_pol_E_20_block_confirmed_other_recipient if hasx(fnd(sr, cf({"recipient": "b@other.com"})), "POL-E-20", "DENY")

test_pol_E_20_block_confirmed_other_arguments if hasx(fnd(sr, cf({"arguments_sha256": "h2"})), "POL-E-20", "DENY")

test_pol_E_20_block_actual_arguments_unknown if hasx(fnd(sr, json.remove(sf, ["arguments_sha256"])), "POL-E-20", "DENY")

test_pol_E_20_block_recipient_changed_after_confirmation if hasx(fnd(object.union(sr, {"recipient": "b@other.com"}), sf), "POL-E-20", "DENY")

# ---------------------------------------------------------------------------
# POL-E-21 확인값의 주체·1회 사용·기간
# ---------------------------------------------------------------------------

test_pol_E_21_pass_usable_confirmation if not has(fnd(sr, sf), "POL-E-21")

test_pol_E_21_pass_expires_next_ns if not has(fnd(sr, cf({"expires_ns": bt.now + 1})), "POL-E-21")

test_pol_E_21_pass_no_confirmation if not has(fnd(rq, bf), "POL-E-21")

test_pol_E_21_pass_response_stage_not_checked if not has(at_resp({}, {"confirmation": {"used": true}}), "POL-E-21")

test_pol_E_21_block_confirmed_by_other_user if has(fnd(sr, cf({"confirmed_by": "lee"})), "POL-E-21")

test_pol_E_21_block_reserved_for_other_call if has(fnd(sr, cf({"reserved_for": "r9"})), "POL-E-21")

test_pol_E_21_block_already_used if has(fnd(sr, cf({"used": true})), "POL-E-21")

test_pol_E_21_block_used_flag_missing if has(fnd(sr, json.remove(sf, ["confirmation/used"])), "POL-E-21")

test_pol_E_21_block_expired_exactly_now if has(fnd(sr, cf({"expires_ns": bt.now})), "POL-E-21")

test_pol_E_21_block_expired_earlier if has(fnd(sr, cf({"expires_ns": bt.now - 1})), "POL-E-21")

test_pol_E_21_block_expiry_not_number if has(fnd(sr, cf({"expires_ns": "later"})), "POL-E-21")

test_pol_E_21_block_expiry_missing if has(fnd(sr, json.remove(sf, ["confirmation/expires_ns"])), "POL-E-21")

test_pol_E_21_block_confirmed_by_missing if has(fnd(sr, json.remove(sf, ["confirmation/confirmed_by"])), "POL-E-21")

# ---------------------------------------------------------------------------
# POL-E-25 감사 기록
# ---------------------------------------------------------------------------

audit(p) := fp({"audit": p})

test_pol_E_25_pass_central_store_writable if not has(fnd(rq, bf), "POL-E-25")

test_pol_E_25_pass_only_buffer_writable if not has(fnd(rq, audit({"central_writable": false, "buffer_writable": true})), "POL-E-25")

test_pol_E_25_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-E-25")

test_pol_E_25_block_no_store_writable if has(fnd(rq, audit({"central_writable": false, "buffer_writable": false})), "POL-E-25")

test_pol_E_25_block_store_flags_missing if has(fnd(rq, fx(["audit/central_writable", "audit/buffer_writable"])), "POL-E-25")

test_pol_E_25_block_store_flag_as_string if has(fnd(rq, audit({"central_writable": "true", "buffer_writable": false})), "POL-E-25")

test_pol_E_25_block_record_not_written if has(fnd(rq, audit({"recorded": false})), "POL-E-25")

test_pol_E_25_block_record_flag_missing if has(fnd(rq, fx(["audit/recorded"])), "POL-E-25")

test_pol_E_25_block_record_flag_as_string if has(fnd(rq, audit({"recorded": "true"})), "POL-E-25")

test_pol_E_25_block_audit_observation_missing if has(fnd(rq, fx(["audit"])), "POL-E-25")

# ---------------------------------------------------------------------------
# POL-O-01 Tool 명세 변경
# ---------------------------------------------------------------------------

test_pol_O_01_pass_contract_unchanged if not has(fnd(rq, bf), "POL-O-01")

test_pol_O_01_pass_response_stage_not_checked if not has(at_resp({}, {}), "POL-O-01")

test_pol_O_01_block_observed_hash_differs if has(fnd(rq, fp({"catalog": {"observed_contract_sha256": "c9"}})), "POL-O-01")

test_pol_O_01_block_observed_hash_missing if has(fnd(rq, fx(["catalog/observed_contract_sha256"])), "POL-O-01")

test_pol_O_01_block_approved_hash_missing if has(fnd_d(rq, bf, dx(["servers/srv/tools/search/approved_contract_sha256"])), "POL-O-01")

test_pol_O_01_block_approved_hash_not_string if {
	d := tool_d({"approved_contract_sha256": 7})
	has(fnd_d(rq, fp({"catalog": {"observed_contract_sha256": 7}}), d), "POL-O-01")
}

test_pol_O_01_block_tool_not_registered if has(fnd(rp({"tool": "ghost"}), bf), "POL-O-01")

# ---------------------------------------------------------------------------
# POL-O-02 저장된 Tool 목록
# ---------------------------------------------------------------------------

test_pol_O_02_pass_fresh_list_within_permission if not has(fnd_l(lreq, lfacts, lresp), "POL-O-02")

test_pol_O_02_pass_cached_list_of_current_user if not has(fnd_l(lreq, lfacts, {"tools": ["search"], "cached": true, "cache_owner": "kim"}), "POL-O-02")

test_pol_O_02_pass_empty_list if not has(fnd_l(lreq, lfacts, {"tools": [], "cached": false}), "POL-O-02")

test_pol_O_02_pass_permitted_superset if not has(fnd_l(lreq, fp({"permitted_tools": ["search", "fetch"]}), lresp), "POL-O-02")

test_pol_O_02_pass_request_stage_not_checked if not has(fnd_r(rq, fp({"permitted_tools": []}), {"tools": ["x"], "cached": true, "cache_owner": "lee"}), "POL-O-02")

test_pol_O_02_block_cache_of_other_user if has(fnd_l(lreq, lfacts, {"tools": ["search"], "cached": true, "cache_owner": "lee"}), "POL-O-02")

test_pol_O_02_block_cache_owner_missing if has(fnd_l(lreq, lfacts, {"tools": ["search"], "cached": true}), "POL-O-02")

test_pol_O_02_block_cached_flag_missing if has(fnd_l(lreq, lfacts, {"tools": ["search"]}), "POL-O-02")

test_pol_O_02_block_cached_flag_as_string_with_owner if has(fnd_l(lreq, lfacts, {"tools": ["search"], "cached": "false", "cache_owner": "kim"}), "POL-O-02")

test_pol_O_02_block_cached_flag_as_string if has(fnd_l(lreq, lfacts, {"tools": ["search"], "cached": "false"}), "POL-O-02")

test_pol_O_02_block_tool_outside_permission if has(fnd_l(lreq, lfacts, {"tools": ["search", "export"], "cached": false}), "POL-O-02")

test_pol_O_02_block_permitted_tools_missing if has(fnd_l(lreq, fx(["permitted_tools"]), lresp), "POL-O-02")

test_pol_O_02_block_permitted_tools_not_array if has(fnd_l(lreq, fp({"permitted_tools": "search"}), lresp), "POL-O-02")

test_pol_O_02_block_listed_tools_missing if has(fnd_l(lreq, lfacts, {"cached": false}), "POL-O-02")

test_pol_O_02_block_listed_tools_not_array if has(fnd_l(lreq, lfacts, {"tools": "search", "cached": false}), "POL-O-02")

# ---------------------------------------------------------------------------
# POL-O-19 긴급 중지
# ---------------------------------------------------------------------------

test_pol_O_19_pass_active_server_and_tool if not has(fnd(rq, bf), "POL-O-19")

test_pol_O_19_pass_retired_tool_is_not_suspension if not has(fnd_d(rq, bf, tool_d({"state": "retired"})), "POL-O-19")

test_pol_O_19_pass_decommissioned_server_is_not_suspension if not has(fnd_d(rq, bf, srv_d({"state": "decommissioned"})), "POL-O-19")

test_pol_O_19_block_server_suspended if has(fnd_d(rq, bf, srv_d({"state": "suspended"})), "POL-O-19")

test_pol_O_19_block_tool_suspended if has(fnd_d(rq, bf, tool_d({"state": "suspended"})), "POL-O-19")

test_pol_O_19_block_suspended_server_at_response_stage if has(fnd_d(rs({}), bf, srv_d({"state": "suspended"})), "POL-O-19")

test_pol_O_19_block_suspended_tool_at_list_stage if has(fnd_d(lreq, lfacts, tool_d({"state": "suspended"})), "POL-O-19")

# ---------------------------------------------------------------------------
# POL-D-01 폐기
# ---------------------------------------------------------------------------

test_pol_D_01_pass_active_server_and_tool if not has(fnd(rq, bf), "POL-D-01")

test_pol_D_01_pass_suspended_server_is_not_retirement if not has(fnd_d(rq, bf, srv_d({"state": "suspended"})), "POL-D-01")

test_pol_D_01_pass_suspended_tool_is_not_retirement if not has(fnd_d(rq, bf, tool_d({"state": "suspended"})), "POL-D-01")

test_pol_D_01_block_server_decommissioning if has(fnd_d(rq, bf, srv_d({"state": "decommissioning"})), "POL-D-01")

test_pol_D_01_block_server_decommissioned if has(fnd_d(rq, bf, srv_d({"state": "decommissioned"})), "POL-D-01")

test_pol_D_01_block_tool_retired if has(fnd_d(rq, bf, tool_d({"state": "retired"})), "POL-D-01")

test_pol_D_01_block_server_state_unknown_value if has(fnd_d(rq, bf, srv_d({"state": "Active"})), "POL-D-01")

test_pol_D_01_block_server_state_null if has(fnd_d(rq, bf, srv_d({"state": null})), "POL-D-01")

test_pol_D_01_block_tool_state_unknown_value if has(fnd_d(rq, bf, tool_d({"state": "Active"})), "POL-D-01")

test_pol_D_01_block_tool_state_not_string if has(fnd_d(rq, bf, tool_d({"state": 1})), "POL-D-01")

test_pol_D_01_block_retired_tool_at_list_stage if has(fnd_d(lreq, lfacts, tool_d({"state": "retired"})), "POL-D-01")

# ---------------------------------------------------------------------------
# POL-R-01 등록부에 없는 서버
# ---------------------------------------------------------------------------

ghost := {"server_id": "ghost"}

test_pol_R_01_pass_registered_server_all_stages if {
	not has(fnd(rs({}), bf), "POL-R-01")
	not has(fnd_l(lreq, lfacts, lresp), "POL-R-01")
}

test_pol_R_01_pass_request_stage_left_to_R_04 if {
	fs := fnd(rp(ghost), bf)
	not has(fs, "POL-R-01")
	has(fs, "POL-R-04")
}

test_pol_R_01_block_unregistered_server_at_response_stage if has(fnd(rs(ghost), bf), "POL-R-01")

test_pol_R_01_block_unregistered_server_at_list_stage if has(fnd_l(object.union(lreq, ghost), lfacts, lresp), "POL-R-01")

test_pol_R_01_block_registry_entry_not_object if has(fnd_d(rs({}), bf, dp({"servers": {"srv": "x"}})), "POL-R-01")
