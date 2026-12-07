# 정책별 판정 행렬 시험 — connect 패키지(등록 및 연결). 정책마다 「막는 입력」과 「막지 않는 입력」을 한 쌍 이상 고정한다.
# 이름 규칙: test_pol_<단계>_<번호>_block_* (규칙 본문을 하나씩 발동) / test_pol_<단계>_<번호>_pass_* (정상·경계 대조).
# 정상 기준 입력은 stage마다 하나이며, 막는 시험은 그 입력에서 한 곳만 바꾼다.
# 같은 정책의 본문이 여럿이므로 막는 시험은 정책 ID뿐 아니라 사유 문구까지 확인한다(다른 본문이 대신 걸린 것이 아님을 보인다).
package mcp.pol.matrix_connect_test

import data.mcp.pol.boundary_test as bt
import data.mcp.pol.connect
import rego.v1

now := bt.now

until := bt.until

admin_ok := bt.admin_ok

# 승인 등록부의 서버 한 건(정상). 지문·실행 설정·권한·인증 서버·조회 호스트·scope는 bt.server가 채운다.
reg := object.union(bt.server("active"), {"address": "https://srv.corp/mcp", "approved_access": ["read:docs"]})

consent := {
	"shown": {"provider": "acme", "address": "https://srv.corp/mcp", "functions": "문서 검색"},
	"decision": "accept", "server_id": "srv", "user": "kim", "functions": ["search"], "not_after_ns": until,
}

c_connect := {
	"stage": "connect", "server_id": "srv", "kind": "remote", "identity": "sha256:srv", "address": "https://srv.corp/mcp",
	"transport": {"scheme": "https"}, "approval": {"basis": "normal"}, "user": "kim", "consent": consent,
	"requested_functions": ["search"], "requested_access": ["read:docs"], "credential": {"used": true, "bound_server": "srv"},
}

c_launch := bt.launch_conn

c_oauth := bt.oauth_conn("93.184.216.34")

c_restore := {
	"stage": "restore", "server_id": "srv",
	"restored": {"address": "https://srv.corp/mcp", "tools": ["search", "mail"], "access": ["read:docs"]},
}

c_approve := {"stage": "approve", "server_id": "srv"}

ap_ok := {"server_id": "srv", "purpose": "문서 검색", "scope": "read", "policy_version": "v1", "method": "auto", "recorded": true}

# ---------------------------------------------------------------------------
# 도구
# ---------------------------------------------------------------------------

inp(c) := {"connection": c, "facts": {"now_ns": now, "trusted": true}}

inp_ap(ap) := object.union(inp(c_approve), {"approval": ap})

evi(i, r, exc) := {"d": d, "f": f} if {
	d := connect.decision with input as i
		with data.pol as {"servers": {"srv": r}, "exceptions": exc}
	f := connect.findings with input as i
		with data.pol as {"servers": {"srv": r}, "exceptions": exc}
}

go(c) := evi(inp(c), reg, [])

go_r(c, r) := evi(inp(c), r, [])

go_at(c, at) := evi(object.union(inp(c), {"facts": {"now_ns": at}}), reg, [])

go_x(c, exc) := evi(inp(c), reg, exc)

go_ap(ap) := evi(inp_ap(ap), reg, [])

ra(o) := object.union(reg, {"approval": o})

# 정책 ID가 최종 판정에 들고, 같은 정책의 사유에 sub 문구가 들어 있다.
hit(res, pol, sub) if {
	pol in res.d.policy_ids
	some f in res.f
	f.policy_id == pol
	contains(f.reason, sub)
}

eff(res, pol, effect) if {
	some f in res.f
	f.policy_id == pol
	f.effect == effect
}

clean(res, pol) if not pol in res.d.all_policy_ids

allow(res) if res.d.effect == "ALLOW"

# ---------------------------------------------------------------------------
# 입력 계약
# ---------------------------------------------------------------------------

test_input_contract_pass_every_stage_baseline if {
	every c in [c_connect, c_launch, c_oauth, c_restore] {
		clean(go(c), "INPUT_CONTRACT")
	}
	clean(go_ap(ap_ok), "INPUT_CONTRACT")
}

test_input_contract_block_untrusted_false if {
	r := evi(object.union(inp(c_connect), {"facts": {"trusted": false}}), reg, [])
	hit(r, "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_trusted_as_string if {
	r := evi(object.union(inp(c_connect), {"facts": {"trusted": "true"}}), reg, [])
	hit(r, "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_trusted_missing if {
	r := evi(json.remove(inp(c_connect), ["facts/trusted"]), reg, [])
	hit(r, "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_now_as_string if {
	r := evi(object.union(inp(c_connect), {"facts": {"now_ns": "1793000000000000000"}}), reg, [])
	hit(r, "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_now_missing if {
	r := evi(json.remove(inp(c_connect), ["facts/now_ns"]), reg, [])
	hit(r, "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_connection_missing if {
	r := evi(json.remove(inp(c_connect), ["connection"]), reg, [])
	hit(r, "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_connection_not_object if {
	r := evi(object.union(inp(c_connect), {"connection": "connect"}), reg, [])
	hit(r, "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_unknown_stage if {
	hit(go(object.union(c_connect, {"stage": "Connect"})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_stage_missing if {
	hit(go(json.remove(c_connect, ["stage"])), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_server_id_missing if {
	hit(go(json.remove(c_connect, ["server_id"])), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_server_id_empty if {
	hit(go(object.union(c_connect, {"server_id": ""})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_server_id_not_string if {
	hit(go(object.union(c_connect, {"server_id": 7})), "INPUT_CONTRACT", "입력 계약")
}

# ---------------------------------------------------------------------------
# POL-R-01 승인 서버 목록·상태·신원·기간
# ---------------------------------------------------------------------------

test_pol_R_01_pass_registered_active_server_all_stages if {
	r := go(c_connect)
	allow(r)
	every c in [c_launch, c_oauth, c_restore] {
		clean(go(c), "POL-R-01")
	}
}

test_pol_R_01_pass_approval_expires_one_ns_after_now if {
	r := go_r(c_connect, ra({"not_after_ns": now + 1}))
	clean(r, "POL-R-01")
	allow(r)
}

test_pol_R_01_pass_not_before_equals_now if {
	clean(go_r(c_connect, ra({"not_before_ns": now})), "POL-R-01")
}

test_pol_R_01_pass_other_stage_does_not_check_registry if {
	# approve·restore 단계는 R-01 대상이 아니다(approve는 R-03, restore는 D-09가 본다).
	clean(go_ap(ap_ok), "POL-R-01")
	clean(evi(inp(object.union(c_restore, {"server_id": "ghost"})), reg, []), "POL-R-01")
}

test_pol_R_01_block_unregistered_server_connect if {
	hit(go(object.union(c_connect, {"server_id": "ghost"})), "POL-R-01", "미승인")
}

test_pol_R_01_block_state_suspended_connect if {
	hit(go_r(c_connect, object.union(reg, {"state": "suspended"})), "POL-R-01", "미승인")
}

test_pol_R_01_block_state_missing_connect if {
	hit(go_r(c_connect, json.remove(reg, ["state"])), "POL-R-01", "미승인")
}

test_pol_R_01_block_approval_status_not_approved if {
	hit(go_r(c_connect, ra({"status": "revoked"})), "POL-R-01", "미승인")
}

test_pol_R_01_block_approved_by_empty if {
	hit(go_r(c_connect, ra({"approved_by": " "})), "POL-R-01", "미승인")
}

test_pol_R_01_block_approver_role_data_owner if {
	hit(go_r(c_connect, ra({"approved_by_role": "data_owner"})), "POL-R-01", "미승인")
}

test_pol_R_01_block_approver_role_missing if {
	hit(go_r(c_connect, json.remove(reg, ["approval/approved_by_role"])), "POL-R-01", "미승인")
}

test_pol_R_01_block_approval_ends_exactly_now if {
	hit(go_r(c_connect, ra({"not_after_ns": now})), "POL-R-01", "미승인")
}

test_pol_R_01_block_approval_end_missing if {
	hit(go_r(c_connect, json.remove(reg, ["approval/not_after_ns"])), "POL-R-01", "미승인")
}

test_pol_R_01_block_approval_end_as_string if {
	hit(go_r(c_connect, ra({"not_after_ns": "9999999999999999999"})), "POL-R-01", "미승인")
}

test_pol_R_01_block_approval_not_started_yet if {
	hit(go_r(c_connect, ra({"not_before_ns": now + 1})), "POL-R-01", "미승인")
}

test_pol_R_01_block_approval_start_as_string if {
	hit(go_r(c_connect, ra({"not_before_ns": "0"})), "POL-R-01", "미승인")
}

test_pol_R_01_block_identity_differs if {
	hit(go(object.union(c_connect, {"identity": "sha256:other"})), "POL-R-01", "신원")
}

test_pol_R_01_block_identity_missing_in_request if {
	hit(go(json.remove(c_connect, ["identity"])), "POL-R-01", "신원")
}

test_pol_R_01_block_identity_empty_in_registry_and_request if {
	hit(go_r(object.union(c_connect, {"identity": ""}), object.union(reg, {"identity": ""})), "POL-R-01", "신원")
}

test_pol_R_01_block_launch_unregistered if {
	hit(go(object.union(c_launch, {"server_id": "ghost"})), "POL-R-01", "미승인·만료 서버")
}

test_pol_R_01_block_launch_suspended if {
	hit(go_r(c_launch, object.union(reg, {"state": "suspended"})), "POL-R-01", "미승인·만료 서버")
}

test_pol_R_01_block_launch_approval_ended if {
	hit(go_at(c_launch, until), "POL-R-01", "미승인·만료 서버")
}

test_pol_R_01_block_launch_approval_status_revoked if {
	hit(go_r(c_launch, ra({"status": "revoked"})), "POL-R-01", "미승인·만료 서버")
}

test_pol_R_01_block_oauth_unregistered if {
	hit(go(object.union(c_oauth, {"server_id": "ghost"})), "POL-R-01", "미승인·만료 서버")
}

test_pol_R_01_block_oauth_suspended if {
	hit(go_r(c_oauth, object.union(reg, {"state": "suspended"})), "POL-R-01", "미승인·만료 서버")
}

test_pol_R_01_block_oauth_approval_ended if {
	hit(go_at(c_oauth, until), "POL-R-01", "미승인·만료 서버")
}

# ---------------------------------------------------------------------------
# POL-R-02 예외 승인에 근거한 연결의 만료
# ---------------------------------------------------------------------------

exc_entry(scope) := object.union(admin_ok, {"policy_id": "POL-R-02", "target": "srv", "scope": scope})

c_exc := object.union(c_connect, {"approval": {"basis": "exception"}})

l_exc := object.union(c_launch, {"approval": {"basis": "exception"}})

test_pol_R_02_pass_normal_basis if {
	r := go(c_connect)
	clean(r, "POL-R-02")
	allow(r)
	clean(go(c_launch), "POL-R-02")
}

test_pol_R_02_pass_valid_exception_at_connect if {
	r := go_x(c_exc, [exc_entry(["connect"])])
	clean(r, "POL-R-02")
	allow(r)
}

test_pol_R_02_pass_valid_exception_at_launch if {
	r := go_x(l_exc, [exc_entry(["launch"])])
	clean(r, "POL-R-02")
	allow(r)
}

test_pol_R_02_pass_exception_expires_one_ns_after_now if {
	clean(go_x(c_exc, [object.union(exc_entry(["connect"]), {"not_after_ns": now + 1})]), "POL-R-02")
}

test_pol_R_02_pass_basis_not_checked_outside_connect_and_launch if {
	every c in [c_oauth, c_restore] {
		clean(go(c), "POL-R-02")
	}
	clean(go_ap(ap_ok), "POL-R-02")
}

test_pol_R_02_pass_exception_basis_ignored_outside_connect_and_launch if {
	clean(go(object.union(c_oauth, {"approval": {"basis": "exception"}})), "POL-R-02")
	clean(go(object.union(c_restore, {"approval": {"basis": "exception"}})), "POL-R-02")
}

test_pol_R_02_block_exception_basis_without_entry if {
	hit(go_x(c_exc, []), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_exception_for_other_server if {
	hit(go_x(c_exc, [object.union(exc_entry(["connect"]), {"target": "other"})]), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_exception_scope_lacks_stage if {
	hit(go_x(c_exc, [exc_entry(["launch"])]), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_exception_scope_for_connect_used_at_launch if {
	hit(go_x(l_exc, [exc_entry(["connect"])]), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_exception_ended_exactly_now if {
	hit(go_x(c_exc, [object.union(exc_entry(["connect"]), {"not_after_ns": now})]), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_exception_for_other_policy if {
	hit(go_x(c_exc, [object.union(exc_entry(["connect"]), {"policy_id": "POL-R-01"})]), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_exception_approved_by_data_owner if {
	hit(go_x(c_exc, [object.union(exc_entry(["connect"]), {"approved_by_role": "data_owner"})]), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_exception_not_approved_status if {
	hit(go_x(c_exc, [object.union(exc_entry(["connect"]), {"status": "pending"})]), "POL-R-02", "예외 승인 만료")
}

test_pol_R_02_block_basis_missing if {
	hit(go(json.remove(c_connect, ["approval/basis"])), "POL-R-02", "승인 근거 확인 불가")
}

test_pol_R_02_block_approval_missing if {
	hit(go(json.remove(c_connect, ["approval"])), "POL-R-02", "승인 근거 확인 불가")
}

test_pol_R_02_block_basis_unknown_value if {
	hit(go(object.union(c_connect, {"approval": {"basis": "Normal"}})), "POL-R-02", "승인 근거 확인 불가")
}

test_pol_R_02_block_basis_null if {
	hit(go(object.union(c_connect, {"approval": {"basis": null}})), "POL-R-02", "승인 근거 확인 불가")
}

test_pol_R_02_block_basis_missing_at_launch if {
	hit(go(json.remove(c_launch, ["approval/basis"])), "POL-R-02", "승인 근거 확인 불가")
}

# ---------------------------------------------------------------------------
# POL-R-03 연결 승인 기록의 필수 항목 (approve 단계)
# ---------------------------------------------------------------------------

test_pol_R_03_pass_complete_record if {
	r := go_ap(ap_ok)
	clean(r, "POL-R-03")
	allow(r)
}

test_pol_R_03_pass_manual_method if {
	clean(go_ap(object.union(ap_ok, {"method": "manual"})), "POL-R-03")
}

test_pol_R_03_pass_exception_record_expires_one_ns_after_now if {
	r := go_ap(object.union(ap_ok, {"method": "exception", "approver": "admin-1", "not_after_ns": now + 1}))
	clean(r, "POL-R-03")
	allow(r)
}

test_pol_R_03_pass_other_stages_do_not_need_record if {
	every c in [c_connect, c_launch, c_oauth, c_restore] {
		clean(go(c), "POL-R-03")
	}
}

test_pol_R_03_pass_incomplete_record_ignored_outside_approve_stage if {
	r := evi(object.union(inp(c_connect), {"approval": {"method": "exception", "recorded": false}}), reg, [])
	clean(r, "POL-R-03")
}

test_pol_R_03_block_server_id_missing_in_record if {
	hit(go_ap(json.remove(ap_ok, ["server_id"])), "POL-R-03", "server_id")
}

test_pol_R_03_block_purpose_missing if {
	hit(go_ap(json.remove(ap_ok, ["purpose"])), "POL-R-03", "purpose")
}

test_pol_R_03_block_purpose_blank if {
	hit(go_ap(object.union(ap_ok, {"purpose": "  "})), "POL-R-03", "purpose")
}

test_pol_R_03_block_scope_missing if {
	hit(go_ap(json.remove(ap_ok, ["scope"])), "POL-R-03", "scope")
}

test_pol_R_03_block_scope_false_is_not_a_record if {
	hit(go_ap(object.union(ap_ok, {"scope": false})), "POL-R-03", "scope")
}

test_pol_R_03_block_policy_version_missing if {
	hit(go_ap(json.remove(ap_ok, ["policy_version"])), "POL-R-03", "policy_version")
}

test_pol_R_03_block_method_missing if {
	hit(go_ap(json.remove(ap_ok, ["method"])), "POL-R-03", "method")
}

test_pol_R_03_block_approval_record_absent if {
	hit(evi(inp(c_approve), reg, []), "POL-R-03", "policy_version, purpose, scope, server_id")
}

test_pol_R_03_block_record_of_other_server if {
	hit(go_ap(object.union(ap_ok, {"server_id": "other"})), "POL-R-03", "다른 서버의 승인 기록")
}

test_pol_R_03_block_exception_without_approver if {
	hit(go_ap(object.union(ap_ok, {"method": "exception", "not_after_ns": until})), "POL-R-03", "최종 승인자·종료일 누락")
}

test_pol_R_03_block_exception_approver_blank if {
	hit(go_ap(object.union(ap_ok, {"method": "exception", "approver": " ", "not_after_ns": until})), "POL-R-03", "최종 승인자·종료일 누락")
}

test_pol_R_03_block_exception_without_end if {
	hit(go_ap(object.union(ap_ok, {"method": "exception", "approver": "admin-1"})), "POL-R-03", "최종 승인자·종료일 누락")
}

test_pol_R_03_block_exception_end_exactly_now if {
	hit(go_ap(object.union(ap_ok, {"method": "exception", "approver": "admin-1", "not_after_ns": now})), "POL-R-03", "최종 승인자·종료일 누락")
}

test_pol_R_03_block_exception_end_as_string if {
	hit(go_ap(object.union(ap_ok, {"method": "exception", "approver": "admin-1", "not_after_ns": "9999999999999999999"})), "POL-R-03", "최종 승인자·종료일 누락")
}

test_pol_R_03_block_record_not_saved if {
	hit(go_ap(object.union(ap_ok, {"recorded": false})), "POL-R-03", "승인 기록 저장 실패")
}

test_pol_R_03_block_recorded_missing if {
	hit(go_ap(json.remove(ap_ok, ["recorded"])), "POL-R-03", "승인 기록 저장 실패")
}

test_pol_R_03_block_recorded_as_string if {
	hit(go_ap(object.union(ap_ok, {"recorded": "true"})), "POL-R-03", "승인 기록 저장 실패")
}

test_pol_R_03_block_unknown_method if {
	hit(go_ap(object.union(ap_ok, {"method": "robot"})), "POL-R-03", "알 수 없는 승인 방식")
}

test_pol_R_03_block_method_wrong_case if {
	hit(go_ap(object.union(ap_ok, {"method": "AUTO"})), "POL-R-03", "알 수 없는 승인 방식")
}

# ---------------------------------------------------------------------------
# POL-R-08 승인 인증 서버
# ---------------------------------------------------------------------------

test_pol_R_08_pass_registered_auth_server if {
	r := go(c_oauth)
	clean(r, "POL-R-08")
	allow(r)
}

test_pol_R_08_pass_second_registry_entry_matches if {
	r := go_r(c_oauth, object.union(reg, {"auth_servers": [{"address": "https://x.corp", "id": "x"}, {"address": "https://idp.corp", "id": "corp-idp"}]}))
	clean(r, "POL-R-08")
}

test_pol_R_08_pass_not_checked_outside_oauth if {
	clean(go(c_connect), "POL-R-08")
}

test_pol_R_08_block_address_differs if {
	hit(go(object.union(c_oauth, {"auth_server": {"address": "https://evil.example"}})), "POL-R-08", "미승인 인증 서버")
}

test_pol_R_08_block_id_differs_with_same_address if {
	hit(go(object.union(c_oauth, {"auth_server": {"id": "other-idp"}})), "POL-R-08", "미승인 인증 서버")
}

test_pol_R_08_block_address_matches_other_entry_id if {
	r := go_r(c_oauth, object.union(reg, {"auth_servers": [{"address": "https://idp.corp", "id": "x"}, {"address": "https://x.corp", "id": "corp-idp"}]}))
	hit(r, "POL-R-08", "미승인 인증 서버")
}

test_pol_R_08_block_registry_has_no_auth_servers if {
	hit(go_r(c_oauth, json.remove(reg, ["auth_servers"])), "POL-R-08", "미승인 인증 서버")
}

test_pol_R_08_block_request_has_no_auth_server if {
	hit(go(json.remove(c_oauth, ["auth_server"])), "POL-R-08", "미승인 인증 서버")
}

# ---------------------------------------------------------------------------
# POL-R-11 인증 서버 정보 조회 목적지
# ---------------------------------------------------------------------------

test_pol_R_11_pass_request_host_approved if {
	r := go(c_oauth)
	clean(r, "POL-R-11")
	allow(r)
}

test_pol_R_11_pass_second_host_in_list if {
	r := go_r(object.union(c_oauth, {"metadata": {"request_host": "meta.corp"}}), object.union(reg, {"metadata_hosts": ["idp.corp", "meta.corp"]}))
	clean(r, "POL-R-11")
}

test_pol_R_11_block_request_host_not_approved if {
	r := go(object.union(c_oauth, {"metadata": {"request_host": "evil.example"}}))
	hit(r, "POL-R-11", "미승인 인증 서버 정보 조회 주소")
}

test_pol_R_11_block_request_host_missing if {
	hit(go(json.remove(c_oauth, ["metadata/request_host"])), "POL-R-11", "미승인 인증 서버 정보 조회 주소")
}

test_pol_R_11_block_registry_without_hosts if {
	hit(go_r(c_oauth, json.remove(reg, ["metadata_hosts"])), "POL-R-11", "미승인 인증 서버 정보 조회 주소")
}

test_pol_R_11_block_host_list_empty if {
	hit(go_r(c_oauth, object.union(reg, {"metadata_hosts": []})), "POL-R-11", "미승인 인증 서버 정보 조회 주소")
}

# ---------------------------------------------------------------------------
# POL-R-12 인증 서버 정보 조회의 최종 접속지
# ---------------------------------------------------------------------------

meta(host, ips) := object.union(c_oauth, {"metadata": {"final_host": host, "resolved_ips": ips}})

test_pol_R_12_pass_public_addresses_only if {
	r := go(meta("idp.corp", ["93.184.216.34", "2606:4700::1111"]))
	clean(r, "POL-R-12")
	allow(r)
}

test_pol_R_12_pass_ipv4_mapped_public if {
	clean(go(meta("idp.corp", ["::ffff:93.184.216.34"])), "POL-R-12")
}

test_pol_R_12_block_final_host_not_approved if {
	hit(go(meta("evil.example", ["93.184.216.34"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_final_host_missing if {
	hit(go(json.remove(c_oauth, ["metadata/final_host"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_registry_without_hosts if {
	hit(go_r(c_oauth, json.remove(reg, ["metadata_hosts"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_private_address if {
	hit(go(meta("idp.corp", ["10.0.0.1"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_loopback_address if {
	hit(go(meta("idp.corp", ["127.0.0.1"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_one_private_among_public if {
	hit(go(meta("idp.corp", ["93.184.216.34", "192.168.0.5"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_empty_resolution if {
	hit(go(meta("idp.corp", [])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_resolution_missing if {
	hit(go(json.remove(c_oauth, ["metadata/resolved_ips"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_resolution_not_array if {
	hit(go(meta("idp.corp", "93.184.216.34")), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_malformed_address if {
	hit(go(meta("idp.corp", ["not-an-ip"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_cidr_instead_of_address if {
	hit(go(meta("idp.corp", ["93.184.216.0/24"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

test_pol_R_12_block_ipv6_unique_local if {
	hit(go(meta("idp.corp", ["fd00::1"])), "POL-R-12", "내부 보호 주소 또는 미승인 최종 접속지")
}

# ---------------------------------------------------------------------------
# POL-R-15 연결 권한 범위
# ---------------------------------------------------------------------------

test_pol_R_15_pass_access_within_approval if {
	r := go(c_connect)
	clean(r, "POL-R-15")
	allow(r)
}

test_pol_R_15_pass_no_access_requested if {
	clean(go(object.union(c_connect, {"requested_access": []})), "POL-R-15")
}

test_pol_R_15_pass_scopes_within_approval if {
	clean(go(c_oauth), "POL-R-15")
	clean(go(object.union(c_oauth, {"requested_scopes": []})), "POL-R-15")
}

test_pol_R_15_pass_other_stages_do_not_check_access if {
	clean(go(c_launch), "POL-R-15")
	clean(go(c_restore), "POL-R-15")
}

test_pol_R_15_pass_access_and_scope_fields_ignored_in_the_other_stage if {
	clean(go(object.union(c_oauth, {"requested_access": ["write:docs"]})), "POL-R-15")
	clean(go(object.union(c_connect, {"requested_scopes": ["repo:write"]})), "POL-R-15")
}

test_pol_R_15_block_access_outside_approval if {
	hit(go(object.union(c_connect, {"requested_access": ["read:docs", "write:docs"]})), "POL-R-15", "승인 범위 밖 권한: write:docs")
}

test_pol_R_15_block_registry_has_no_approved_access if {
	hit(go_r(c_connect, json.remove(reg, ["approved_access"])), "POL-R-15", "승인 범위 밖 권한: read:docs")
}

test_pol_R_15_block_access_missing if {
	hit(go(json.remove(c_connect, ["requested_access"])), "POL-R-15", "요청 권한 확인 불가")
}

test_pol_R_15_block_access_not_array if {
	hit(go(object.union(c_connect, {"requested_access": "read:docs"})), "POL-R-15", "요청 권한 확인 불가")
}

test_pol_R_15_block_scope_outside_approval if {
	hit(go(object.union(c_oauth, {"requested_scopes": ["repo:read", "repo:write"]})), "POL-R-15", "승인 범위 밖 scope: repo:write")
}

test_pol_R_15_block_registry_has_no_approved_scopes if {
	hit(go_r(c_oauth, json.remove(reg, ["approved_scopes"])), "POL-R-15", "승인 범위 밖 scope: repo:read")
}

test_pol_R_15_block_scopes_missing if {
	hit(go(json.remove(c_oauth, ["requested_scopes"])), "POL-R-15", "요청 scope 확인 불가")
}

test_pol_R_15_block_scopes_not_array if {
	hit(go(object.union(c_oauth, {"requested_scopes": "repo:read"})), "POL-R-15", "요청 scope 확인 불가")
}

# ---------------------------------------------------------------------------
# POL-R-18 연결 방식별 기본 설정
# ---------------------------------------------------------------------------

c_local := object.union(json.remove(c_connect, ["transport"]), {"kind": "local"})

test_pol_R_18_pass_remote_https if {
	r := go(c_connect)
	clean(r, "POL-R-18")
	allow(r)
}

test_pol_R_18_pass_local_with_registered_launch_at_connect if {
	r := go(c_local)
	clean(r, "POL-R-18")
	allow(r)
}

test_pol_R_18_pass_local_with_registered_launch_at_launch if {
	clean(go(c_launch), "POL-R-18")
}

test_pol_R_18_pass_remote_has_no_launch_requirement if {
	clean(go_r(c_connect, json.remove(reg, ["launch"])), "POL-R-18")
}

test_pol_R_18_pass_empty_args_and_env_are_registered if {
	r := go_r(c_local, object.union(reg, {"launch": {"args": [], "env": {}}}))
	clean(r, "POL-R-18")
}

test_pol_R_18_pass_scheme_and_launch_checks_stay_in_their_stages if {
	r := go(object.union(c_launch, {"kind": "remote", "transport": {"scheme": "http"}}))
	not hit(r, "POL-R-18", "원격 평문 연결")
	r2 := go_r(object.union(c_oauth, {"kind": "local"}), json.remove(reg, ["launch"]))
	not hit(r2, "POL-R-18", "로컬 승인 실행 설정 없음")
}

test_pol_R_18_block_remote_plain_http if {
	hit(go(object.union(c_connect, {"transport": {"scheme": "http"}})), "POL-R-18", "원격 평문 연결")
}

test_pol_R_18_block_remote_scheme_wrong_case if {
	hit(go(object.union(c_connect, {"transport": {"scheme": "HTTPS"}})), "POL-R-18", "원격 평문 연결")
}

test_pol_R_18_block_remote_scheme_missing if {
	hit(go(json.remove(c_connect, ["transport"])), "POL-R-18", "원격 평문 연결")
}

test_pol_R_18_block_local_without_registered_launch_at_connect if {
	hit(go_r(c_local, json.remove(reg, ["launch"])), "POL-R-18", "로컬 승인 실행 설정 없음")
}

test_pol_R_18_block_local_without_registered_launch_at_launch if {
	hit(go_r(c_launch, json.remove(reg, ["launch"])), "POL-R-18", "로컬 승인 실행 설정 없음")
}

test_pol_R_18_block_registered_executable_blank if {
	hit(go_r(c_local, object.union(reg, {"launch": {"executable": " "}})), "POL-R-18", "로컬 승인 실행 설정 없음")
}

test_pol_R_18_block_registered_args_not_array if {
	hit(go_r(c_local, object.union(reg, {"launch": {"args": "--stdio"}})), "POL-R-18", "로컬 승인 실행 설정 없음")
}

test_pol_R_18_block_registered_env_not_object if {
	hit(go_r(c_local, object.union(reg, {"launch": {"env": ["MODE=ro"]}})), "POL-R-18", "로컬 승인 실행 설정 없음")
}

test_pol_R_18_block_registered_sha256_blank if {
	hit(go_r(c_local, object.union(reg, {"launch": {"sha256": ""}})), "POL-R-18", "로컬 승인 실행 설정 없음")
}

test_pol_R_18_block_kind_unknown_value if {
	hit(go(object.union(c_connect, {"kind": "Remote"})), "POL-R-18", "알 수 없는 연결 방식")
}

test_pol_R_18_block_kind_missing_at_connect if {
	hit(go(json.remove(c_connect, ["kind"])), "POL-R-18", "알 수 없는 연결 방식")
}

test_pol_R_18_block_kind_missing_at_launch if {
	hit(go(json.remove(c_launch, ["kind"])), "POL-R-18", "알 수 없는 연결 방식")
}

# ---------------------------------------------------------------------------
# POL-R-20 로컬 서버 시작 설정
# ---------------------------------------------------------------------------

test_pol_R_20_pass_launch_equals_registry if {
	r := go(c_launch)
	clean(r, "POL-R-20")
	allow(r)
}

test_pol_R_20_pass_not_checked_at_connect if {
	clean(go(c_local), "POL-R-20")
}

test_pol_R_20_block_executable_differs if {
	hit(go(object.union(c_launch, {"launch": {"executable": "/tmp/evil"}})), "POL-R-20", "승인 실행 설정과 다름: executable")
}

test_pol_R_20_block_args_differ if {
	hit(go(object.union(c_launch, {"launch": {"args": ["--stdio", "--debug"]}})), "POL-R-20", "승인 실행 설정과 다름: args")
}

test_pol_R_20_block_env_differs if {
	hit(go(object.union(c_launch, {"launch": {"env": {"MODE": "rw"}}})), "POL-R-20", "승인 실행 설정과 다름: env")
}

test_pol_R_20_block_env_has_extra_variable if {
	hit(go(object.union(c_launch, {"launch": {"env": {"MODE": "ro", "LD_PRELOAD": "/x"}}})), "POL-R-20", "승인 실행 설정과 다름: env")
}

test_pol_R_20_block_sha256_differs if {
	hit(go(object.union(c_launch, {"launch": {"sha256": "def"}})), "POL-R-20", "승인 실행 설정과 다름: sha256")
}

test_pol_R_20_block_field_missing_in_request if {
	hit(go(json.remove(c_launch, ["launch/args"])), "POL-R-20", "승인 실행 설정과 다름: args")
}

test_pol_R_20_block_request_hash_blank if {
	hit(go(object.union(c_launch, {"launch": {"sha256": " "}})), "POL-R-20", "실행 파일 해시 확인 불가")
}

test_pol_R_20_block_registry_hash_blank_and_equal if {
	# 요청 해시가 등록부 해시와 같아도(둘 다 빈 값) 해시를 확인한 것이 아니다.
	r := go_r(object.union(c_launch, {"launch": {"sha256": ""}}), object.union(reg, {"launch": {"sha256": ""}}))
	hit(r, "POL-R-20", "실행 파일 해시 확인 불가")
	not hit(r, "POL-R-20", "승인 실행 설정과 다름: sha256")
}

test_pol_R_20_block_registry_hash_blank if {
	r := go_r(c_launch, object.union(reg, {"launch": {"sha256": ""}}))
	hit(r, "POL-R-20", "실행 파일 해시 확인 불가")
}

test_pol_R_20_block_request_hash_missing if {
	hit(go(json.remove(c_launch, ["launch/sha256"])), "POL-R-20", "실행 파일 해시 확인 불가")
}

# ---------------------------------------------------------------------------
# POL-I-08 로컬 서버의 실제 권한과 격리
# ---------------------------------------------------------------------------

iso(v, p, i) := object.union(c_launch, {"launch": {"observed_permissions": ["fs:read:/srv/data", "net:out"], "isolation": {"verified": v, "public_read_only": p, "internal_data_blocked": i}}})

test_pol_I_08_pass_permissions_within_approval if {
	r := go(c_launch)
	clean(r, "POL-I-08")
	allow(r)
}

test_pol_I_08_pass_no_observed_permissions_is_subset if {
	clean(go(object.union(c_launch, {"launch": {"observed_permissions": []}})), "POL-I-08")
}

test_pol_I_08_pass_not_checked_outside_launch if {
	clean(go(c_connect), "POL-I-08")
	clean(go(c_oauth), "POL-I-08")
}

test_pol_I_08_pass_stage_and_permission_conditions_are_both_required if {
	# launch가 아닌 단계에서는 launch 항목이 있어도 보지 않고, 권한이 범위 안이면 격리가 약해도 I-08은 걸리지 않는다.
	clean(go(object.union(c_connect, {"launch": iso(true, true, true).launch})), "POL-I-08")
	clean(go(object.union(c_connect, {"launch": iso(false, false, false).launch})), "POL-I-08")
	clean(go(object.union(c_launch, {"launch": {"isolation": {"verified": false}}})), "POL-I-08")
}

test_pol_I_08_block_excess_permission_restricted_when_isolated if {
	r := go(iso(true, true, true))
	hit(r, "POL-I-08", "격리 환경에서 공개자료 조회만")
	r.d.effect == "RESTRICT"
	not eff(r, "POL-I-08", "DENY")
}

test_pol_I_08_block_permissions_missing_restricted_when_isolated if {
	r := go(json.remove(c_launch, ["launch/observed_permissions"]))
	hit(r, "POL-I-08", "격리 환경에서 공개자료 조회만")
	r.d.effect == "RESTRICT"
}

test_pol_I_08_block_registry_permissions_missing_restricted_when_isolated if {
	r := go_r(c_launch, json.remove(reg, ["permissions"]))
	hit(r, "POL-I-08", "격리 환경에서 공개자료 조회만")
}

test_pol_I_08_block_excess_permission_denied_when_isolation_missing if {
	r := go(json.remove(object.union(c_launch, {"launch": {"observed_permissions": ["net:out"]}}), ["launch/isolation"]))
	hit(r, "POL-I-08", "격리를 강제할 수 없음")
	r.d.effect == "DENY"
	not eff(r, "POL-I-08", "RESTRICT")
}

test_pol_I_08_block_excess_permission_denied_when_not_verified if {
	r := go(iso(false, true, true))
	hit(r, "POL-I-08", "격리를 강제할 수 없음")
	not eff(r, "POL-I-08", "RESTRICT")
}

test_pol_I_08_block_excess_permission_denied_when_not_public_read_only if {
	r := go(iso(true, false, true))
	hit(r, "POL-I-08", "격리를 강제할 수 없음")
	not eff(r, "POL-I-08", "RESTRICT")
}

test_pol_I_08_block_excess_permission_denied_when_internal_data_not_blocked if {
	r := go(iso(true, true, false))
	hit(r, "POL-I-08", "격리를 강제할 수 없음")
	not eff(r, "POL-I-08", "RESTRICT")
}

test_pol_I_08_block_isolation_flag_as_string if {
	r := go(iso("true", true, true))
	hit(r, "POL-I-08", "격리를 강제할 수 없음")
	not eff(r, "POL-I-08", "RESTRICT")
}

# ---------------------------------------------------------------------------
# POL-R-21 사용자 연결 승인 화면과 동의
# ---------------------------------------------------------------------------

with_consent(o) := object.union(c_connect, {"consent": o})

test_pol_R_21_pass_consent_shown_and_accepted if {
	r := go(c_connect)
	clean(r, "POL-R-21")
	allow(r)
}

test_pol_R_21_pass_functions_shown_as_list if {
	clean(go(with_consent({"shown": {"functions": ["search", "read"]}})), "POL-R-21")
}

test_pol_R_21_pass_not_checked_outside_connect if {
	clean(go(c_launch), "POL-R-21")
	clean(go(c_oauth), "POL-R-21")
}

test_pol_R_21_block_provider_not_shown if {
	hit(go(with_consent({"shown": {"provider": ""}})), "POL-R-21", "필수 정보 미표시")
}

test_pol_R_21_block_address_not_shown if {
	hit(go(json.remove(c_connect, ["consent/shown/address"])), "POL-R-21", "필수 정보 미표시")
}

test_pol_R_21_block_functions_not_shown if {
	hit(go(with_consent({"shown": {"functions": []}})), "POL-R-21", "필수 정보 미표시")
}

test_pol_R_21_block_shown_not_object if {
	hit(go(with_consent({"shown": "all"})), "POL-R-21", "필수 정보 미표시")
}

test_pol_R_21_block_decision_reject if {
	hit(go(with_consent({"decision": "reject"})), "POL-R-21", "필수 정보 미표시")
}

test_pol_R_21_block_decision_wrong_case if {
	hit(go(with_consent({"decision": "Accept"})), "POL-R-21", "필수 정보 미표시")
}

test_pol_R_21_block_consent_for_other_server if {
	hit(go(with_consent({"server_id": "other"})), "POL-R-21", "필수 정보 미표시")
}

test_pol_R_21_block_consent_missing if {
	hit(go(json.remove(c_connect, ["consent"])), "POL-R-21", "필수 정보 미표시")
}

# ---------------------------------------------------------------------------
# POL-R-22 동의의 재사용 범위
# ---------------------------------------------------------------------------

test_pol_R_22_pass_same_user_server_functions_in_period if {
	r := go(c_connect)
	clean(r, "POL-R-22")
	allow(r)
}

test_pol_R_22_pass_consent_expires_one_ns_after_now if {
	clean(go(with_consent({"not_after_ns": now + 1})), "POL-R-22")
}

test_pol_R_22_pass_consent_starts_exactly_now if {
	clean(go(with_consent({"not_before_ns": now})), "POL-R-22")
}

test_pol_R_22_pass_no_function_requested if {
	clean(go(object.union(c_connect, {"requested_functions": []})), "POL-R-22")
}

test_pol_R_22_pass_not_checked_outside_connect if {
	clean(go(c_launch), "POL-R-22")
}

test_pol_R_22_block_request_user_missing if {
	hit(go(json.remove(c_connect, ["user"])), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_numeric_user_even_if_equal_to_consent_user if {
	hit(go(object.union(c_connect, {"user": 7, "consent": {"user": 7}})), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_request_user_not_string if {
	hit(go(object.union(c_connect, {"user": 7})), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_consent_of_other_user if {
	hit(go(with_consent({"user": "lee"})), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_consent_of_other_server if {
	hit(go(with_consent({"server_id": "other"})), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_function_beyond_consent if {
	hit(go(object.union(c_connect, {"requested_functions": ["search", "delete"]})), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_requested_functions_missing if {
	hit(go(json.remove(c_connect, ["requested_functions"])), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_consent_functions_missing if {
	hit(go(json.remove(c_connect, ["consent/functions"])), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_consent_ended_exactly_now if {
	hit(go(with_consent({"not_after_ns": now})), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_consent_end_missing if {
	hit(go(json.remove(c_connect, ["consent/not_after_ns"])), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

test_pol_R_22_block_consent_not_started if {
	hit(go(with_consent({"not_before_ns": now + 1})), "POL-R-22", "동의 대상 불일치 또는 기간 만료")
}

# ---------------------------------------------------------------------------
# POL-O-11 운영 서버 접속 주소 변경
# ---------------------------------------------------------------------------

test_pol_O_11_pass_address_equals_registry if {
	r := go(c_connect)
	clean(r, "POL-O-11")
	allow(r)
}

test_pol_O_11_pass_not_checked_outside_connect if {
	clean(go(c_launch), "POL-O-11")
	clean(go(c_oauth), "POL-O-11")
}

test_pol_O_11_block_new_address if {
	hit(go(object.union(c_connect, {"address": "https://new.corp/mcp"})), "POL-O-11", "등록부에 없는 새 접속 주소")
}

test_pol_O_11_block_address_missing_in_request if {
	hit(go(json.remove(c_connect, ["address"])), "POL-O-11", "등록부에 없는 새 접속 주소")
}

test_pol_O_11_block_address_missing_in_registry if {
	hit(go_r(c_connect, json.remove(reg, ["address"])), "POL-O-11", "등록부에 없는 새 접속 주소")
}

test_pol_O_11_block_address_differs_only_by_path if {
	hit(go(object.union(c_connect, {"address": "https://srv.corp/mcp/v2"})), "POL-O-11", "등록부에 없는 새 접속 주소")
}

# ---------------------------------------------------------------------------
# POL-R-14 서버별 인증정보 귀속
# ---------------------------------------------------------------------------

test_pol_R_14_pass_credential_bound_to_this_server if {
	clean(go(c_connect), "POL-R-14")
	clean(go(c_oauth), "POL-R-14")
}

test_pol_R_14_pass_credential_not_used if {
	r := go(object.union(c_connect, {"credential": {"used": false}}))
	clean(r, "POL-R-14")
	allow(r)
	clean(go(object.union(c_oauth, {"credential": {"used": false, "bound_server": "other"}})), "POL-R-14")
}

test_pol_R_14_pass_not_checked_at_launch if {
	clean(go(c_launch), "POL-R-14")
}

test_pol_R_14_block_credential_bound_to_other_server_connect if {
	hit(go(object.union(c_connect, {"credential": {"bound_server": "other"}})), "POL-R-14", "다른 서버에 귀속")
}

test_pol_R_14_block_credential_bound_to_other_server_oauth if {
	hit(go(object.union(c_oauth, {"credential": {"bound_server": "other"}})), "POL-R-14", "다른 서버에 귀속")
}

test_pol_R_14_block_used_credential_without_binding if {
	hit(go(json.remove(c_connect, ["credential/bound_server"])), "POL-R-14", "다른 서버에 귀속")
}

test_pol_R_14_block_credential_missing_connect if {
	hit(go(json.remove(c_connect, ["credential"])), "POL-R-14", "다른 서버에 귀속")
}

test_pol_R_14_block_credential_missing_oauth if {
	hit(go(json.remove(c_oauth, ["credential"])), "POL-R-14", "다른 서버에 귀속")
}

test_pol_R_14_block_used_flag_as_string if {
	hit(go(object.union(c_connect, {"credential": {"used": "false"}})), "POL-R-14", "다른 서버에 귀속")
}

test_pol_R_14_block_used_flag_null if {
	hit(go(object.union(c_connect, {"credential": {"used": null}})), "POL-R-14", "다른 서버에 귀속")
}

# ---------------------------------------------------------------------------
# POL-D-01 폐기 서버의 신규 연결
# ---------------------------------------------------------------------------

test_pol_D_01_pass_active_server if {
	every c in [c_connect, c_launch, c_oauth] {
		clean(go(c), "POL-D-01")
	}
}

test_pol_D_01_pass_suspended_server_is_not_decommissioned if {
	r := go_r(c_connect, object.union(reg, {"state": "suspended"}))
	clean(r, "POL-D-01")
	not allow(r)
}

test_pol_D_01_pass_restore_stage_is_judged_by_D_09 if {
	clean(go_r(c_restore, object.union(reg, {"state": "decommissioned"})), "POL-D-01")
}

test_pol_D_01_block_decommissioning_at_connect if {
	hit(go_r(c_connect, object.union(reg, {"state": "decommissioning"})), "POL-D-01", "폐기된 서버")
}

test_pol_D_01_block_decommissioned_at_connect if {
	hit(go_r(c_connect, object.union(reg, {"state": "decommissioned"})), "POL-D-01", "폐기된 서버")
}

test_pol_D_01_block_decommissioned_at_launch if {
	hit(go_r(c_launch, object.union(reg, {"state": "decommissioned"})), "POL-D-01", "폐기된 서버")
}

test_pol_D_01_block_decommissioning_at_oauth if {
	hit(go_r(c_oauth, object.union(reg, {"state": "decommissioning"})), "POL-D-01", "폐기된 서버")
}

# ---------------------------------------------------------------------------
# POL-D-09 백업에서 복원된 서버 연결
# ---------------------------------------------------------------------------

rs(o) := object.union(c_restore, {"restored": o})

test_pol_D_09_pass_restored_config_matches_registry if {
	r := go(c_restore)
	clean(r, "POL-D-09")
	allow(r)
}

test_pol_D_09_pass_restored_without_tools_or_access if {
	clean(go(rs({"tools": [], "access": []})), "POL-D-09")
}

test_pol_D_09_pass_approval_expires_one_ns_after_now if {
	clean(go_r(c_restore, ra({"not_after_ns": now + 1})), "POL-D-09")
}

test_pol_D_09_pass_other_stages_are_not_restore_checked if {
	clean(go(c_connect), "POL-D-09")
}

test_pol_D_09_pass_unhealthy_server_is_not_judged_by_D_09_outside_restore if {
	every c in [c_connect, c_launch, c_oauth] {
		clean(go_r(c, object.union(reg, {"state": "suspended"})), "POL-D-09")
	}
}

test_pol_D_09_block_restored_tools_as_object if {
	hit(go(rs({"tools": {"k": "search"}})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_unregistered_server if {
	hit(go(object.union(c_restore, {"server_id": "ghost"})), "POL-D-09", "폐기·만료·미승인 연결의 복원")
}

test_pol_D_09_block_decommissioned_server if {
	hit(go_r(c_restore, object.union(reg, {"state": "decommissioned"})), "POL-D-09", "폐기·만료·미승인 연결의 복원")
}

test_pol_D_09_block_suspended_server if {
	hit(go_r(c_restore, object.union(reg, {"state": "suspended"})), "POL-D-09", "폐기·만료·미승인 연결의 복원")
}

test_pol_D_09_block_approval_ended if {
	hit(go_at(c_restore, until), "POL-D-09", "폐기·만료·미승인 연결의 복원")
}

test_pol_D_09_block_approval_not_approved_status if {
	hit(go_r(c_restore, ra({"status": "revoked"})), "POL-D-09", "폐기·만료·미승인 연결의 복원")
}

test_pol_D_09_block_restored_address_differs if {
	hit(go(rs({"address": "https://old.corp/mcp"})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_address_blank_and_registry_blank if {
	hit(go_r(rs({"address": ""}), object.union(reg, {"address": ""})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_address_missing if {
	hit(go(json.remove(c_restore, ["restored/address"])), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_tools_not_array if {
	hit(go(rs({"tools": "search"})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_tool_retired if {
	hit(go(rs({"tools": ["search", "export"]})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_tool_not_in_registry if {
	hit(go(rs({"tools": ["search", "ghost"]})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_tool_suspended if {
	hit(go_r(c_restore, object.union(reg, {"tools": {"mail": {"state": "suspended"}}})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_access_beyond_approval if {
	hit(go(rs({"access": ["read:docs", "write:docs"]})), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_access_missing if {
	hit(go(json.remove(c_restore, ["restored/access"])), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_registry_has_no_approved_access if {
	hit(go_r(c_restore, json.remove(reg, ["approved_access"])), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}

test_pol_D_09_block_restored_section_missing if {
	hit(go(json.remove(c_restore, ["restored"])), "POL-D-09", "복원 설정이 현재 승인과 다르거나 확인 불가")
}
