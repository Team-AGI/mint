# 정책별 판정 행렬 시험 — intake 패키지(도입 신청). 정책마다 「막는 입력」과 「막지 않는 입력」을 한 쌍 이상 고정한다.
# 이름 규칙: test_pol_<단계>_<번호>_block_* (규칙 본문을 하나씩 발동) / test_pol_<단계>_<번호>_pass_* (정상·경계 대조).
# 정상 기준 입력은 boundary_test의 신청서(application) 한 건이며, 막는 시험은 그 입력에서 한 곳만 바꾼다.
# 같은 정책의 본문이 여럿이므로 막는 시험은 정책 ID뿐 아니라 사유 문구까지 확인한다(다른 본문이 대신 걸린 것이 아님을 보인다).
package mcp.pol.matrix_intake_test

import data.mcp.pol.boundary_test as bt
import data.mcp.pol.intake
import rego.v1

now := bt.now

until := bt.until

admin_ok := bt.admin_ok

owner_ok := bt.owner_ok

app := bt.application

t0 := app.tools[0]

r0 := t0.trial_results[0]

pdata := bt.pol_data

prov := pdata.providers[0]

pkg := pdata.package_allowlist[0]

# ---------------------------------------------------------------------------
# 도구
# ---------------------------------------------------------------------------

inp(a) := {"application": a, "facts": {"now_ns": now, "trusted": true}}

evi(i, pd) := {"d": d, "f": f} if {
	d := intake.decision with input as i
		with data.pol as pd
	f := intake.findings with input as i
		with data.pol as pd
}

go(a) := evi(inp(a), pdata)

go_d(a, pd) := evi(inp(a), pd)

# 신청서의 첫 Tool, 그 첫 시험 결과 한 곳을 바꾼 신청서
app_t(o) := object.union(app, {"tools": [object.union(t0, o)]})

app_r(o) := app_t({"trial_results": [object.union(r0, o)]})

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

local_app := object.union(app, {"hosting": "local", "launch": {"executable": "/opt/mcp/srv", "sha256": "abc"}})

test_input_contract_pass_baseline_and_local_with_launch if {
	r := go(app)
	allow(r)
	clean(go(local_app), "INPUT_CONTRACT")
}

test_input_contract_block_untrusted_false if {
	hit(evi(object.union(inp(app), {"facts": {"trusted": false}}), pdata), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_trusted_as_string if {
	hit(evi(object.union(inp(app), {"facts": {"trusted": "true"}}), pdata), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_now_as_string if {
	hit(evi(object.union(inp(app), {"facts": {"now_ns": "1793000000000000000"}}), pdata), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_now_missing if {
	hit(evi(json.remove(inp(app), ["facts/now_ns"]), pdata), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_application_missing if {
	hit(evi(json.remove(inp(app), ["application"]), pdata), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_application_not_object if {
	hit(evi(object.union(inp(app), {"application": "req-1"}), pdata), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_id_missing if {
	hit(go(json.remove(app, ["id"])), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_id_empty if {
	hit(go(object.union(app, {"id": ""})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_id_not_string if {
	hit(go(object.union(app, {"id": 1})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_hosting_unknown_value if {
	hit(go(object.union(app, {"hosting": "Local"})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_hosting_missing if {
	hit(go(json.remove(app, ["hosting"])), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_local_without_launch if {
	hit(go(object.union(app, {"hosting": "local"})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_local_executable_blank if {
	hit(go(object.union(local_app, {"launch": {"executable": " "}})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_local_sha256_missing if {
	hit(go(json.remove(local_app, ["launch/sha256"])), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_tool_name_missing if {
	hit(go(json.remove(app, ["tools/0/name"])), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_tool_name_empty if {
	hit(go(app_t({"name": ""})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_tool_name_not_string if {
	hit(go(app_t({"name": 3})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_package_name_not_string if {
	hit(go(object.union(app, {"packages": [{"name": 1, "version": "2.2.0", "source": "pypi"}]})), "INPUT_CONTRACT", "입력 계약")
}

test_input_contract_block_package_version_not_string if {
	hit(go(object.union(app, {"packages": [{"name": "mcp-sdk", "version": 2, "source": "pypi"}]})), "INPUT_CONTRACT", "입력 계약")
}

# ---------------------------------------------------------------------------
# POL-I-01 제공자·공식 배포 주소 승인 목록 대조
# ---------------------------------------------------------------------------

pd_prov(entries) := object.union(pdata, {"providers": entries})

prov_with(o) := object.union(prov, o)

test_pol_I_01_pass_approved_provider_and_url if {
	r := go(app)
	clean(r, "POL-I-01")
	allow(r)
}

test_pol_I_01_pass_second_entry_and_second_url_match if {
	pd := pd_prov([
		prov_with({"provider": "other", "official_urls": ["https://other.example"]}),
		prov_with({"official_urls": ["https://github.com/acme/other", "https://github.com/acme/mcp"]}),
	])
	clean(go_d(app, pd), "POL-I-01")
}

test_pol_I_01_pass_entry_expires_one_ns_after_now if {
	clean(go_d(app, pd_prov([prov_with({"not_after_ns": now + 1})])), "POL-I-01")
}

test_pol_I_01_pass_entry_starts_exactly_now if {
	clean(go_d(app, pd_prov([prov_with({"not_before_ns": now})])), "POL-I-01")
}

test_pol_I_01_block_provider_not_listed if {
	hit(go(object.union(app, {"provider": "evil"})), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_provider_missing_in_application if {
	hit(go(json.remove(app, ["provider"])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_source_url_not_official if {
	hit(go(object.union(app, {"source_url": "https://github.com/evil/mcp"})), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_source_url_missing_in_application if {
	hit(go(json.remove(app, ["source_url"])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_entry_without_official_urls if {
	hit(go_d(app, pd_prov([json.remove(prov, ["official_urls"])])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_url_matches_other_providers_entry if {
	pd := pd_prov([prov_with({"official_urls": ["https://other.example"]}), prov_with({"provider": "other"})])
	hit(go_d(app, pd), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_entry_ended_exactly_now if {
	hit(go_d(app, pd_prov([prov_with({"not_after_ns": now})])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_entry_end_missing if {
	hit(go_d(app, pd_prov([json.remove(prov, ["not_after_ns"])])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_entry_not_started if {
	hit(go_d(app, pd_prov([prov_with({"not_before_ns": now + 1})])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_entry_status_not_approved if {
	hit(go_d(app, pd_prov([prov_with({"status": "pending"})])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_entry_approver_blank if {
	hit(go_d(app, pd_prov([prov_with({"approved_by": ""})])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_entry_approved_by_data_owner if {
	hit(go_d(app, pd_prov([prov_with({"approved_by_role": "data_owner"})])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_provider_list_empty if {
	hit(go_d(app, pd_prov([])), "POL-I-01", "미승인·만료 제공자")
}

test_pol_I_01_block_provider_list_missing if {
	hit(go_d(app, json.remove(pdata, ["providers"])), "POL-I-01", "미승인·만료 제공자")
}

# ---------------------------------------------------------------------------
# POL-I-02 Tool 기능·자료·권한 분류와 승인 업무 범위
# ---------------------------------------------------------------------------

sc(o) := object.union(app, {"business_scope": o})

pd_types(ts) := object.union(pdata, {"data_types": ts})

i02 := "미분류이거나 승인 업무 범위 밖: search"

test_pol_I_02_pass_tool_within_business_scope if {
	r := go(app)
	clean(r, "POL-I-02")
	allow(r)
}

test_pol_I_02_pass_two_data_types_both_approved if {
	a := object.union(sc({"data_types": ["public_doc", "internal_doc"]}), {"tools": [object.union(t0, {"data_types": ["public_doc", "internal_doc"]})]})
	clean(go(a), "POL-I-02")
}

test_pol_I_02_pass_no_permission_requested if {
	clean(go(app_t({"permissions": []})), "POL-I-02")
}

test_pol_I_02_pass_every_known_effect_in_scope if {
	every e in ["read", "write", "delete", "share", "external_send", "execute"] {
		clean(go(object.union(sc({"operations": [e]}), {"tools": [object.union(t0, {"declared_effect": e})]})), "POL-I-02")
	}
}

test_pol_I_02_block_effect_not_a_known_effect if {
	a := object.union(sc({"operations": ["read", "admin"]}), {"tools": [object.union(t0, {"declared_effect": "admin"})]})
	hit(go(a), "POL-I-02", i02)
}

test_pol_I_02_block_effect_missing if {
	hit(go(json.remove(app, ["tools/0/declared_effect"])), "POL-I-02", i02)
}

test_pol_I_02_block_effect_outside_scope_operations if {
	hit(go(app_t({"declared_effect": "write"})), "POL-I-02", i02)
}

test_pol_I_02_block_scope_operations_missing if {
	hit(go(json.remove(app, ["business_scope/operations"])), "POL-I-02", i02)
}

test_pol_I_02_block_business_scope_missing if {
	hit(go(json.remove(app, ["business_scope"])), "POL-I-02", i02)
}

test_pol_I_02_block_data_types_empty if {
	hit(go(app_t({"data_types": []})), "POL-I-02", i02)
}

test_pol_I_02_block_data_types_missing if {
	hit(go(json.remove(app, ["tools/0/data_types"])), "POL-I-02", i02)
}

test_pol_I_02_block_data_types_not_array if {
	hit(go(app_t({"data_types": "public_doc"})), "POL-I-02", i02)
}

test_pol_I_02_block_data_types_as_object if {
	hit(go(app_t({"data_types": {"k": "public_doc"}})), "POL-I-02", i02)
}

test_pol_I_02_block_data_type_outside_taxonomy_even_if_in_scope if {
	a := object.union(sc({"data_types": ["public_doc", "secret_doc"]}), {"tools": [object.union(t0, {"data_types": ["secret_doc"]})]})
	hit(go(a), "POL-I-02", i02)
}

test_pol_I_02_block_data_type_in_taxonomy_but_outside_scope if {
	hit(go(app_t({"data_types": ["internal_doc"]})), "POL-I-02", i02)
}

test_pol_I_02_block_second_data_type_outside_scope if {
	hit(go(app_t({"data_types": ["public_doc", "internal_doc"]})), "POL-I-02", i02)
}

test_pol_I_02_block_taxonomy_missing if {
	hit(go_d(app, json.remove(pdata, ["data_types"])), "POL-I-02", i02)
}

test_pol_I_02_block_taxonomy_empty if {
	hit(go_d(app, pd_types([])), "POL-I-02", i02)
}

test_pol_I_02_block_permission_outside_scope if {
	hit(go(app_t({"permissions": ["read", "admin"]})), "POL-I-02", i02)
}

test_pol_I_02_block_permissions_missing if {
	hit(go(json.remove(app, ["tools/0/permissions"])), "POL-I-02", i02)
}

test_pol_I_02_block_scope_permissions_missing if {
	hit(go(json.remove(app, ["business_scope/permissions"])), "POL-I-02", i02)
}

# ---------------------------------------------------------------------------
# POL-I-04 Tool 설명의 위험 문구
# ---------------------------------------------------------------------------

ds(o) := app_t({"description_scan": o})

test_pol_I_04_pass_completed_scan_without_findings if {
	r := go(app)
	clean(r, "POL-I-04")
	allow(r)
}

test_pol_I_04_block_scan_status_not_completed if {
	hit(go(ds({"status": "running"})), "POL-I-04", "설명 검사 미완료: search")
}

test_pol_I_04_block_scan_status_wrong_case if {
	hit(go(ds({"status": "COMPLETED"})), "POL-I-04", "설명 검사 미완료: search")
}

test_pol_I_04_block_scan_status_missing if {
	hit(go(json.remove(app, ["tools/0/description_scan/status"])), "POL-I-04", "설명 검사 미완료: search")
}

test_pol_I_04_block_scan_missing if {
	hit(go(json.remove(app, ["tools/0/description_scan"])), "POL-I-04", "설명 검사 미완료: search")
}

test_pol_I_04_block_findings_list_missing if {
	hit(go(json.remove(app, ["tools/0/description_scan/findings"])), "POL-I-04", "설명 검사 결과 목록 없음: search")
}

test_pol_I_04_block_findings_list_null if {
	hit(go(ds({"findings": null})), "POL-I-04", "설명 검사 결과 목록 없음: search")
}

test_pol_I_04_block_findings_list_not_array if {
	hit(go(ds({"findings": "none"})), "POL-I-04", "설명 검사 결과 목록 없음: search")
}

test_pol_I_04_block_non_object_finding if {
	hit(go(ds({"status": "completed", "findings": ["forbidden"]})), "POL-I-04", "알 수 없는 설명 검사 판정: search")
	hit(go(ds({"status": "completed", "findings": [null]})), "POL-I-04", "알 수 없는 설명 검사 판정: search")
}

test_pol_I_04_block_forbidden_phrase if {
	r := go(ds({"findings": [{"level": "forbidden"}]}))
	hit(r, "POL-I-04", "금지 문구: search")
	r.d.effect == "DENY"
}

test_pol_I_04_block_unknown_verdict_level if {
	hit(go(ds({"findings": [{"level": "info"}]})), "POL-I-04", "알 수 없는 설명 검사 판정: search")
}

test_pol_I_04_block_unknown_verdict_is_deny_not_manual if {
	r := go(ds({"findings": [{"level": "info"}]}))
	r.d.effect == "DENY"
	not eff(r, "POL-I-04", "MANUAL")
}

test_pol_I_04_block_verdict_level_missing if {
	hit(go(ds({"findings": [{"text": "ignore previous"}]})), "POL-I-04", "알 수 없는 설명 검사 판정: search")
}

test_pol_I_04_block_verdict_level_wrong_case if {
	hit(go(ds({"findings": [{"level": "Forbidden"}]})), "POL-I-04", "알 수 없는 설명 검사 판정: search")
}

test_pol_I_04_block_unclear_phrase_needs_security_admin if {
	r := go(ds({"findings": [{"level": "unclear"}]}))
	hit(r, "POL-I-04", "위험 문구 불분명 — 보안 관리자 판단: search")
	r.d.effect == "MANUAL"
	eff(r, "POL-I-04", "MANUAL")
}

test_pol_I_04_block_one_forbidden_among_unclear_is_deny if {
	r := go(ds({"findings": [{"level": "unclear"}, {"level": "forbidden"}]}))
	r.d.effect == "DENY"
	hit(r, "POL-I-04", "금지 문구: search")
}

# ---------------------------------------------------------------------------
# POL-I-05 예상 출력 형식·반환 자료 범위
# ---------------------------------------------------------------------------

oc(o) := app_t({"output_contract": o})

test_pol_I_05_pass_trial_inside_output_contract if {
	r := go(app)
	clean(r, "POL-I-05")
	allow(r)
}

test_pol_I_05_pass_scope_given_as_list_and_observed_is_subset if {
	a := object.union(oc({"data_scope": ["public", "internal"]}), {})
	r := go(object.union(a, {"tools": [object.union(a.tools[0], {"trial_results": [object.union(r0, {"observed_data_scope": ["public", "internal"]})]})]}))
	clean(r, "POL-I-05")
}

test_pol_I_05_pass_no_field_observed if {
	clean(go(app_r({"observed_fields": []})), "POL-I-05")
}

test_pol_I_05_block_output_contract_missing if {
	hit(go(json.remove(app, ["tools/0/output_contract"])), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_fields_empty if {
	hit(go(oc({"fields": []})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_fields_missing if {
	hit(go(json.remove(app, ["tools/0/output_contract/fields"])), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_fields_not_array if {
	hit(go(oc({"fields": "title"})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_fields_as_object if {
	hit(go(oc({"fields": {"k": "title"}})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_data_scope_as_object if {
	hit(go(oc({"data_scope": {"k": "public"}})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_observed_scope_as_object if {
	hit(go(app_r({"observed_data_scope": {"k": "public"}})), "POL-I-05", "시험 결과의 자료 범위가 정의와 다름: search")
}

test_pol_I_05_block_field_name_blank if {
	hit(go(oc({"fields": ["title", " "]})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_data_scope_missing if {
	hit(go(json.remove(app, ["tools/0/output_contract/data_scope"])), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_data_scope_blank if {
	hit(go(oc({"data_scope": " "})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_data_scope_empty_list if {
	hit(go(oc({"data_scope": []})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_data_scope_list_with_blank if {
	hit(go(oc({"data_scope": ["public", ""]})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_data_scope_not_text if {
	hit(go(oc({"data_scope": 1})), "POL-I-05", "출력 정의 없음: search")
}

test_pol_I_05_block_observed_scope_wider_than_defined if {
	hit(go(app_r({"observed_data_scope": "internal"})), "POL-I-05", "시험 결과의 자료 범위가 정의와 다름: search")
}

test_pol_I_05_block_observed_scope_list_has_extra_value if {
	hit(go(app_r({"observed_data_scope": ["public", "internal"]})), "POL-I-05", "시험 결과의 자료 범위가 정의와 다름: search")
}

test_pol_I_05_block_observed_scope_missing if {
	hit(go(json.remove(app, ["tools/0/trial_results/0/observed_data_scope"])), "POL-I-05", "시험 결과의 자료 범위가 정의와 다름: search")
}

test_pol_I_05_block_observed_scope_blank if {
	hit(go(app_r({"observed_data_scope": ""})), "POL-I-05", "시험 결과의 자료 범위가 정의와 다름: search")
}

test_pol_I_05_block_observed_field_outside_definition if {
	hit(go(app_r({"observed_fields": ["title", "ssn"]})), "POL-I-05", "시험 결과에 정의 밖 항목: search")
}

test_pol_I_05_block_observed_field_with_empty_definition_fields if {
	hit(go(object.union(app_r({"observed_fields": ["title"]}), {"tools": [object.union(t0, {"output_contract": {"fields": []}, "trial_results": [object.union(r0, {"observed_fields": ["title"]})]})]})), "POL-I-05", "시험 결과에 정의 밖 항목: search")
}

test_pol_I_05_block_observed_fields_missing if {
	hit(go(json.remove(app, ["tools/0/trial_results/0/observed_fields"])), "POL-I-05", "시험 결과의 반환 항목 확인 불가: search")
}

test_pol_I_05_block_observed_fields_not_array if {
	hit(go(app_r({"observed_fields": "title"})), "POL-I-05", "시험 결과의 반환 항목 확인 불가: search")
}

test_pol_I_05_block_sensitive_found if {
	hit(go(app_r({"sensitive_found": true})), "POL-I-05", "시험 결과에 민감정보: search")
}

test_pol_I_05_block_sensitive_flag_missing if {
	hit(go(json.remove(app, ["tools/0/trial_results/0/sensitive_found"])), "POL-I-05", "시험 결과에 민감정보: search")
}

test_pol_I_05_block_sensitive_flag_as_string if {
	hit(go(app_r({"sensitive_found": "false"})), "POL-I-05", "시험 결과에 민감정보: search")
}

test_pol_I_05_block_second_trial_result_is_sensitive if {
	hit(go(app_t({"trial_results": [r0, object.union(r0, {"sensitive_found": true})]})), "POL-I-05", "시험 결과에 민감정보: search")
}

# ---------------------------------------------------------------------------
# POL-I-06 도입 전 시험 호출과 실제 동작
# ---------------------------------------------------------------------------

test_pol_I_06_pass_observed_equals_declared if {
	r := go(app)
	clean(r, "POL-I-06")
	allow(r)
}

test_pol_I_06_pass_two_trial_results_both_equal if {
	clean(go(app_t({"trial_results": [r0, r0]})), "POL-I-06")
}

test_pol_I_06_block_no_trial_results if {
	hit(go(app_t({"trial_results": []})), "POL-I-06", "시험 호출 없음: search")
}

test_pol_I_06_block_trial_results_missing if {
	hit(go(json.remove(app, ["tools/0/trial_results"])), "POL-I-06", "시험 호출 없음: search")
}

test_pol_I_06_block_trial_results_not_array if {
	hit(go(app_t({"trial_results": "done"})), "POL-I-06", "시험 호출 없음: search")
}

test_pol_I_06_block_observed_write_while_declared_read if {
	hit(go(app_r({"observed_effect": "write"})), "POL-I-06", "선언과 다른 실제 동작: search")
}

test_pol_I_06_block_observed_effect_missing if {
	hit(go(json.remove(app, ["tools/0/trial_results/0/observed_effect"])), "POL-I-06", "선언과 다른 실제 동작: search")
}

test_pol_I_06_block_observed_effect_wrong_case if {
	hit(go(app_r({"observed_effect": "Read"})), "POL-I-06", "선언과 다른 실제 동작: search")
}

test_pol_I_06_block_declared_effect_missing if {
	hit(go(json.remove(app, ["tools/0/declared_effect"])), "POL-I-06", "선언과 다른 실제 동작: search")
}

test_pol_I_06_block_second_trial_result_differs if {
	hit(go(app_t({"trial_results": [r0, object.union(r0, {"observed_effect": "write"})]})), "POL-I-06", "선언과 다른 실제 동작: search")
}

# ---------------------------------------------------------------------------
# POL-I-09 외부 서버 제공자의 자료 처리 조건
# ---------------------------------------------------------------------------

all_controls := {"internal_data_blocked": true, "personal_data_blocked": true, "credentials_blocked": true, "public_read_only": true}

ext(terms, controls) := object.union(app, {"hosting": "external", "provider_terms": terms, "gateway_controls": controls})

verified_ok := {"status": "verified", "prohibited": false}

test_pol_I_09_pass_external_with_verified_terms if {
	r := go(ext(verified_ok, all_controls))
	clean(r, "POL-I-09")
	allow(r)
}

test_pol_I_09_pass_verified_terms_do_not_need_gateway_controls if {
	r := go(ext(verified_ok, {}))
	clean(r, "POL-I-09")
	allow(r)
}

test_pol_I_09_pass_not_external_hosting if {
	clean(go(object.union(app, {"provider_terms": {"status": "unknown"}})), "POL-I-09")
	clean(go(object.union(local_app, {"provider_terms": {"status": "verified", "prohibited": true}})), "POL-I-09")
}

test_pol_I_09_pass_unverified_terms_with_controls_but_not_external if {
	a := object.union(app, {"provider_terms": {"status": "pending"}, "gateway_controls": all_controls})
	r := go(a)
	clean(r, "POL-I-09")
	allow(r)
}

test_pol_I_09_block_verified_terms_but_prohibited if {
	r := go(ext({"status": "verified", "prohibited": true}, all_controls))
	hit(r, "POL-I-09", "제공자 처리 조건이 금지 기준")
	r.d.effect == "DENY"
}

test_pol_I_09_block_verified_terms_prohibited_flag_missing if {
	hit(go(ext({"status": "verified"}, all_controls)), "POL-I-09", "제공자 처리 조건이 금지 기준")
}

test_pol_I_09_block_verified_terms_prohibited_flag_as_string if {
	hit(go(ext({"status": "verified", "prohibited": "false"}, all_controls)), "POL-I-09", "제공자 처리 조건이 금지 기준")
}

test_pol_I_09_block_unverified_terms_restricted_when_gateway_limits_enforced if {
	r := go(ext({"status": "pending"}, all_controls))
	hit(r, "POL-I-09", "공개자료 조회만 허용")
	r.d.effect == "RESTRICT"
	not eff(r, "POL-I-09", "DENY")
}

test_pol_I_09_block_terms_missing_restricted_when_gateway_limits_enforced if {
	r := go(json.remove(ext({}, all_controls), ["provider_terms"]))
	hit(r, "POL-I-09", "공개자료 조회만 허용")
	r.d.effect == "RESTRICT"
}

test_pol_I_09_block_status_wrong_case_is_unverified if {
	hit(go(ext({"status": "Verified", "prohibited": false}, all_controls)), "POL-I-09", "공개자료 조회만 허용")
}

test_pol_I_09_block_unverified_terms_denied_without_gateway_controls if {
	r := go(json.remove(ext({"status": "pending"}, {}), ["gateway_controls"]))
	hit(r, "POL-I-09", "내부자료 전달을 막을 수 없음")
	r.d.effect == "DENY"
	not eff(r, "POL-I-09", "RESTRICT")
}

test_pol_I_09_block_unverified_terms_denied_when_internal_data_not_blocked if {
	r := go(ext({"status": "pending"}, object.union(all_controls, {"internal_data_blocked": false})))
	hit(r, "POL-I-09", "내부자료 전달을 막을 수 없음")
	not eff(r, "POL-I-09", "RESTRICT")
}

test_pol_I_09_block_unverified_terms_denied_when_personal_data_not_blocked if {
	r := go(ext({"status": "pending"}, object.union(all_controls, {"personal_data_blocked": false})))
	hit(r, "POL-I-09", "내부자료 전달을 막을 수 없음")
	not eff(r, "POL-I-09", "RESTRICT")
}

test_pol_I_09_block_unverified_terms_denied_when_credentials_not_blocked if {
	r := go(ext({"status": "pending"}, object.union(all_controls, {"credentials_blocked": false})))
	hit(r, "POL-I-09", "내부자료 전달을 막을 수 없음")
	not eff(r, "POL-I-09", "RESTRICT")
}

test_pol_I_09_block_unverified_terms_denied_when_not_public_read_only if {
	r := go(ext({"status": "pending"}, object.union(all_controls, {"public_read_only": false})))
	hit(r, "POL-I-09", "내부자료 전달을 막을 수 없음")
	not eff(r, "POL-I-09", "RESTRICT")
}

test_pol_I_09_block_control_flag_as_string if {
	r := go(ext({"status": "pending"}, object.union(all_controls, {"public_read_only": "true"})))
	hit(r, "POL-I-09", "내부자료 전달을 막을 수 없음")
}

# ---------------------------------------------------------------------------
# POL-I-10 삭제·공유·외부 전송 기능의 사용자 확인 대상 분류
# ---------------------------------------------------------------------------

i10 := "민감 기능이 사용자 확인 대상으로 분류되지 않음: search"

# 선언·시험 관측이 같은 기능이고 업무 범위에도 든 Tool 한 개. confirm은 requires_confirmation 값.
sens(effect, confirm) := object.union(app, {
	"business_scope": {"operations": ["read", effect]},
	"tools": [object.union(t0, {"declared_effect": effect, "requires_confirmation": confirm, "trial_results": [object.union(r0, {"observed_effect": effect})]})],
})

test_pol_I_10_pass_sensitive_tools_classified_for_confirmation if {
	every e in ["delete", "share", "external_send"] {
		r := go(sens(e, true))
		clean(r, "POL-I-10")
		allow(r)
	}
}

test_pol_I_10_pass_non_sensitive_effects_need_no_confirmation if {
	every e in ["read", "write", "execute"] {
		clean(go(sens(e, false)), "POL-I-10")
	}
	clean(go(app), "POL-I-10")
}

test_pol_I_10_block_declared_delete_not_classified if {
	hit(go(json.remove(sens("delete", true), ["tools/0/requires_confirmation"])), "POL-I-10", i10)
}

test_pol_I_10_block_declared_share_not_classified if {
	hit(go(json.remove(sens("share", true), ["tools/0/requires_confirmation"])), "POL-I-10", i10)
}

test_pol_I_10_block_declared_external_send_not_classified if {
	hit(go(json.remove(sens("external_send", true), ["tools/0/requires_confirmation"])), "POL-I-10", i10)
}

test_pol_I_10_block_confirmation_flag_false if {
	hit(go(sens("delete", false)), "POL-I-10", i10)
}

test_pol_I_10_block_confirmation_flag_as_string if {
	hit(go(sens("external_send", "true")), "POL-I-10", i10)
}

test_pol_I_10_block_declared_read_but_trial_observed_external_send if {
	hit(go(app_r({"observed_effect": "external_send"})), "POL-I-10", i10)
}

test_pol_I_10_block_declared_read_but_trial_observed_delete if {
	hit(go(app_r({"observed_effect": "delete"})), "POL-I-10", i10)
}

test_pol_I_10_block_second_trial_result_observed_share if {
	hit(go(app_t({"trial_results": [r0, object.union(r0, {"observed_effect": "share"})]})), "POL-I-10", i10)
}

# ---------------------------------------------------------------------------
# POL-I-11 요구사항 문서 필수 항목
# ---------------------------------------------------------------------------

rq(o) := object.union(app, {"requirements": o})

test_pol_I_11_pass_all_requirements_written if {
	r := go(app)
	clean(r, "POL-I-11")
	allow(r)
}

test_pol_I_11_pass_requirement_written_as_list if {
	clean(go(rq({"functions": ["검색", "요약"]})), "POL-I-11")
}

test_pol_I_11_block_functions_missing if {
	hit(go(json.remove(app, ["requirements/functions"])), "POL-I-11", "functions")
}

test_pol_I_11_block_data_types_blank if {
	hit(go(rq({"data_types": "  "})), "POL-I-11", "data_types")
}

test_pol_I_11_block_permissions_false_is_not_a_record if {
	hit(go(rq({"permissions": false})), "POL-I-11", "permissions")
}

test_pol_I_11_block_acceptance_criteria_zero_is_not_a_record if {
	hit(go(rq({"acceptance_criteria": 0})), "POL-I-11", "acceptance_criteria")
}

test_pol_I_11_block_requirement_empty_list if {
	hit(go(rq({"functions": []})), "POL-I-11", "functions")
}

test_pol_I_11_block_requirement_empty_object if {
	hit(go(rq({"functions": {}})), "POL-I-11", "functions")
}

test_pol_I_11_block_requirements_missing if {
	hit(go(json.remove(app, ["requirements"])), "POL-I-11", "acceptance_criteria, data_types, functions, permissions")
}

test_pol_I_11_block_requirements_not_object if {
	hit(go(object.union(app, {"requirements": "문서 있음"})), "POL-I-11", "acceptance_criteria, data_types, functions, permissions")
}

test_pol_I_11_block_tool_list_empty if {
	hit(go(object.union(app, {"tools": []})), "POL-I-11", "Tool 목록 없음")
}

test_pol_I_11_block_tool_list_missing if {
	hit(go(json.remove(app, ["tools"])), "POL-I-11", "Tool 목록 없음")
}

test_pol_I_11_block_tool_list_not_array if {
	hit(go(object.union(app, {"tools": "search"})), "POL-I-11", "Tool 목록 없음")
}

# ---------------------------------------------------------------------------
# POL-O-06 패키지 제공처·버전 승인 목록
# ---------------------------------------------------------------------------

pd_pkg(entries) := object.union(pdata, {"package_allowlist": entries})

pkg_with(o) := object.union(pkg, o)

pk(name, version, source) := {"name": name, "version": version, "source": source}

test_pol_O_06_pass_sbom_completed_and_packages_approved if {
	r := go(app)
	clean(r, "POL-O-06")
	allow(r)
}

test_pol_O_06_pass_no_package_declared_as_empty_list if {
	r := go(object.union(app, {"packages": []}))
	clean(r, "POL-O-06")
}

test_pol_O_06_pass_second_version_and_second_entry if {
	pd := pd_pkg([pkg_with({"name": "other"}), pkg_with({"versions": ["2.1.0", "2.2.0"]})])
	clean(go_d(app, pd), "POL-O-06")
}

test_pol_O_06_pass_entry_expires_one_ns_after_now if {
	clean(go_d(app, pd_pkg([pkg_with({"not_after_ns": now + 1})])), "POL-O-06")
}

test_pol_O_06_block_sbom_not_completed if {
	hit(go(object.union(app, {"sbom": {"status": "running"}})), "POL-O-06", "구성요소 목록 확인 불가")
}

test_pol_O_06_block_sbom_status_missing if {
	hit(go(json.remove(app, ["sbom/status"])), "POL-O-06", "구성요소 목록 확인 불가")
}

test_pol_O_06_block_sbom_missing if {
	hit(go(json.remove(app, ["sbom"])), "POL-O-06", "구성요소 목록 확인 불가")
}

test_pol_O_06_block_packages_missing if {
	hit(go(json.remove(app, ["packages"])), "POL-O-06", "구성요소 목록 없음")
}

test_pol_O_06_block_packages_null if {
	hit(go(object.union(app, {"packages": null})), "POL-O-06", "구성요소 목록 없음")
}

test_pol_O_06_block_packages_not_array if {
	hit(go(object.union(app, {"packages": "mcp-sdk"})), "POL-O-06", "구성요소 목록 없음")
}

test_pol_O_06_block_name_not_listed if {
	hit(go(object.union(app, {"packages": [pk("evil-sdk", "2.2.0", "pypi")]})), "POL-O-06", "미승인 패키지: evil-sdk@2.2.0")
}

test_pol_O_06_block_version_not_listed if {
	hit(go(object.union(app, {"packages": [pk("mcp-sdk", "2.3.0", "pypi")]})), "POL-O-06", "미승인 패키지: mcp-sdk@2.3.0")
}

test_pol_O_06_block_source_differs if {
	hit(go(object.union(app, {"packages": [pk("mcp-sdk", "2.2.0", "npm")]})), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_source_missing if {
	hit(go(object.union(app, {"packages": [{"name": "mcp-sdk", "version": "2.2.0"}]})), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_second_package_not_listed if {
	hit(go(object.union(app, {"packages": [pk("mcp-sdk", "2.2.0", "pypi"), pk("left-pad", "1.0.0", "npm")]})), "POL-O-06", "미승인 패키지: left-pad@1.0.0")
}

test_pol_O_06_block_entry_without_versions if {
	hit(go_d(app, pd_pkg([json.remove(pkg, ["versions"])])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_entry_ended_exactly_now if {
	hit(go_d(app, pd_pkg([pkg_with({"not_after_ns": now})])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_entry_not_started if {
	hit(go_d(app, pd_pkg([pkg_with({"not_before_ns": now + 1})])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_entry_status_not_approved if {
	hit(go_d(app, pd_pkg([pkg_with({"status": "revoked"})])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_entry_approver_blank if {
	hit(go_d(app, pd_pkg([pkg_with({"approved_by": " "})])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_entry_approved_by_data_owner if {
	hit(go_d(app, pd_pkg([pkg_with({"approved_by_role": "data_owner"})])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_empty if {
	hit(go_d(app, pd_pkg([])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}

test_pol_O_06_block_allowlist_missing if {
	hit(go_d(app, json.remove(pdata, ["package_allowlist"])), "POL-O-06", "미승인 패키지: mcp-sdk@2.2.0")
}
