package mcp.pol.matrix_evidence_test

import data.mcp.pol.evidence
import data.mcp.pol.evidence_test
import rego.v1

# 증거형 정책: 정상 관측(evidence_test.cases[id].valid)에서 조건을 하나씩만 깨뜨려 그 정책만 거부되는지 본다.

verdict(id, observation) := result if {
	result := evidence.decision with input as {"policy_id": id, "facts": {"trusted": true, "now_ns": 100}, "observation": observation}
}

allow(id, change) if verdict(id, object.union(evidence_test.cases[id].valid, change)).effect == "ALLOW"

allow_only(id, observation) if verdict(id, observation).effect == "ALLOW"

deny(id, change) if deny_only(id, object.union(evidence_test.cases[id].valid, change))

deny_only(id, observation) if {
	result := verdict(id, observation)
	result.effect == "DENY"
	result.policy_ids == [id]
}

# POL-R-06 하위 서비스 자격
test_pol_R_06_pass_distinct_credentials if allow("POL-R-06", {})

test_pol_R_06_block_blank_destination if deny("POL-R-06", {"destination_id": "", "outbound_audience": ""})

test_pol_R_06_block_audience_mismatch if deny("POL-R-06", {"outbound_audience": "service-c"})

test_pol_R_06_block_blank_inbound_credential if deny("POL-R-06", {"inbound_credential_id": ""})

test_pol_R_06_block_blank_outbound_credential if deny("POL-R-06", {"outbound_credential_id": ""})

test_pol_R_06_block_same_credential_forwarded if deny("POL-R-06", {"outbound_credential_id": "fp-a"})

# POL-R-07 연결 상대 신원
test_pol_R_07_pass_verified_peer if allow("POL-R-07", {})

test_pol_R_07_block_blank_peer if deny("POL-R-07", {"expected_peer": "", "observed_peer": ""})

test_pol_R_07_block_peer_mismatch if deny("POL-R-07", {"observed_peer": "server-b"})

test_pol_R_07_block_unverified_peer if deny("POL-R-07", {"peer_verified": false})

# POL-R-09 인증 결과 수신처
test_pol_R_09_pass_listed_redirect if allow("POL-R-09", {})

test_pol_R_09_block_blank_redirect if deny("POL-R-09", {"redirect_uri": "", "approved_redirect_uris": [""]})

test_pol_R_09_block_approved_list_not_array if deny("POL-R-09", {"approved_redirect_uris": {"a": "https://client.example/callback"}})

test_pol_R_09_block_unlisted_redirect if deny("POL-R-09", {"redirect_uri": "https://other.example/callback"})

# POL-R-10 인증 결과의 사용자·세션·요청
test_pol_R_10_pass_matching_result if allow("POL-R-10", {})

test_pol_R_10_block_blank_user if deny("POL-R-10", {"expected_user": "", "result_user": ""})

test_pol_R_10_block_user_mismatch if deny("POL-R-10", {"result_user": "user-b"})

test_pol_R_10_block_blank_session if deny("POL-R-10", {"expected_session": "", "result_session": ""})

test_pol_R_10_block_session_mismatch if deny("POL-R-10", {"result_session": "session-b"})

test_pol_R_10_block_blank_request if deny("POL-R-10", {"expected_request_id": "", "result_request_id": ""})

test_pol_R_10_block_request_mismatch if deny("POL-R-10", {"result_request_id": "request-b"})

test_pol_R_10_block_reused_result if deny("POL-R-10", {"result_already_used": true})

# POL-R-16 암호화 전송
test_pol_R_16_pass_https_encrypted if allow("POL-R-16", {})

test_pol_R_16_block_plain_http if deny("POL-R-16", {"transport": "http"})

test_pol_R_16_block_unencrypted if deny("POL-R-16", {"encrypted": false})

# POL-R-17 서버 인증서
test_pol_R_17_pass_valid_certificate if allow("POL-R-17", {})

test_pol_R_17_block_blank_hostname if deny("POL-R-17", {"expected_hostname": "", "verified_hostname": ""})

test_pol_R_17_block_hostname_mismatch if deny("POL-R-17", {"verified_hostname": "other.example"})

test_pol_R_17_block_invalid_chain if deny("POL-R-17", {"certificate_chain_valid": false})

# POL-R-19 브라우저 Origin
test_pol_R_19_pass_listed_browser_origin if allow("POL-R-19", {})

test_pol_R_19_pass_verified_non_browser if allow_only("POL-R-19", {"client_type": "non_browser", "client_verified": true})

test_pol_R_19_block_blank_origin if deny("POL-R-19", {"origin": "", "approved_origins": [""]})

test_pol_R_19_block_origin_list_not_array if deny("POL-R-19", {"approved_origins": {"a": "https://app.example"}})

test_pol_R_19_block_unlisted_origin if deny("POL-R-19", {"origin": "https://other.example"})

test_pol_R_19_block_unknown_client_type if deny("POL-R-19", {"client_type": "desktop"})

test_pol_R_19_block_unknown_client_without_origin if deny_only("POL-R-19", {"client_type": "desktop", "client_verified": true})

test_pol_R_19_block_unverified_non_browser if deny_only("POL-R-19", {"client_type": "non_browser", "client_verified": false})

test_pol_R_19_block_non_browser_with_origin if deny_only("POL-R-19", {"client_type": "non_browser", "client_verified": true, "origin": "https://app.example"})

# POL-E-06 승인 게이트웨이 경유
test_pol_E_06_pass_approved_gateway if allow("POL-E-06", {})

test_pol_E_06_block_blank_gateway if deny("POL-E-06", {"approved_gateway_id": "", "observed_gateway_id": ""})

test_pol_E_06_block_other_gateway if deny("POL-E-06", {"observed_gateway_id": "other"})

test_pol_E_06_block_path_unverified if deny("POL-E-06", {"gateway_path_verified": false})

# POL-E-12 컨텍스트의 사용자·업무
test_pol_E_12_pass_same_user_and_work if allow("POL-E-12", {})

test_pol_E_12_block_blank_user if deny("POL-E-12", {"user_id": "", "context_items": [{"user_id": "", "work_id": "work-a"}]})

test_pol_E_12_block_blank_work if deny("POL-E-12", {"work_id": "", "context_items": [{"user_id": "user-a", "work_id": ""}]})

test_pol_E_12_block_items_not_array if deny("POL-E-12", {"context_items": {"a": {"user_id": "user-a", "work_id": "work-a"}}})

test_pol_E_12_block_other_user_item if deny("POL-E-12", {"context_items": [{"user_id": "user-b", "work_id": "work-a"}]})

test_pol_E_12_block_other_work_item if deny("POL-E-12", {"context_items": [{"user_id": "user-a", "work_id": "work-b"}]})

# POL-E-22 중복 실행 방지 예약
test_pol_E_22_pass_acquired_reservation if allow("POL-E-22", {})

test_pol_E_22_block_blank_request if deny("POL-E-22", {"request_id": "", "reserved_request_id": ""})

test_pol_E_22_block_other_reservation if deny("POL-E-22", {"reserved_request_id": "request-b"})

test_pol_E_22_block_used_reservation if deny("POL-E-22", {"reservation_status": "already_used"})

# POL-E-24 대기·실행 시간 한도
test_pol_E_24_pass_at_limits if allow("POL-E-24", {})

test_pol_E_24_block_negative_queue_time if deny("POL-E-24", {"queue_elapsed_ms": -1})

test_pol_E_24_block_negative_run_time if deny("POL-E-24", {"run_elapsed_ms": -1})

test_pol_E_24_block_fractional_queue_limit if deny("POL-E-24", {"max_queue_ms": 100.5})

test_pol_E_24_block_fractional_run_limit if deny("POL-E-24", {"max_run_ms": 500.5})

test_pol_E_24_block_zero_queue_limit if deny("POL-E-24", {"max_queue_ms": 0, "queue_elapsed_ms": 0})

test_pol_E_24_block_zero_run_limit if deny("POL-E-24", {"max_run_ms": 0, "run_elapsed_ms": 0})

test_pol_E_24_block_queue_over_limit if deny("POL-E-24", {"queue_elapsed_ms": 101})

test_pol_E_24_block_run_over_limit if deny("POL-E-24", {"run_elapsed_ms": 501})

# POL-E-26 감사 기록 무결성
test_pol_E_26_pass_protected_audit if allow("POL-E-26", {})

test_pol_E_26_block_not_append_only if deny("POL-E-26", {"append_only": false})

test_pol_E_26_block_mutation_not_blocked if deny("POL-E-26", {"unauthorized_mutation_blocked": false})

test_pol_E_26_block_integrity_unverified if deny("POL-E-26", {"integrity_verified": false})

# POL-E-27 거부·실패 감사 기록
test_pol_E_27_pass_recorded_denial if allow("POL-E-27", {})

test_pol_E_27_pass_allowed_call_out_of_scope if allow_only("POL-E-27", {"outcome": "allowed"})

test_pol_E_27_block_blank_call if deny("POL-E-27", {"call_id": "", "recorded_call_id": ""})

test_pol_E_27_block_other_call_recorded if deny("POL-E-27", {"recorded_call_id": "call-b"})

test_pol_E_27_block_unknown_outcome if deny("POL-E-27", {"outcome": "timeout", "recorded_outcome": "timeout"})

test_pol_E_27_block_outcome_mismatch if deny("POL-E-27", {"recorded_outcome": "failed"})

test_pol_E_27_block_blank_reason if deny("POL-E-27", {"recorded_reason": ""})

test_pol_E_27_block_unprotected_storage if deny("POL-E-27", {"persisted_to": "unprotected_buffer"})

# POL-E-28 로그 금지 항목
test_pol_E_28_pass_clean_log if allow("POL-E-28", {})

test_pol_E_28_block_scan_incomplete if deny("POL-E-28", {"scan_complete": false})

test_pol_E_28_block_forbidden_field if deny("POL-E-28", {"forbidden_fields": ["token"]})

# POL-E-29 표준 오류 응답
test_pol_E_29_pass_standard_clean_error if allow("POL-E-29", {})

test_pol_E_29_block_nonstandard_error if deny("POL-E-29", {"standard_error": false})

test_pol_E_29_block_scan_incomplete if deny("POL-E-29", {"scan_complete": false})

test_pol_E_29_block_forbidden_field if deny("POL-E-29", {"forbidden_fields": ["token"]})

# POL-O-16 설정 변경 후 감사 기록 시험
test_pol_O_16_pass_all_outcomes_recorded if allow("POL-O-16", {})

test_pol_O_16_block_records_not_array if deny("POL-O-16", {"records": {
	"a": {"outcome": "allowed", "call_id": "call-1"},
	"b": {"outcome": "denied", "call_id": "call-2"},
	"c": {"outcome": "failed", "call_id": "call-3"},
}})

test_pol_O_16_block_failed_record_missing if deny("POL-O-16", {"records": [{"outcome": "allowed", "call_id": "call-1"}, {"outcome": "denied", "call_id": "call-2"}]})

test_pol_O_16_block_wrong_call_id if deny("POL-O-16", {"records": [{"outcome": "allowed", "call_id": "call-1"}, {"outcome": "denied", "call_id": "call-2"}, {"outcome": "failed", "call_id": "unrelated"}]})

test_pol_O_16_block_outcome_mismatch if deny("POL-O-16", {"records": [{"outcome": "allowed", "call_id": "call-1"}, {"outcome": "denied", "call_id": "call-2"}, {"outcome": "denied", "call_id": "call-3"}]})

test_pol_O_16_block_blank_expected_id if deny("POL-O-16", {
	"expected_call_ids": {"allowed": "call-1", "denied": "call-2", "failed": ""},
	"records": [{"outcome": "allowed", "call_id": "call-1"}, {"outcome": "denied", "call_id": "call-2"}, {"outcome": "failed", "call_id": ""}],
})

# POL-O-17 경보 시험
test_pol_O_17_pass_both_alerts_recorded if allow("POL-O-17", {})

test_pol_O_17_block_alerts_not_array if deny("POL-O-17", {"alerts": {
	"a": {"scenario": "new_tool", "event_id": "event-a"},
	"b": {"scenario": "abnormal_call_increase", "event_id": "event-b"},
}})

test_pol_O_17_block_call_increase_alert_missing if deny("POL-O-17", {"alerts": [{"scenario": "new_tool", "event_id": "event-a"}]})

test_pol_O_17_block_wrong_event if deny("POL-O-17", {"alerts": [{"scenario": "new_tool", "event_id": "event-a"}, {"scenario": "abnormal_call_increase", "event_id": "event-x"}]})

test_pol_O_17_block_scenario_mismatch if deny("POL-O-17", {"alerts": [{"scenario": "new_tool", "event_id": "event-a"}, {"scenario": "new_tool", "event_id": "event-b"}]})

test_pol_O_17_block_blank_expected_id if deny("POL-O-17", {
	"expected_event_ids": {"new_tool": "", "abnormal_call_increase": "event-b"},
	"alerts": [{"scenario": "new_tool", "event_id": ""}, {"scenario": "abnormal_call_increase", "event_id": "event-b"}],
})

# POL-O-18 조치 책임자 전달
test_pol_O_18_pass_full_delivery if allow("POL-O-18", {})

test_pol_O_18_block_blank_responder if deny("POL-O-18", {"responder_id": "", "delivered_to": ""})

test_pol_O_18_block_other_recipient if deny("POL-O-18", {"delivered_to": "someone-else"})

test_pol_O_18_block_unconfirmed_delivery if deny("POL-O-18", {"delivery_confirmed": false})

test_pol_O_18_block_recovery_section_missing if deny("POL-O-18", {"delivered_sections": ["risk", "stop", "investigate"]})

# POL-D-02 폐기 서버 접속 정보
test_pol_D_02_pass_server_removed if allow("POL-D-02", {})

test_pol_D_02_block_blank_server if deny("POL-D-02", {"server_id": ""})

test_pol_D_02_block_configured_not_array if deny("POL-D-02", {"configured_server_ids": {"a": "server-b"}})

test_pol_D_02_block_configured_blank_item if deny("POL-D-02", {"configured_server_ids": [""]})

test_pol_D_02_block_autoconnect_not_array if deny("POL-D-02", {"autoconnect_server_ids": {}})

test_pol_D_02_block_still_configured if deny("POL-D-02", {"configured_server_ids": ["server-a"]})

test_pol_D_02_block_still_autoconnect if deny("POL-D-02", {"autoconnect_server_ids": ["server-a"]})

# POL-D-03 토큰·API 키 무효화
test_pol_D_03_pass_all_revoked if allow("POL-D-03", {})

test_pol_D_03_block_inventory_incomplete if deny("POL-D-03", {"inventory_complete": false})

test_pol_D_03_block_partial_revocation if deny("POL-D-03", {"confirmed_revoked_ids": ["credential-a"]})

test_pol_D_03_block_blank_target if deny("POL-D-03", {"target_credential_ids": [""], "confirmed_revoked_ids": [""]})

test_pol_D_03_block_blank_revoked_item if deny("POL-D-03", {"confirmed_revoked_ids": ["credential-a", "credential-b", ""]})

# POL-D-04 서버 종료·자동 시작 해제
test_pol_D_04_pass_stopped_and_disabled if allow("POL-D-04", {})

test_pol_D_04_block_process_running if deny("POL-D-04", {"process_running": true})

test_pol_D_04_block_autostart_enabled if deny("POL-D-04", {"autostart_enabled": true})

# POL-D-05 계정·공유 권한 회수
test_pol_D_05_pass_all_grants_revoked if allow("POL-D-05", {})

test_pol_D_05_block_inventory_incomplete if deny("POL-D-05", {"inventory_complete": false})

test_pol_D_05_block_account_grant_remaining if deny("POL-D-05", {"revoked_account_grant_ids": []})

test_pol_D_05_block_share_grant_remaining if deny("POL-D-05", {"revoked_share_grant_ids": []})

# POL-D-06 방화벽 규칙·프록시 경로 제거
test_pol_D_06_pass_all_routes_removed if allow("POL-D-06", {})

test_pol_D_06_block_inventory_incomplete if deny("POL-D-06", {"inventory_complete": false})

test_pol_D_06_block_firewall_rule_remaining if deny("POL-D-06", {"removed_firewall_rule_ids": []})

test_pol_D_06_block_proxy_route_remaining if deny("POL-D-06", {"removed_proxy_route_ids": []})

# POL-D-08 폐기 감사 기록 보존
test_pol_D_08_pass_retained_until_required if allow("POL-D-08", {})

test_pol_D_08_block_fractional_required_time if deny("POL-D-08", {"required_until_ns": 999.5})

test_pol_D_08_block_fractional_retain_time if deny("POL-D-08", {"retain_until_ns": 1000.5})

test_pol_D_08_block_zero_required_time if deny("POL-D-08", {"required_until_ns": 0, "retain_until_ns": 0})

test_pol_D_08_block_short_retention if deny("POL-D-08", {"retain_until_ns": 999})

test_pol_D_08_block_unprotected_storage if deny("POL-D-08", {"protected_storage": false})

test_pol_D_08_block_pre_termination_records_missing if deny("POL-D-08", {"pre_termination_records_covered": false})

test_pol_D_08_block_post_termination_records_missing if deny("POL-D-08", {"post_termination_records_covered": false})
