"""Read-only organization policy definitions, kept separate from runtime enforcement evidence."""
import json
import re
from pathlib import Path

EXCEPTION_APPROVERS = ("none", "security_admin", "data_owner")


def behaviors() -> dict:
    """Display-only classification of the 90 policies; it never alters the OPA bundle or its hash."""
    try:
        result = json.loads(Path(__file__).with_name("policy_behaviors.json").read_text(encoding="utf-8"))
        if result["schema"] != 1 or not isinstance(result["policies"], dict) or not isinstance(result["behaviors"], list):
            raise ValueError("Invalid policy behavior definitions")
        return result
    except (OSError, ValueError, KeyError, TypeError):
        return {"behaviors": [], "tunables": [], "policies": {}}


# Runtime rules the team catalogue does not list under any policy, mapped to the policy each one carries out.
RULE_BASIS = {
    "P-SUSPEND-002": ["POL-O-19"],
    "P-X-APPROVAL-001": ["POL-I-10", "POL-E-20"], "P-X-RESTRICT-001": ["POL-E-07", "POL-E-08"], "P-IMPORTANT-ALERT-001": ["POL-E-17"],
    "P-CONTROL-INPUT-001": ["POL-E-02"], "P-CONTROL-DEFAULT-001": ["POL-E-01"], "P-CONTROL-LEDGER-001": ["POL-E-02"],
    "P-INPUT-001": ["POL-E-03"], "P-MONITOR-001": ["POL-E-25"], "MCP-UPSTREAM-001": ["POL-E-27", "POL-E-24"],
    "P-UNTRUSTED-CONTENT-002": ["POL-E-04"], "P-X-ALERT-001": ["POL-E-08"], "P-CHAIN-001": ["POL-E-11"],
    "P-DATA-INSPECTION-001": ["POL-E-05"], "MCP-REGISTRY-003": ["POL-R-15", "POL-E-01"], "PAC-02": ["POL-O-09"],
    "PAC-05": ["POL-E-01"], "PAC-05-DELEGATION-UNSUPPORTED": ["POL-E-01"], "PAC-07": ["POL-R-11"], "PAC-14": ["POL-O-19", "POL-D-01"],
    "INPUT_CONTRACT": ["POL-E-02"], "POLICY_BUNDLE": ["POL-E-02"], "ENDPOINT-MANAGED-001": ["POL-E-06"],
}
# Recorded decisions and actions (approval_events kinds) and the policy each one carries out.
EVENT_BASIS = {
    "endpoint-registration-allowed": ["POL-R-18", "POL-E-06"],
    "policy-editor-save": ["POL-E-26"], "policy-editor-apply": ["POL-E-26", "POL-R-03"],
    "policy-editor-rollback": ["POL-E-26", "POL-O-10"], "policy-editor-restore": ["POL-E-26", "POL-O-10"],
    "user-consent": ["POL-R-21", "POL-R-22"], "self-confirm": ["POL-E-20", "POL-E-21"], "self-confirm-use": ["POL-E-20", "POL-E-21"],
    "self-confirm-mismatch": ["POL-E-21"], "intake-approve": ["POL-I-01", "POL-I-03", "POL-R-03"],
    "intake-one-click": ["POL-I-01", "POL-I-03", "POL-R-03"], "intake-cosign": ["POL-I-01", "POL-R-03"],
    "intake-tool-blocks": ["POL-R-03", "POL-O-19"],
    "intake-source-approve": ["POL-I-01", "POL-O-06", "POL-R-03"], "intake-source-publish": ["POL-O-06"],
    "contract-review": ["POL-I-04", "POL-R-03"], "risk-accept": ["POL-O-08", "POL-R-02"], "risk-lapse": ["POL-R-02", "POL-O-08"],
    "intake-reject": ["POL-I-01"], "intake-hold": ["POL-I-01", "POL-O-07"], "provenance-mismatch": ["POL-I-01", "POL-O-06"],
    "server-register": ["POL-R-01", "POL-R-03", "POL-R-04"], "server-deregister": ["POL-D-01"],
    "tool-scope-review": ["POL-I-02", "POL-I-03"], "tool-approve": ["POL-I-02", "POL-I-03", "POL-I-10"],
    "tool-block": ["POL-O-19"], "tool-unblock": ["POL-O-19"], "tool-confirm-on": ["POL-I-10", "POL-E-20"], "tool-confirm-off": ["POL-I-10", "POL-E-20"],
    "tool-window-volume": ["POL-E-17"], "residency-review": ["POL-I-09"], "risk-input": ["POL-I-02", "POL-I-11"],
    "intake-preapproval": ["POL-I-01", "POL-R-02"], "provisional-settings": ["POL-I-01", "POL-R-02"],
    "tool-sunset": ["POL-O-14"], "tool-sunset-extension": ["POL-O-14"], "tool-sunset-review": ["POL-O-14"], "tool-sunset-check": ["POL-O-14"],
    "policy-exception": ["POL-R-02", "POL-R-03"], "tool-approval-extension": ["POL-R-02"], "server-extend": ["POL-R-02", "POL-R-03"],
    "revision-candidate": ["POL-O-07", "POL-O-09"],
    "revision-reject": ["POL-O-09"], "revision-rollback": ["POL-O-10"], "revision-watch": ["POL-O-07"],
    "auto-suspend-count-failed": ["POL-O-19"], "automatic-suspension": ["POL-O-19", "POL-E-17"], "automatic-suspension-resume": ["POL-O-19"],
    "alert-ack": ["POL-O-18"], "baseline-adopted": ["POL-O-09"], "baseline-reapprove": ["POL-O-09"], "contract-reapprove": ["POL-O-01", "POL-O-09"],
    "revision-adopt": ["POL-O-01", "POL-O-13", "POL-O-15"], "mcp-source-download": ["POL-R-20", "POL-O-06"], "local-source-download": ["POL-R-20", "POL-O-06"],
    "runtime-start": ["POL-I-08", "POL-R-20"], "runtime-stop": ["POL-O-19"], "runtime-built": ["POL-R-20"], "runtime-active": ["POL-I-08"],
    "runtime-rollback": ["POL-O-10"], "runtime-rollback-queued": ["POL-O-10"], "runtime-rollback-refused": ["POL-O-10"],
    "runtime-rollback-request-refused": ["POL-O-10"], "runtime-failed": ["POL-E-27"], "runtime-stopped": ["POL-O-19"],
    "runtime-egress": ["POL-E-07", "POL-E-14"], "runtime-image-scan": ["POL-O-07"], "solo-mode": ["POL-R-03"],
    "ledger-retention": ["POL-D-08", "POL-E-25"], "audit-annotate": ["POL-E-26"], "addon-result": ["POL-E-25"], "litellm-sync": ["POL-E-25"],
    "user-server-suspend": ["POL-O-19"], "user-server-resume": ["POL-O-19"],
    "org-server-suspend": ["POL-O-19"], "org-server-resume": ["POL-O-19"],
    "org-unit-create": ["POL-R-15"], "org-unit-rename": ["POL-R-15"], "org-unit-retire": ["POL-R-15"], "account-org": ["POL-R-15", "POL-E-01"], "account-restore": ["POL-R-15"], "account-status": ["POL-R-15"],
    "server-audience": ["POL-R-15", "POL-E-01"], "account-kit-mode": ["POL-E-06"],
    "upstream-credential-connect": ["POL-R-13", "POL-R-14"], "upstream-credential-disconnect": ["POL-R-13", "POL-D-03"],
    "call-request": ["POL-I-10", "POL-E-20"], "call-explanation-view": ["POL-E-20"], "call-approve": ["POL-E-20", "POL-E-21"],
    "call-reject": ["POL-E-20"], "call-revoke": ["POL-E-21"], "incident-created": ["POL-O-18"], "incident-supplement": ["POL-O-18"],
    "incident-report": ["POL-O-18"], "disposal-reconciled": ["POL-D-09"], "disposal-integrity-failure": ["POL-D-09"],
    "tunable-change": ["POL-E-16", "POL-E-17", "POL-E-23"], "tunable-reset": ["POL-E-16", "POL-E-17", "POL-E-23"],
}


def rule_basis() -> dict[str, list[str]]:
    """Every runtime rule id -> the team policies it carries out (catalogue first, then RULE_BASIS)."""
    out: dict[str, list[str]] = {}
    for policy in catalog().get("policies") or []:
        for rule in policy.get("runtime_rule_ids") or []:
            out.setdefault(rule, []).append(policy["id"])
    for rule, ids in RULE_BASIS.items():
        out.setdefault(rule, ids)
    return out


def features() -> list[dict]:
    """The feature ledger: which product feature satisfies which policy, and how. Display only."""
    try:
        result = json.loads(Path(__file__).with_name("policy_features.json").read_text(encoding="utf-8"))
        if result["schema"] != 1 or not isinstance(result["features"], list):
            raise ValueError("Invalid feature ledger")
        return result["features"]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def catalog() -> dict:
    try:
        result = json.loads(Path(__file__).with_name("organization_policies.json").read_text(encoding="utf-8"))
        policies = result["policies"]
        if result["schema"] != 1 or not isinstance(policies, list):
            raise ValueError("Invalid organization policy catalog")
        seen = set()
        for policy in policies:
            if not isinstance(policy, dict) or not re.fullmatch(r"POL-[A-Z]-\d{2}", str(policy.get("id", ""))):
                raise ValueError("Invalid policy identifier")
            if policy["id"] in seen or any(not isinstance(policy.get(key), str) for key in ("name", "stage", "content")):
                raise ValueError("Invalid policy definition")
            seen.add(policy["id"])
        extra = behaviors()
        policies = [{**policy, **(extra["policies"].get(policy["id"]) or {})} for policy in policies]
        return {"source_state": "available", "policies": policies, "summary": result.get("summary") or {},
                "behaviors": extra["behaviors"]}
    except (OSError, ValueError, KeyError, TypeError):
        return {"source_state": "unavailable", "policies": []}


def _override_items(rows: list[tuple[str, str, str]], limit: int = 50) -> dict:
    from . import registry

    return {"count": len(rows), "items": [{"server_id": s, "server_name": (registry.server(s) or {}).get("display_name") or s,
                                           "tool": t, "value": v} for s, t, v in rows[:limit]]}


def _scope_label(review: dict, blocked: bool) -> str:
    parts = [("차단", blocked), ("본인 확인", review.get("confirm")), ("가림", review.get("mask")), ("직원 동의", review.get("consent")),
             ("전송 목적지 지정", review.get("destinations")), ("입력 항목 제한", review.get("inputs") is not None),
             ("전송 등급 낮춤", review.get("grade", "public") != "public")]
    return " · ".join(name for name, on in parts if on)


async def tunables() -> list[dict]:
    """Values the running gateway applies now, with the tool-level values that replace them."""
    from . import (
        alert_delivery,
        consent,
        core,
        registry,
        self_confirm,
        volume,
    )

    window, window_default = [], f"{volume.DEFAULT_LIMIT}건 / {volume.DEFAULT_MINUTES}분"
    scope, audience = [], []
    for server_id, spec in sorted(registry.servers().items()):
        reviews = spec.get("tool_reviews") or {}
        blocked = set(spec.get("blocked_tools") or [])
        for tool in sorted(set(reviews) | blocked):
            review = reviews.get(tool) or {}
            if review.get("window_document_limit") or review.get("window_minutes"):
                limit, minutes = volume.terms(review)
                window.append((server_id, tool, f"{limit}건 / {minutes}분"))
            label = _scope_label(review, tool in blocked)
            if label:
                scope.append((server_id, tool, label))
        principals = registry.allowed_principals(server_id)
        if principals is not None and registry.ALL_PRINCIPALS not in principals and spec.get("intake_id"):
            departments = spec.get("allowed_departments") or []
            audience.append((server_id, "", f"조직 {', '.join(departments)}" if departments
                             else "신청자 또는 지정 직원" if principals else "지정 직원 없음"))
    try:
        mode = await core.enforcement_mode()
    except Exception:  # noqa: BLE001 - report unavailable enforcement state
        mode = None
    windows = " · ".join("1회" if w == 0 else f"{w}분" for w in core.APPROVAL_WINDOWS)
    current = {
        "call_limit": f"{core.RATE_LIMIT_CALLS}회 / {core.RATE_LIMIT_WINDOW_SECONDS}초",
        "concurrency_limit": f"{core.CONCURRENCY_LIMIT}건",
        "window_documents": window_default,
        "result_limit": f"{core.MAX_RESULT_ITEMS}건 · {core.MAX_RESULT_BYTES}바이트",
        "important_burst": f"{core.IMPORTANT_BURST_LIMIT}회 / {core.IMPORTANT_BURST_MINUTES}분",
        "block_streak": f"{core.BLOCK_STREAK_LIMIT}회 / {core.BLOCK_STREAK_MINUTES}분",
        "auto_suspend": f"{core.AUTO_SUSPEND_THRESHOLD}회 / {core.AUTO_SUSPEND_WINDOW_SECONDS}초 · {core.AUTO_SUSPEND_DURATION_SECONDS}초 중지",
        "approval_window": windows,
        "self_confirm": f"요청 {self_confirm.REQUEST_MINUTES}분 · 확인 후 {self_confirm.VALID_MINUTES}분",
        "tool_scope": "도구마다 따로 정하지 않으면 제한 없음",
        "audience": "전체 직원",
        "intake_valid_days": "90일 (1~365일)",
        "consent_days": f"{consent.CONSENT_DAYS}일",
        "enforcement": {"enforce": "집행", "monitor": "관찰"}.get(mode),
        "endpoint_activation": "관리자 확인 후",
        "alert_escalate": f"{alert_delivery.ESCALATE_SECONDS // 60}분",
    }
    overrides = {"window_documents": window, "tool_scope": scope, "audience": audience}
    from . import tunable_settings  # imports core

    try:
        stored = await tunable_settings.stored()
    except Exception:  # noqa: BLE001 - without the settings table the deployment values are what runs
        stored = {}
    items = []
    for item in behaviors()["tunables"]:
        edit = tunable_settings.describe(item["key"], stored)
        if edit:
            # Set on this screen; the deployment file holds the default that the reset returns to.
            item = {**item, "where": "이 화면(배포 설정은 기본 값)", "when": "저장 즉시", "edit": edit}
        items.append({**item, "current": current.get(item["key"]), "overrides": _override_items(overrides.get(item["key"], []))})
    return items
