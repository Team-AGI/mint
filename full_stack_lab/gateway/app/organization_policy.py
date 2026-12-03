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
        endpoint_plane,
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
            audience.append((server_id, "", f"부서 {', '.join(departments)}" if departments
                             else "신청자 또는 지정 직원" if principals else "지정 직원 없음"))
    try:
        mode = await core.enforcement_mode()
        activation = (await endpoint_plane.endpoint_settings()).get("auto_activate", True)
    except Exception:  # noqa: BLE001 - a failed lookup blanks these two values only
        mode, activation = None, None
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
        "endpoint_activation": None if activation is None else ("자동" if activation else "관리자 확인 후"),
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
