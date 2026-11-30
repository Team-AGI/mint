"""POL-E-04 / POL-E-08 / POL-E-11: what the Gateway checks after the policy engine, on the ordinary call path.

The approval record is the reference: a purpose the request states is compared with the purposes a person
approved for the tool, by exact text. Nothing here reads free text for meaning or matches by similarity.
No I/O: core.execute_call passes in what it already computed.
"""
from __future__ import annotations

from typing import Any

from . import classify, flow_fingerprint

# Where a harness may state the purpose of a transfer: MCP `params._meta` (any key ending in "purpose",
# e.g. "purpose" or "mint/purpose") or a top-level tool argument with one of these names.
ARGUMENT_KEYS = ("purpose", "business_purpose", "transfer_purpose")
MAX_PURPOSE = 200

CREDENTIAL_LABELS = frozenset({*classify.SECRET_PATTERNS, "password-assignment"})


def requested_purpose(request_meta: Any, arguments: dict) -> str:
    """The purpose the request states, "" if it states none. The first stated value wins: _meta first."""
    if isinstance(request_meta, dict):
        for key, value in request_meta.items():
            if isinstance(key, str) and key.lower().endswith("purpose") and isinstance(value, str) and value.strip():
                return value.strip()[:MAX_PURPOSE]
    for key in ARGUMENT_KEYS:
        value = (arguments or {}).get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:MAX_PURPOSE]
    return ""


def approved_purposes(terms: dict) -> list[str]:
    """The business purposes recorded for one reviewed tool: its `purpose` and any further `purposes` the reviewer approved."""
    listed = [terms.get("purpose"), *(terms.get("purposes") or [])]
    return sorted({value.strip() for value in listed if isinstance(value, str) and value.strip()})


def applied_purpose(terms: dict, requested: str) -> str:
    """The approved purpose a call is judged under: the stated one, else the only one approved."""
    approved = approved_purposes(terms)
    return requested if requested in approved else approved[0] if len(approved) == 1 and not requested else ""


def purpose_gap(terms: dict, requested: str, noun: str = "전송") -> str:
    """Why the stated purpose does not fit the approval record ("" if it fits)."""
    approved = approved_purposes(terms)
    if not approved:
        return f"이 {noun}의 업무 목적이 승인 기록에 없습니다. 관리자에게 {noun} 목적 승인을 요청하세요."
    if requested:
        if requested in approved:
            return ""
        return (f"요청한 {noun} 목적이 승인된 업무 목적과 일치하지 않아 {noun}하지 않았습니다. "
                f"승인된 목적으로 다시 요청하거나 관리자에게 목적 추가 승인을 요청하세요.")
    if len(approved) > 1:
        return f"어떤 업무 목적의 {noun}인지 지정해야 합니다. 요청의 목적 항목에 승인된 업무 목적 중 하나를 적으세요."
    return ""


def credential_labels(labels: list[str]) -> list[str]:
    """The secret-detection labels among a call's DLP labels (personal-data labels are not credentials)."""
    return sorted(label for label in labels if label in CREDENTIAL_LABELS or label.startswith("gitleaks:"))


def derived_sources(flow_sources: list[str], flow_observed: dict) -> list[str]:
    """Sources whose content this call can carry: a server whose read was compared with the call and shared
    nothing with it is not one."""
    return [s for s in flow_sources if flow_observed.get(s) != flow_fingerprint.MISMATCH]


def _block(policy_id: str, reason: str, matched: list[str], violated: list[str]) -> dict:
    return {"policy_id": policy_id, "reason": reason,
            "conditions": {"matched": matched, "violated": violated}}


def verdict(*, cls: classify.Classification, terms: dict, requested: str, untrusted_markers: list[str],
            flow_sources: list[str], flow_observed: dict) -> dict | None:
    """The first of POL-E-04, POL-E-11, POL-E-08 that the call breaks, else None."""
    derived = derived_sources(flow_sources, flow_observed)
    if cls.intent == "permission_change" and (untrusted_markers or derived):
        return _block("POL-E-04", "외부 자료나 다른 도구의 결과에서 온 내용이 포함된 권한·승인 변경 요청은 실행하지 않습니다. "
                      "사람이 직접 입력한 값으로 다시 요청하세요.",
                      ["tool.intent=permission_change", "request.untrusted_markers|flow_sources"], ["request.provenance"])
    if flow_sources:
        sources = ", ".join(sorted(flow_sources))
        if credentials := credential_labels(cls.dlp):
            return _block("POL-E-11", "다른 서버에서 가져온 내용에 인증정보가 섞여 있어 전달하지 않았습니다. "
                          "인증정보를 제거한 뒤 다시 요청하세요. 이 전달은 승인으로 허용되지 않습니다.",
                          ["request.flow_sources", "request.dlp"], credentials)
        if missing := sorted(set(flow_sources) - set(terms.get("accepts_from") or [])):
            return _block("POL-E-11", f"승인되지 않은 서버 간 전달입니다(출발 서버: {', '.join(missing)}). "
                          "관리자에게 서버 간 전달 승인을 요청하세요.", ["request.flow_sources"], ["tool.accepts_from"])
        gap = purpose_gap(terms, requested, "전달") or ("" if terms.get("grade") else
                                                         f"출발 서버({sources})의 자료 등급이 승인 기록에 없습니다. 관리자에게 전달 승인을 요청하세요.")
        if gap:
            return _block("POL-E-11", gap, ["request.flow_sources"], ["tool_reviews.purpose"])
    if any(d.external for d in cls.destinations) and (gap := purpose_gap(terms, requested)):
        return _block("POL-E-08", gap, ["destinations[].external"], ["tool_reviews.purpose"])
    return None


def transfer_record(cls: classify.Classification, terms: dict, requested: str) -> dict | None:
    """What the audit record keeps of an external transfer's purpose: the stated one and the approved one applied."""
    if not any(d.external for d in cls.destinations):
        return None
    return {"requested": requested or None, "applied": applied_purpose(terms, requested) or None,
            "approved_count": len(approved_purposes(terms))}
