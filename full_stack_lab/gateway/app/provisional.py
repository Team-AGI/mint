"""Provisional approval by the checks: a request that passes every check is opened at once and reviewed afterwards.

A remote MCP an employee asks for opens its requested read tools for that employee alone for DEFAULT_DAYS when the
supplier's reputation is high, no tool description has a finding, the data class is public or internal and the risk tier
is medium or lower. Tools that are not read tools, and address tools with no suggested destination, wait for the formal
approval. A source or package request is approved for DEFAULT_DAYS when its scans found nothing HIGH or above, no known
malicious package and a high package reputation (source_eligibility; agent_service opens it). Either way an alert and the
administrator's to-do keep it until the formal approval, a withdrawal or the deadline. Anything else goes to the normal
review. The path acts as ACTOR and holds no administrator token. Switched off (the default), nothing here runs.
"""
from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from psycopg.types.json import Jsonb

from . import alert_store, db, intake_proposal, provenance, registry, review, risk_tier, supplier_reputation
from .agent_contract import ToolReview
from .contract import canonical_hash

LOG = logging.getLogger(__name__)
ACTOR = "automatic"
VALID_DAYS = (1, 3, 7)
DEFAULT_DAYS = 3
DATA_CLASSES = ("public", "nonimportant")
TIERS = ("low", "medium")
REASONS = {
    "address-in-use": "같은 주소의 서버가 이미 등록되었거나 폐기되었습니다.",
    "not-remote": "원격 서비스 신청이 아닙니다.",
    "discovery-failed": "서버의 도구 목록을 읽지 못했습니다.",
    "no-read-tools": "신청한 도구 중 먼저 열 수 있는 읽기 도구가 없습니다.",
    "tool-warnings": "도구 설명 검사에서 확인할 문구가 있습니다.",
    "data-class": "데이터 등급이 공개 또는 내부가 아닙니다.",
    "risk-tier": "위험 등급이 보통을 넘습니다.",
    "supplier-unknown": "공급자 평판을 확인하지 못해 관리자 승인을 기다립니다.",
    "supplier-reputation": "공급자 평판이 ‘높음’이 아니어서 관리자 승인을 기다립니다.",
    "scan-findings": "검사에서 High 이상 발견이 있어 관리자 승인을 기다립니다.",
    "package-reputation": "패키지 평판이 ‘높음’이 아니어서 관리자 승인을 기다립니다.",
    "scan-gate": "검사 결과에 확인할 항목이 있어 관리자 승인을 기다립니다.",
}


def eligibility(facts: dict) -> str | None:
    """The first condition that does not hold, as a reason code; None when the request is a target.

    Whether the address is already registered or was taken back is checked first: a refusal outranks every allowance.
    A fact not read yet counts as holding, so the caller can ask after the cheap facts and again after the contract read."""
    def get(key):
        return facts.get(key, True)
    checks = (
        ("address-in-use", not facts.get("address_in_use", False)),
        ("not-remote", get("remote") and get("employee_request")),
        ("discovery-failed", get("discovered")),
        ("tool-warnings", facts.get("warnings", 0) == 0),
        ("no-read-tools", get("read_tools")),
        ("supplier-unknown", get("supplier_known")),
        ("supplier-reputation", get("supplier_trusted")),
        ("data-class", facts.get("data_class", "public") in DATA_CLASSES),
        ("risk-tier", facts.get("tier", "low") in TIERS),
    )
    return next((code for code, holds in checks if not holds), None)


def source_eligibility(row: dict, gate: dict) -> str | None:
    """Why a validated source or package request is not opened at once; None when it is.

    The worker's risk level is CRITICAL for a critical finding or a known malicious package and HIGH for a high finding
    (supply_chain/intake_worker.py); the gate adds the scan, report and vulnerability-database checks."""
    evidence = row.get("evidence") or {}
    if row.get("risk_level") not in ("LOW", "MEDIUM") or evidence.get("critical") or evidence.get("high"):
        return "scan-findings"
    if (evidence.get("reputation_summary") or {}).get("grade") != "trusted":
        return "package-reputation"
    if not gate.get("ok"):
        return "scan-gate"
    return None


async def enabled() -> bool:
    row = await db.fetch_one("SELECT enabled FROM provisional_settings WHERE id=1")
    return bool(row and row["enabled"])


async def set_enabled(value: bool, actor: str) -> dict:
    await db.execute(
        """INSERT INTO provisional_settings(id,enabled,updated_by,updated_at) VALUES (1,%s,%s,now())
           ON CONFLICT (id) DO UPDATE SET enabled=EXCLUDED.enabled, updated_by=EXCLUDED.updated_by, updated_at=now()""",
        (value, actor))
    await review.record_event("provisional-settings", "recorded", "setting", "provisional", actor, scope={"enabled": value})
    return await settings()


async def settings() -> dict:
    row = await db.fetch_one(
        """SELECT s.enabled, COALESCE(a.display_name, a.user_id, s.updated_by) AS updated_by, s.updated_at
             FROM provisional_settings s LEFT JOIN principals a ON a.token=s.updated_by WHERE s.id=1""")
    return {"enabled": bool(row and row["enabled"]), "updated_by": row and row["updated_by"],
            "updated_at": row and row["updated_at"], "valid_days": list(VALID_DAYS), "default_days": DEFAULT_DAYS}


async def address_in_use(endpoint: str) -> bool:
    if await db.fetch_one("SELECT 1 AS found FROM mcp_servers WHERE endpoint=%s", (endpoint,)):
        return True
    return any(spec.get("endpoint") == endpoint for spec in registry.catalog().get("servers", {}).values())


def openable(row: dict, found: dict) -> tuple[list[dict], list[str], dict[str, list[str]]]:
    """The requested tools (all advertised when none was named), the read tools among them that open now, and the
    destinations of those with an address argument. An address tool with no suggested destination waits."""
    requested = set(row.get("requested_tools") or [])
    asked = [t for t in found["tools"] if not requested or t["name"] in requested]
    names, destinations = [], {}
    for tool in asked:
        if intake_proposal.action(tool) != "r":
            continue
        if review.has_address_argument(tool.get("input_schema")):
            hosts = sorted({str(h).strip().lower() for h in intake_proposal.suggested_destinations(row, tool) if str(h).strip()})
            if not hosts or len(hosts) > 10 or not all(review.DESTINATION.fullmatch(h) for h in hosts):
                continue
            destinations[tool["name"]] = hosts
        names.append(tool["name"])
    return asked, sorted(names), destinations


def _plan(row: dict, destinations: dict[str, list[str]], found: dict, applicant_department: str, names: list[str]) -> dict:
    """What would be registered for this request, computed only from the contract just read.

    names are the requested read tools that open now; the rest wait for the formal approval."""
    tools = [t for t in found["tools"] if t["name"] in set(names)]
    risk_input = intake_proposal.risk_input(row, tools)
    assessed = risk_tier.assess(risk_input)
    addressed = {t["name"] for t in tools if review.has_address_argument(t.get("input_schema"))}
    reviews = intake_proposal.tool_reviews(row, tools, addressed)
    for name in addressed:
        reviews[name]["destinations"] = list(destinations.get(name) or [])
    reviews = {name: ToolReview(**item).model_dump() for name, item in reviews.items()}
    advertised = {t["name"]: t for t in found["tools"]}
    return {"names": names, "tools": tools, "risk_input": risk_input, "assessed": assessed, "reviews": reviews,
            "constraints": review.derived_constraints({t["name"]: t for t in tools}, reviews), "advertised": advertised,
            "department": applicant_department}


def _registration(row: dict, plan: dict, found: dict) -> dict:
    return {"server_id": intake_proposal.server_id(row), "endpoint": row["endpoint_url"], "catalog_hash": found["catalog_hash"],
            "tools": {name: "r" for name in plan["names"]}, "data_class": plan["risk_input"]["data_class"],
            "valid_days": DEFAULT_DAYS, "poisoning_ack": False, "tool_reviews": plan["reviews"], "residency": {}}


def _register_request(row: dict, registration: dict, department: str) -> dict:
    return {**registration, "display_name": row["display_name"], "source_url": row["endpoint_url"], "commit_sha": "",
            "supplier": urlsplit(row["endpoint_url"]).hostname or "", "purpose": row["purpose"], "owner_department": department,
            "intake_id": str(row["id"]), "exit_terms": {}, "supplier_assurance": {}}


async def activate(intake_id: uuid.UUID, caller: str) -> dict:
    """Open the request now when it is a target. Returns {"outcome": ..., "reason": ...}; a refusal changes nothing."""
    from . import core
    if not await enabled():
        return {"outcome": "off"}
    row = await db.fetch_one(
        """SELECT r.*, COALESCE(p.department,'') AS department FROM mcp_intake_requests r
             LEFT JOIN principals p ON p.token=r.submitted_by WHERE r.id=%s""", (intake_id,))
    if not row or row["submitted_by"] != caller:
        return {"outcome": "skipped", "reason": "not-remote"}
    if row["status"] == "APPROVED" and (row["evidence"] or {}).get("provisional") and not row["registered_server_id"]:
        return await _finish(row)
    # An administrator who has opened the approval (its proposal is recorded) decides it; opening ahead of them
    # would register against their proposal.
    if row["status"] != "HOLD" or (row["evidence"] or {}).get("provisional") or (row["evidence"] or {}).get("approval_proposal"):
        return {"outcome": "skipped", "reason": "not-remote"}
    facts = {"address_in_use": await address_in_use(row["endpoint_url"] or ""), "remote": row["intake_kind"] == "remote-endpoint"}
    reason = eligibility(facts)
    if reason:
        return {"outcome": "skipped", "reason": reason}
    try:
        found = await core.discover_for_registration(row["endpoint_url"])
    except Exception:
        LOG.info("provisional discovery failed for %s", intake_id)
        return {"outcome": "skipped", "reason": "discovery-failed"}
    asked, opened, destinations = openable(row, found)
    facts.update(warnings=sum(len(t.get("warnings") or []) for t in asked), read_tools=bool(opened))
    if reason := eligibility(facts):
        return {"outcome": "skipped", "reason": reason}
    plan = _plan(row, destinations, found, row["department"], opened)
    facts.update(data_class=plan["risk_input"]["data_class"], tier=plan["assessed"].get("tier"))
    supplier = (row["evidence"] or {}).get("supplier_reputation") or await supplier_reputation.investigate(endpoint=row["endpoint_url"])
    facts.update(supplier_known=supplier["grade"] != "unknown", supplier_trusted=supplier["grade"] == "trusted")
    if reason := eligibility(facts):
        return {"outcome": "skipped", "reason": reason}
    now = datetime.now(UTC)
    valid_until = (now + timedelta(days=DEFAULT_DAYS)).isoformat()
    registration = _registration(row, plan, found)
    contract = {"registration": registration, "parameter_constraints": plan["constraints"], "allowed_principals": [row["submitted_by"]],
                "review_note": "검사 기준 선허용 등록", "reviewed_by": ACTOR, "reviewed_at": now.isoformat(),
                "valid_until": valid_until, "advertised_name": found["server_name"], "version": found["version"],
                "protocol_version": found["protocol_version"],
                "tools": {t["name"]: t for t in plan["tools"]}, "code_scan_performed": False}
    risk_record = {"tier": plan["assessed"]["tier"], "score": plan["assessed"]["score"], "floors": plan["assessed"]["floors"],
                   "input_sha256": plan["assessed"]["input_sha256"], "version": plan["assessed"]["version"],
                   "approvers": [ACTOR], "written_reason": False, "solo_mode": False, "solo_operator": False}
    marker = {"basis": "checks", "executed_by": ACTOR, "executed_at": now.isoformat(), "valid_until": valid_until,
              "valid_days": DEFAULT_DAYS, "tools": plan["names"], "deferred": sorted({t["name"] for t in asked} - set(opened)),
              "catalog_hash": found["catalog_hash"], "supplier_grade": supplier["grade"]}
    source = {"kind": "provider-hosted", "source_url": row["endpoint_url"], "version": found["version"], "version_immutable": False,
              "license": {"spdx": None, "applicable": False},
              "artifact": {"applicable": False, "reason": provenance.NOT_APPLICABLE, "endpoint": row["endpoint_url"]},
              "contract_sha256": found["catalog_hash"], "recorded_at": now.isoformat(timespec="seconds")}
    evidence = {**row["evidence"], "remote_contract": contract, "supplier_assurance": {}, "risk_assessment": risk_record,
                "supplier_assurance_unconfirmed": [],
                "remote_approval": {"actor": ACTOR, "at": now.isoformat(), "review_digest": canonical_hash(contract),
                                    "risk_acceptance": "", "code_scan_performed": False},
                "provisional": marker}
    async with db.transaction() as lock:
        await lock.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (f"intake-one-click:{intake_id}",))
        changed = await review.transition(
            """UPDATE mcp_intake_requests SET status='APPROVED', evidence=%s, provenance=%s, risk_input=%s, reviewed_by=%s,
                      reviewed_at=now(), updated_at=now()
                WHERE id=%s AND status='HOLD' AND evidence=%s AND NOT evidence ? 'approval_proposal' RETURNING id,status""",
            (Jsonb(evidence), Jsonb(source), Jsonb(plan["risk_input"]), ACTOR, intake_id, Jsonb(row["evidence"])),
            kind="intake-approve", outcome="approved", target_kind="intake", target_id=intake_id, actor=ACTOR,
            applicant=row["submitted_by"], reason="검사 기준 선허용",
            scope={"provisional": True, **marker, "risk_tier": risk_record["tier"], "approvers": [ACTOR],
                   "endpoint": row["endpoint_url"], "tools": registration["tools"], "data_class": registration["data_class"],
                   "allowed_principals": [row["submitted_by"]]}, connection=lock)
    if not changed:
        return {"outcome": "skipped", "reason": "not-remote"}
    await alert_store.emit_alert("provisional-approval", "intake", intake_id,
                                 {"server_id": registration["server_id"], "intake_id": str(intake_id), "label": row["display_name"],
                                  "tools": plan["names"], "valid_until": valid_until})
    fresh = await db.fetch_one("SELECT r.*, COALESCE(p.department,'') AS department FROM mcp_intake_requests r "
                               "LEFT JOIN principals p ON p.token=r.submitted_by WHERE r.id=%s", (intake_id,))
    return await _finish(fresh)


async def _finish(row: dict) -> dict:
    """Register the approved scope; a failure leaves the approval standing and is retried with the same deadline."""
    from . import core
    evidence = row["evidence"]
    contract, marker = evidence["remote_contract"], evidence["provisional"]
    if datetime.fromisoformat(marker["valid_until"]) <= datetime.now(UTC):
        return {"outcome": "expired"}
    try:
        result = await core.register_server(_register_request(row, contract["registration"], row["department"]), ACTOR)
    except Exception as exc:
        LOG.warning("provisional registration will be retried for %s: %s", row["id"], type(exc).__name__)
        return {"outcome": "pending", "reason": "registration-failed"}
    await db.execute("UPDATE mcp_intake_requests SET registered_server_id=%s, updated_at=now() WHERE id=%s",
                     (contract["registration"]["server_id"], row["id"]))
    return {"outcome": "registered", "server_id": contract["registration"]["server_id"], "valid_until": result["valid_until"],
            "tools": sorted(contract["registration"]["tools"]), "deferred": marker.get("deferred") or []}


async def retry_pending() -> int:
    rows = await db.fetch_all(
        """SELECT r.*, COALESCE(p.department,'') AS department FROM mcp_intake_requests r
             LEFT JOIN principals p ON p.token=r.submitted_by
            WHERE r.status='APPROVED' AND r.registered_server_id IS NULL AND r.evidence ? 'provisional'
              AND NOT r.evidence ? 'approval_proposal'""")
    done = 0
    for row in rows:
        done += (await _finish(row)).get("outcome") == "registered"
    return done
