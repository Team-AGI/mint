"""Provisional approval: a remote MCP an administrator pre-approved is opened at once, within what was pre-approved.

An administrator saves a pre-approval row (HTTPS address, contract hash, read tools, destinations per tool, valid days).
When an employee then asks for exactly that service and every condition holds, the Gateway registers the pre-approved
read tools for that employee alone until the row's valid days end. Anything else goes to the normal review. The only
principal that acts here is the narrow path below: it reads the row, reads the contract again and compares, then registers
the fixed scope. It holds no administrator token. Switched off (the default), nothing here runs.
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
DEFAULT_DAYS = 1
DATA_CLASSES = ("public", "nonimportant")
TIERS = ("low", "medium")
REASONS = {
    "address-in-use": "같은 주소의 서버가 이미 등록되었거나 폐기되었습니다.",
    "not-remote": "원격 서비스 신청이 아닙니다.",
    "no-preapproval": "사전 승인 목록에 없는 주소입니다.",
    "contract-changed": "사전 승인한 뒤 도구 계약이 바뀌었습니다.",
    "tools-outside": "신청한 도구 중 사전 승인한 읽기 도구가 없습니다.",
    "tool-warnings": "도구 설명 검사에서 확인할 문구가 있습니다.",
    "data-class": "데이터 등급이 공개 또는 내부가 아닙니다.",
    "risk-tier": "위험 등급이 보통을 넘습니다.",
    "supplier-unknown": "공급자 평판을 확인하지 못해 관리자 승인을 기다립니다.",
    "supplier-reputation": "공급자 평판이 ‘높음’이 아니어서 관리자 승인을 기다립니다.",
    "same-person": "신청자가 사전 승인 목록을 만든 관리자와 같습니다.",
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
        ("no-preapproval", get("preapproval")),
        ("contract-changed", get("hash_matches")),
        ("tools-outside", get("tools_preapproved")),
        ("tool-warnings", facts.get("warnings", 0) == 0),
        ("supplier-unknown", get("supplier_known")),
        ("supplier-reputation", get("supplier_trusted")),
        ("data-class", facts.get("data_class", "public") in DATA_CLASSES),
        ("risk-tier", facts.get("tier", "low") in TIERS),
        ("same-person", not facts.get("same_person", False)),
    )
    return next((code for code, holds in checks if not holds), None)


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


async def preapprovals() -> list[dict]:
    return await db.fetch_all(
        """SELECT p.id, p.endpoint_url, p.server_name, p.catalog_hash, p.tools, p.valid_days, p.created_at,
                  COALESCE(a.display_name, a.user_id, p.created_by) AS created_by,
                  COALESCE(a.display_name, a.user_id, p.created_by) AS created_by_name
             FROM intake_preapprovals p LEFT JOIN principals a ON a.token=p.created_by ORDER BY p.id DESC""")


async def save_preapproval(found: dict, endpoint: str, names: list[str], destinations: dict[str, list[str]],
                           valid_days: int, actor: str) -> dict:
    """Keep what the administrator read: only read tools without description findings, destinations per tool."""
    if valid_days not in VALID_DAYS:
        raise ValueError("유효 기간은 1일, 3일, 7일 중에서 고르세요.")
    advertised = {t["name"]: t for t in found["tools"]}
    names = sorted(set(names))
    if not names or not set(names) <= set(advertised):
        raise ValueError("서버가 제공하는 읽기 도구를 하나 이상 고르세요.")
    tools = {}
    for name in names:
        tool = advertised[name]
        if intake_proposal.action(tool) != "r":
            raise ValueError(f"읽기 도구만 사전 승인할 수 있습니다: {name}")
        if tool.get("warnings"):
            raise ValueError(f"도구 설명 검사에서 확인할 문구가 있어 사전 승인할 수 없습니다: {name}")
        hosts = []
        if review.has_address_argument(tool.get("input_schema")):
            given = destinations.get(name)
            hosts = sorted({str(h).strip().lower() for h in (given if given is not None else
                            intake_proposal.suggested_destinations({"intake_kind": "remote-endpoint", "endpoint_url": endpoint}, tool))
                            if str(h).strip()})
            if not hosts or len(hosts) > 10 or not all(review.DESTINATION.fullmatch(h) for h in hosts):
                raise ValueError(f"주소 인자가 있는 도구는 허용 주소(호스트 이름 10개 이하)를 적어야 합니다: {name}")
        tools[name] = {"action": "r", "destinations": hosts}
    async with db.transaction() as connection:
        row = await (await connection.execute(
            """INSERT INTO intake_preapprovals(endpoint_url, server_name, catalog_hash, tools, valid_days, created_by)
               VALUES (%s,%s,%s,%s,%s,%s)
               ON CONFLICT (endpoint_url) DO UPDATE SET server_name=EXCLUDED.server_name, catalog_hash=EXCLUDED.catalog_hash,
                 tools=EXCLUDED.tools, valid_days=EXCLUDED.valid_days, created_by=EXCLUDED.created_by, created_at=now()
               RETURNING id, endpoint_url, valid_days, created_at""",
            (endpoint, found.get("server_name") or "", found["catalog_hash"], Jsonb(tools), valid_days, actor))).fetchone()
        await review.record_event("intake-preapproval", "approved", "preapproval", row["id"], actor, connection=connection,
                                  scope={"endpoint": endpoint, "catalog_hash": found["catalog_hash"], "tools": tools,
                                         "valid_days": valid_days})
    return row


async def delete_preapproval(preapproval_id: int, actor: str) -> bool:
    row = await db.fetch_one("DELETE FROM intake_preapprovals WHERE id=%s RETURNING id, endpoint_url", (preapproval_id,))
    if row:
        await review.record_event("intake-preapproval", "withdrawn", "preapproval", row["id"], actor,
                                  scope={"endpoint": row["endpoint_url"]})
    return bool(row)


async def address_in_use(endpoint: str) -> bool:
    if await db.fetch_one("SELECT 1 AS found FROM mcp_servers WHERE endpoint=%s", (endpoint,)):
        return True
    return any(spec.get("endpoint") == endpoint for spec in registry.catalog().get("servers", {}).values())


def _plan(row: dict, pre: dict, found: dict, applicant_department: str, names: list[str]) -> dict:
    """What would be registered for this request, computed only from the pre-approval row and the contract just read.

    names is the overlap of the requested tools and the pre-approved ones; the rest wait for the formal approval."""
    tools = [t for t in found["tools"] if t["name"] in set(names)]
    risk_input = intake_proposal.risk_input(row, tools)
    assessed = risk_tier.assess(risk_input)
    addressed = {t["name"] for t in tools if review.has_address_argument(t.get("input_schema"))}
    reviews = intake_proposal.tool_reviews(row, tools, addressed)
    for name in addressed:
        reviews[name]["destinations"] = list(pre["tools"][name].get("destinations") or [])
    reviews = {name: ToolReview(**item).model_dump() for name, item in reviews.items()}
    advertised = {t["name"]: t for t in found["tools"]}
    return {"names": names, "tools": tools, "risk_input": risk_input, "assessed": assessed, "reviews": reviews,
            "constraints": review.derived_constraints({t["name"]: t for t in tools}, reviews), "advertised": advertised,
            "department": applicant_department}


def _registration(row: dict, pre: dict, plan: dict, found: dict) -> dict:
    return {"server_id": intake_proposal.server_id(row), "endpoint": row["endpoint_url"], "catalog_hash": found["catalog_hash"],
            "tools": {name: "r" for name in plan["names"]}, "data_class": plan["risk_input"]["data_class"],
            "valid_days": pre["valid_days"], "poisoning_ack": False, "tool_reviews": plan["reviews"], "residency": {}}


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
    if row["status"] != "HOLD" or (row["evidence"] or {}).get("provisional"):
        return {"outcome": "skipped", "reason": "not-remote"}
    pre = await db.fetch_one("SELECT * FROM intake_preapprovals WHERE endpoint_url=%s", (row["endpoint_url"],))
    facts = {"address_in_use": await address_in_use(row["endpoint_url"] or ""), "remote": row["intake_kind"] == "remote-endpoint",
             "preapproval": bool(pre)}
    reason = eligibility(facts)
    if reason:
        return {"outcome": "skipped", "reason": reason}
    try:
        found = await core.discover_for_registration(row["endpoint_url"])
    except Exception:
        LOG.info("provisional discovery failed for %s", intake_id)
        return {"outcome": "skipped", "reason": "contract-changed"}
    names = set(row.get("requested_tools") or [])
    opened = sorted(t["name"] for t in found["tools"] if t["name"] in names and t["name"] in pre["tools"]
                    and intake_proposal.action(t) == "r")
    facts.update(hash_matches=found["catalog_hash"] == pre["catalog_hash"], tools_preapproved=bool(opened))
    if eligibility(facts):
        return {"outcome": "skipped", "reason": eligibility(facts)}
    plan = _plan(row, pre, found, row["department"], opened)
    facts.update(warnings=sum(len(t.get("warnings") or []) for t in plan["tools"]), data_class=plan["risk_input"]["data_class"],
                 tier=plan["assessed"].get("tier"), same_person=await review.same_person(row["submitted_by"], pre["created_by"]))
    supplier = (row["evidence"] or {}).get("supplier_reputation") or await supplier_reputation.investigate(endpoint=row["endpoint_url"])
    facts.update(supplier_known=supplier["grade"] != "unknown", supplier_trusted=supplier["grade"] == "trusted")
    if reason := eligibility(facts):
        return {"outcome": "skipped", "reason": reason}
    now = datetime.now(UTC)
    valid_until = (now + timedelta(days=pre["valid_days"])).isoformat()
    registration = _registration(row, pre, plan, found)
    contract = {"registration": registration, "parameter_constraints": plan["constraints"], "allowed_principals": [row["submitted_by"]],
                "review_note": "사전 승인 목록에 따른 임시 등록", "reviewed_by": pre["created_by"], "reviewed_at": pre["created_at"].isoformat(),
                "valid_until": valid_until, "advertised_name": found["server_name"], "version": found["version"],
                "protocol_version": found["protocol_version"],
                "tools": {t["name"]: t for t in plan["tools"]}, "code_scan_performed": False}
    risk_record = {"tier": plan["assessed"]["tier"], "score": plan["assessed"]["score"], "floors": plan["assessed"]["floors"],
                   "input_sha256": plan["assessed"]["input_sha256"], "version": plan["assessed"]["version"],
                   "approvers": [pre["created_by"]], "written_reason": False, "solo_mode": False, "solo_operator": False}
    marker = {"preapproval_id": pre["id"], "preapproved_by": pre["created_by"], "preapproved_at": pre["created_at"].isoformat(),
              "executed_by": ACTOR, "executed_at": now.isoformat(), "valid_until": valid_until, "valid_days": pre["valid_days"],
              "tools": plan["names"], "deferred": sorted(names - set(opened)), "catalog_hash": found["catalog_hash"],
              "supplier_grade": supplier["grade"]}
    source = {"kind": "provider-hosted", "source_url": row["endpoint_url"], "version": found["version"], "version_immutable": False,
              "license": {"spdx": None, "applicable": False},
              "artifact": {"applicable": False, "reason": provenance.NOT_APPLICABLE, "endpoint": row["endpoint_url"]},
              "contract_sha256": found["catalog_hash"], "recorded_at": now.isoformat(timespec="seconds")}
    evidence = {**row["evidence"], "remote_contract": contract, "supplier_assurance": {}, "risk_assessment": risk_record,
                "supplier_assurance_unconfirmed": [],
                "remote_approval": {"actor": pre["created_by"], "at": now.isoformat(), "review_digest": canonical_hash(contract),
                                    "risk_acceptance": "", "code_scan_performed": False},
                "provisional": marker}
    async with db.transaction() as lock:
        await lock.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (f"intake-one-click:{intake_id}",))
        changed = await review.transition(
            """UPDATE mcp_intake_requests SET status='APPROVED', evidence=%s, provenance=%s, risk_input=%s, reviewed_by=%s,
                      reviewed_at=now(), updated_at=now()
                WHERE id=%s AND status='HOLD' AND evidence=%s RETURNING id,status""",
            (Jsonb(evidence), Jsonb(source), Jsonb(plan["risk_input"]), pre["created_by"], intake_id, Jsonb(row["evidence"])),
            kind="intake-approve", outcome="approved", target_kind="intake", target_id=intake_id, actor=ACTOR,
            applicant=row["submitted_by"], reason="사전 승인 목록에 따른 임시 승인",
            scope={"provisional": True, **marker, "risk_tier": risk_record["tier"], "approvers": [pre["created_by"]],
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
