"""소스 MCP 판의 채택·거부·되돌리기.

서명 키와 내부 저장소 게시는 Console만 가진다. 그래서 결정은 Console 쪽(adopt·reject·rollback)이 받아
검사용 신청을 승인·서명하고, 등록부와 승인 매니페스트를 바꾸는 일은 Gateway(apply_swap)가 한다.
같은 서버 ID 아래에서 커밋만 바뀌므로 사용 대상, 도구별 차단·본인 확인·시간창 한도, 호출 기록은 그대로 이어진다.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from psycopg.types.json import Jsonb

from . import db, intake_proposal, local_jobs, local_sources, registry, review, risk_tier, upstream, upstream_watch

LOG = logging.getLogger(__name__)
LOCK = asyncio.Lock()


def _console():
    from . import agent_service  # 순환 가져오기를 피하려고 호출할 때 읽는다
    return agent_service


async def _revision(server_id: str, rev: int) -> dict:
    row = await db.fetch_one("SELECT * FROM mcp_server_revisions WHERE server_id=%s AND rev=%s", (server_id, rev))
    if not row:
        raise HTTPException(404, "이 서버의 판을 찾지 못했습니다.")
    return row


async def _target(server_id: str) -> dict:
    target = await upstream_watch.server(server_id)
    if not target:
        raise HTTPException(404, "승인되어 운영 중인 소스 서버가 아닙니다.")
    await upstream_watch.seed(target)
    return target


async def check(server_id: str, actor: str) -> dict:
    return await upstream_watch.check_server(await _target(server_id), origin="manual", actor=actor)


# ── Console 쪽: 승인·서명 ──────────────────────────────────────────────────────────────────

async def approve_scanned(shadow: dict, target: dict, actor: str, *, base_spec: dict | None = None) -> dict:
    """검사를 마친 신청의 커밋을 내부 저장소에 게시하고, 서버의 서명 매니페스트를 그 커밋으로 새로 서명해 신청에 묶는다."""
    console = _console()
    expires = target["expires_at"]
    if expires <= datetime.now(UTC):
        raise HTTPException(409, "서버의 승인 기한이 지났습니다. 기한을 연장한 뒤 다시 시도하세요.")
    record, blocker = await console.collect_proposal_provenance(shadow, shadow.get("provenance") or {})
    gate = await review.intake_gate({**shadow, "provenance": record})
    blockers = [item["message"] for item in gate["blockers"]] + ([blocker] if blocker else [])
    if blockers:
        raise HTTPException(409, " / ".join(blockers))
    try:
        internal_url, checked = await console.publish_internal_repo({**shadow, "provenance": record})
    except console.ProvenanceMismatch as exc:
        raise HTTPException(409, "배포 파일이 검증한 소스와 다릅니다. 다시 검사하세요.") from exc
    now = datetime.now(UTC)
    record["verification"] = {**(record.get("verification") or {}), **checked, "by": actor, "at": now.isoformat()}
    generated = intake_proposal.managed_source_spec({**shadow, "provenance": record})
    if not generated or local_sources.source_errors(generated["source"]):
        raise HTTPException(409, "새 커밋의 실행 사양(진입 파일·의존성 잠금)을 만들지 못했습니다.")
    spec = {**(base_spec or generated), "source": generated["source"]}
    manifest = await console.signed_local_run(spec, target["server_id"], expires_at=expires.isoformat())
    # The candidate runs first under its own ID on the observing PC (apply_swap): the running revision keeps its approval
    # until the new one has answered there, and a candidate that cannot start never replaces it.
    probe = await console.signed_local_run(spec, intake_proposal.server_id(shadow), expires_at=expires.isoformat())
    acceptance = (gate.get("critical") or {}).get("acceptance")
    decision = {"commit_sha": shadow["commit_sha"], "scan_sha256": intake_proposal.scan_basis(gate),
                "artifact_sha256": (record.get("artifact") or {}).get("sha256"), "actor": actor, "at": now.isoformat(),
                "expires_at": expires.isoformat(), **({"risk_acceptance_id": acceptance["id"]} if acceptance else {})}
    evidence = {**(shadow["evidence"] or {}), "local_run": spec, "managed_source": manifest, "revision_probe": probe,
                "source_approval": decision}
    done = await db.fetch_one(
        """UPDATE mcp_intake_requests SET status='APPROVED', evidence=%s, provenance=%s, internal_repo_url=%s, reviewed_by=%s,
                  reviewed_at=now(), registered_server_id=%s, local_observer_device=%s, updated_at=now()
            WHERE id=%s AND status IN ('VALIDATED','APPROVED') AND commit_sha=%s RETURNING id""",
        (Jsonb(evidence), Jsonb(record), internal_url, actor, target["server_id"], target["observer_device"],
         shadow["id"], shadow["commit_sha"]))
    if not done:
        raise HTTPException(409, "검사 결과가 바뀌었습니다. 판을 다시 열어 확인하세요.")
    return manifest


async def require_risk_reasons(row: dict, shadow: dict, accepted_risks: dict, actor: str) -> dict:
    """치명적 발견은 키마다 사유(10자 이상)를 받아 기존 위험 수용으로 기록한다. 받은 사유를 돌려준다."""
    scan = row["scan"] or {}
    keys = [item["key"] for item in scan.get("critical") or []]
    given = {k: str(v or "").strip() for k, v in (accepted_risks or {}).items()}
    enough = lambda text: len(text) >= review.RISK_ACCEPTANCE_MIN_REASON  # noqa: E731
    counted = bool((scan.get("counts") or {}).get("critical"))
    # 발견 목록이 잘려 키를 모르는 치명적 건수는 사유 하나로 받는다.
    short = [k for k in keys if not enough(given.get(k, ""))] or (
        ["(치명적 발견)"] if counted and not keys and not any(map(enough, given.values())) else [])
    if short:
        raise HTTPException(400, f"치명적 발견마다 위험 수용 사유({review.RISK_ACCEPTANCE_MIN_REASON}자 이상)가 필요합니다: {', '.join(short)}")
    if (keys or counted) and not await review.active_acceptance(shadow["id"], shadow["commit_sha"]):
        try:
            await review.accept_risk(shadow["id"], actor, "; ".join(f"{k}: {v}" for k, v in sorted(given.items()))[:1000],
                                     review.RISK_ACCEPTANCE_MAX_DAYS)
        except review.NotIndependent as exc:
            raise HTTPException(403, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
    return given


async def adopt(server_id: str, rev: int, reason: str, accepted_risks: dict, user: dict, authorization: str | None) -> dict:
    async with LOCK:
        target, row = await _target(server_id), await _revision(server_id, rev)
        if row["status"] != "candidate":
            raise HTTPException(409, "검토 대기 중인 판만 채택할 수 있습니다.")
        actor = user["principal"]
        try:
            await review.require_independent("revision-adopt", "server", server_id, actor, row["requested_by"],
                                             scope={"rev": rev, "commit_sha": row["commit_sha"]}, actor_user=user.get("user_id"))
        except review.NotIndependent as exc:
            raise HTTPException(403, str(exc)) from exc
        shadow = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s", (row["scan_intake_id"],))
        if not shadow or shadow["commit_sha"] != row["commit_sha"] or shadow["status"] not in ("VALIDATED", "HOLD", "APPROVED"):
            raise HTTPException(409, "재검사 결과를 확인할 수 없습니다. 다시 확인하세요.")
        given = await require_risk_reasons(row, shadow, accepted_risks, actor)
        shadow = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s", (shadow["id"],))
        current = await db.fetch_one("SELECT evidence FROM mcp_intake_requests WHERE id=%s", (target["intake_id"],))
        manifest = await approve_scanned(shadow, target, actor, base_spec=((current or {}).get("evidence") or {}).get("local_run"))
        swapped = await _console().gateway_proxy(f"/api/registry/servers/{server_id}/source-revision", authorization, "POST",
                                                 {"intake_id": str(shadow["id"]), "action": "adopt", "rev": rev}, timeout=300)
        generation = manifest["manifest"]["approval"]["generation"]
        await promote(server_id, rev, actor, reason, generation, "revision-adopt", "approved", row["requested_by"],
                      {"rev": rev, "commit_sha": row["commit_sha"], "from_commit": row["from_commit"], "generation": generation,
                       "accepted_risks": sorted(given), "tools": swapped.get("tools")},
                      tools=swapped.get("tools"), replaced_version=swapped.get("replaced_version"))
        return {"ok": True, "server_id": server_id, "rev": rev, "commit_sha": row["commit_sha"], "generation": generation,
                "tools": swapped.get("tools")}


async def promote(server_id, rev, actor, reason, generation, kind, outcome, applicant, scope, *,
                  tools: dict | None = None, replaced_version: str | None = None) -> None:
    """운영 판을 이전 판(7일 보존)으로 내리고 이 판을 운영 판으로 올린다. 감사 기록과 한 트랜잭션.
    내려가는 판에는 그때의 서버 판본을 남긴다(되돌릴 때 승인 판본을 그 값으로 돌린다)."""
    async with db.transaction() as connection:
        await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("revision:" + server_id,))
        await connection.execute(
            """UPDATE mcp_server_revisions SET status='previous', keep_until=%s,
                      tools=CASE WHEN %s::text IS NULL THEN tools ELSE coalesce(tools, '{}'::jsonb) || jsonb_build_object('server_version', %s::text) END
                WHERE server_id=%s AND status='current'""",
            (datetime.now(UTC) + timedelta(days=upstream_watch.KEEP_DAYS), replaced_version, replaced_version, server_id))
        await connection.execute(
            """UPDATE mcp_server_revisions SET status='current', decided_by=%s, decided_at=now(), decision_reason=%s,
                      keep_until=NULL, generation=%s, tools=coalesce(%s, tools) WHERE server_id=%s AND rev=%s""",
            (actor, reason, generation, Jsonb(tools) if tools is not None else None, server_id, rev))
        await review.record_event(kind, outcome, "server", server_id, actor, applicant=applicant, reason=reason,
                                  scope={"kind": "source", **scope}, connection=connection)


async def reject(server_id: str, rev: int, reason: str, user: dict) -> dict:
    async with LOCK:
        row = await _revision(server_id, rev)
        async with db.transaction() as connection:
            done = await (await connection.execute(
                """UPDATE mcp_server_revisions SET status='rejected', decided_by=%s, decided_at=now(), decision_reason=%s
                    WHERE server_id=%s AND rev=%s AND status='candidate' RETURNING rev""",
                (user["principal"], reason, server_id, rev))).fetchone()
            if not done:
                raise HTTPException(409, "검토 대기 중인 판만 거부할 수 있습니다.")
            await connection.execute("UPDATE mcp_intake_requests SET status='REJECTED', review_note=%s, updated_at=now() WHERE id=%s",
                                     (f"판 갱신 거부: {reason}"[:300], row["scan_intake_id"]))
            await review.record_event("revision-reject", "rejected", "server", server_id, user["principal"], applicant=row["requested_by"],
                                      reason=reason, scope={"kind": "source", "rev": rev, "commit_sha": row["commit_sha"]},
                                      connection=connection)
    return {"ok": True}


async def rollback(server_id: str, rev: int, reason: str, user: dict, authorization: str | None) -> dict:
    async with LOCK:
        target, row = await _target(server_id), await _revision(server_id, rev)
        if row["status"] == "previous" and row["keep_until"] and row["keep_until"] <= datetime.now(UTC):
            await db.execute("UPDATE mcp_server_revisions SET status='expired' WHERE server_id=%s AND rev=%s", (server_id, rev))
            raise HTTPException(409, "이전 판 보존 기간(7일)이 지나 되돌릴 수 없습니다.")
        if row["status"] != "previous":
            raise HTTPException(409, "보존 중인 이전 판으로만 되돌릴 수 있습니다.")
        old = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s", (row["scan_intake_id"],))
        spec = ((old or {}).get("evidence") or {}).get("local_run")
        if not old or old["status"] != "APPROVED" or not spec or not spec.get("source"):
            raise HTTPException(409, "이전 판의 승인 기록을 확인할 수 없습니다.")
        manifest = await _console().signed_local_run(spec, server_id, expires_at=target["expires_at"].isoformat())
        await db.execute("UPDATE mcp_intake_requests SET evidence=%s, local_observer_device=%s, updated_at=now() WHERE id=%s",
                         (Jsonb({**old["evidence"], "managed_source": manifest}), target["observer_device"], old["id"]))
        swapped = await _console().gateway_proxy(f"/api/registry/servers/{server_id}/source-revision", authorization, "POST",
                                                 {"intake_id": str(old["id"]), "action": "rollback", "rev": rev}, timeout=300)
        generation = manifest["manifest"]["approval"]["generation"]
        await promote(server_id, rev, user["principal"], reason, generation, "revision-rollback", "approved", None,
                      {"rev": rev, "commit_sha": row["commit_sha"], "generation": generation},
                      replaced_version=swapped.get("replaced_version"))
        return {"ok": True, "rev": rev, "commit_sha": row["commit_sha"], "generation": generation}


# ── Gateway 쪽: 등록부와 승인 매니페스트 교체 ──────────────────────────────────────────────

def stage_tools(spec, contract, intake_id, observed):
    """A signed source swap changes availability, never the list of granted tools.

    Keep candidate-only definitions separate from approved hashes. On rollback
    retire tools introduced after the target, without restoring old grants.
    """
    pinned = contract.setdefault("tools", {})
    pending = spec.pop("pending_source_tools", {})
    history = spec.setdefault("source_tool_sets", {})
    history.setdefault(spec["intake_id"], sorted(set(pinned) | set(pending)))
    if observed is None:
        if intake_id in history:
            target = set(history[intake_id])
            for name in set(pinned) - target:
                pinned.pop(name)
                for field in ("tools", "tool_reviews", "reviewed_definitions", "parameter_constraints", "poisoning_review"):
                    (spec.get(field) or {}).pop(name, None)
            spec["pending_source_tools"] = {n: t for n, t in pending.items() if n in target}
        return
    definitions = observed["definitions"]
    history[intake_id] = sorted(definitions)
    spec["pending_source_tools"] = {n: t for n, t in definitions.items()
                                    if n not in pinned and n not in spec.get("tools", {})}


async def apply_swap(server_id: str, intake_id: str, action: str, rev: int, actor: str) -> dict:
    """Console이 서명해 신청에 묶어 둔 매니페스트로 같은 서버 ID의 운영 판을 바꾼다. 승인 세대가 올라가 PC가 새 판을 받는다.
    채택은 먼저 새 판을 관찰 PC에서 후보 자신의 ID로 띄워 도구 목록을 받는다. 거기서 실패하면 운영 판은 그대로다."""
    from . import core
    observed = await probe(server_id, intake_id) if action == "adopt" else None
    async with core.REGISTER_LOCK:
        doc = registry.runtime()
        spec = doc["servers"].get(server_id)
        if not spec or not spec.get("intake_id") or not (spec.get("local") or {}).get("manifest", {}).get("source"):
            raise LookupError(server_id)
        row = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s", (intake_id,))
        current = await db.fetch_one("SELECT repository_url, repository_path FROM mcp_intake_requests WHERE id=%s::uuid", (spec["intake_id"],))
        managed = ((row or {}).get("evidence") or {}).get("managed_source")
        if (not row or not managed or row["status"] != "APPROVED" or row["intake_kind"] != "repository"
                or row.get("registered_server_id") != server_id or not current
                or (row["repository_url"], row["repository_path"]) != (current["repository_url"], current["repository_path"])):
            raise ValueError("판 갱신을 적용할 수 있는 승인된 소스 기록이 아닙니다.")
        gate = await review.intake_gate(row, verified=True)
        # 되돌리기는 이미 승인했던 판이므로 검사 신선도(취약점 DB 갱신 시각)는 다시 묻지 않는다.
        blockers = [b["message"] for b in gate["blockers"] if action != "rollback" or b["code"] not in ("vuln-db-stale", "vuln-db-unknown")]
        if blockers:
            raise ValueError(" / ".join(blockers))
        # The observer the request is bound to (the probe may have rebound it); authorized joins the two.
        observer = row.get("local_observer_device") or spec["local"]["observer_device"]
        local = local_jobs.local_block(managed["manifest"], managed["signature"], observer, server_id)
        if local["manifest"]["source"]["commit"] != row["commit_sha"]:
            raise ValueError("서명한 소스 커밋이 승인한 커밋과 다릅니다.")
        stopped = await db.fetch_one("SELECT 1 FROM local_run_stops WHERE server_id=%s AND user_token='' AND device_id=''", (server_id,))
        # The next intake contains a source scan, not the original tool review.
        # Carry forward the last approved definitions for a later side-by-side review.
        reviewed = await core._reviewed_definitions(spec)
        pinned = (doc["contracts"].get(server_id) or {}).get("tools", {})
        spec["reviewed_definitions"] = {name: core._definition(tool) for name, tool in reviewed.items()
                                        if registry.review_matches(pinned.get(name), tool)}
        # Adoption: PCs that have not prepared the new revision keep the replaced one for a while (local_jobs.authorized).
        # A rollback leaves the revision it replaces at once: that one is being taken back.
        if action == "adopt":
            await local_jobs.open_handover(server_id, spec["local"])
        else:
            await local_jobs.close_handover(server_id)
        await local_jobs.quiesce(server_id=server_id)
        try:
            await local_jobs.approve_manifest(local, str(intake_id), observed=True)
        except Exception:
            await local_jobs.close_handover(server_id)
            if not stopped:
                await local_jobs.resume(server_id=server_id)
            raise
        if stopped:  # 관리자가 먼저 멈춰 둔 서버는 판을 바꿔도 멈춘 채로 둔다
            await db.execute("INSERT INTO local_run_stops(server_id,user_token,device_id) VALUES(%s,'','') ON CONFLICT DO NOTHING", (server_id,))
        commit = row["commit_sha"]
        before = {"commit": spec.get("version"), "intake_id": spec["intake_id"]}
        contract = doc["contracts"].setdefault(server_id, {"tools": {}})
        stage_tools(spec, contract, str(intake_id), observed)
        spec.update(local=local, version=commit, intake_id=str(intake_id), provenance=row.get("provenance") or {})
        if license_id := ((row.get("provenance") or {}).get("license") or {}).get("spdx"):
            spec["license"] = license_id
        stated = risk_tier.assess((spec.get("risk_assessment") or {}).get("input"))
        if stated["status"] == "ok":
            spec["risk_assessment"] = {**spec["risk_assessment"], **{k: stated[k] for k in ("tier", "score", "floors", "input_sha256", "version")}}
        replaced_version = contract.get("server_version")
        # The new revision's own server version becomes the approved one (POL-O-09 compares it), the per-tool hashes stay:
        # a tool whose definition changed is held until its new definition is approved (stage 1 「정의 변경 검토」).
        version = observed["version"] if observed else (await previous_version(server_id, rev)) or replaced_version
        if contract:
            contract["package"] = f"{spec['package']}@{commit}"
            if version:
                contract["server_version"] = version
        doc["history"].append({"type": f"revision-{action}", "server_id": server_id, "rev": rev, "commit": commit, "from": before,
                               "actor": actor, "at": datetime.now(UTC).isoformat(timespec="seconds")})
        registry.save_runtime(doc)
        await registry.sync()
        # The approved security baseline (POL-O-09) holds the manifest's source: the adopted revision is the approved one
        # now, or the server is held as changed the moment it switches (:443, a real new commit).
        from . import baseline
        await db.execute("UPDATE mcp_servers SET approved_security=%s WHERE id=%s", (Jsonb(baseline.profile(server_id)), server_id))
        linked, pattern = registry.source_ref(spec), f"%/intake-{intake_id}-%"
        await db.execute("DELETE FROM supply_chain_reports WHERE source_ref=%s AND report_path LIKE %s", (linked, pattern))
        await db.execute(
            """INSERT INTO supply_chain_reports(scanner, scanner_version, source_ref, report_path, status, critical_count,
                                                high_count, medium_count, vuln_db_updated_at, summary)
               SELECT scanner, scanner_version, %s, report_path, status, critical_count, high_count, medium_count,
                      vuln_db_updated_at, summary FROM supply_chain_reports WHERE source_ref=%s AND report_path LIKE %s""",
            (linked, row["source_ref"], pattern))
        await db.execute("UPDATE mcp_intake_requests SET updated_at=now() WHERE id=%s", (intake_id,))
        if version:
            await db.execute("UPDATE mcp_tools SET approved_server_version=%s WHERE server_id=%s", (version, server_id))
    try:
        status = (await core.refresh_catalog(server_id))["status"]
    except Exception:  # 관찰 PC가 꺼져 있으면 다음 주기에 다시 읽는다
        LOG.warning("catalog refresh after %s of %s failed", action, server_id, exc_info=True)
        status = (await db.fetch_one("SELECT status FROM mcp_servers WHERE id=%s", (server_id,)) or {}).get("status")
    synchronizer = getattr(core, "litellm_sync", None)
    if synchronizer is not None:
        await synchronizer.enqueue(server_id)
    return {"server_id": server_id, "commit_sha": commit, "generation": local["manifest"]["approval"]["generation"], "status": status,
            "tools": observed and {**observed["tools"], "server_version": observed["version"]}, "replaced_version": replaced_version}


async def previous_version(server_id: str, rev: int) -> str | None:
    """The server version a previous revision ran with, kept when it was replaced (promote)."""
    row = await db.fetch_one("SELECT tools FROM mcp_server_revisions WHERE server_id=%s AND rev=%s", (server_id, rev))
    return ((row or {}).get("tools") or {}).get("server_version")


async def probe(server_id: str, intake_id: str) -> dict:
    """Run the candidate on the observing PC under its own ID (initialize and tools/list), never under the server's ID:
    that approval is the running revision's until the switch. Returns its version and the tool changes against the
    server's approved contract."""
    row = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s", (intake_id,))
    signed = ((row or {}).get("evidence") or {}).get("revision_probe")
    spec = (registry.runtime()["servers"].get(server_id) or {})
    if not row or not signed or not spec.get("local"):
        raise ValueError("새 판을 관찰 PC에서 확인할 서명이 없습니다. 다시 채택하세요.")
    probe_id = intake_proposal.server_id(row)
    # The applicant's active PC, rebound when the one recorded at registration is gone (a reinstalled kit is a new
    # device): the same rule as an intake's observation (local_jobs.applicant_device).
    observer = await local_jobs.applicant_device(row["submitted_by"], str(intake_id))
    local = local_jobs.local_block(signed["manifest"], signed["signature"], observer, probe_id)
    token = local_jobs.registering.set(local)
    try:
        await local_jobs.approve_manifest(local, str(intake_id))
        found = await upstream.discover(local_jobs.PREFIX + probe_id)
    except Exception as exc:
        raise ValueError(f"새 판이 관찰 PC에서 시작되지 않아 운영 판을 그대로 둡니다: {str(exc)[:200]}") from exc
    finally:
        local_jobs.registering.reset(token)
        await db.execute("DELETE FROM local_approvals WHERE server_id=%s", (probe_id,))
    if not found.get("tools"):
        raise ValueError("새 판이 관찰 PC에서 도구 목록을 내놓지 않아 운영 판을 그대로 둡니다.")
    approved = (registry.runtime()["contracts"].get(server_id) or {}).get("tools") or {}
    from .core import _definition
    definitions = {tool["name"]: _definition(tool) for tool in found["tools"]}
    if len(definitions) != len(found["tools"]) or not all(definitions):
        raise ValueError("새 판의 도구 이름이 비었거나 서로 겹칩니다.")
    now = {name: registry.tool_hashes(tool) for name, tool in definitions.items()}
    return {"version": found.get("version") or "", "definitions": definitions, "tools": {
        "added": sorted(set(now) - set(approved)), "removed": sorted(set(approved) - set(now)),
        "changed": sorted(name for name in set(now) & set(approved)
                          if {k: v for k, v in now[name].items() if k in approved[name]} != approved[name])}}
