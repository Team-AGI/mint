"""Exercise the managed-source tool lifecycle with a real registry and an isolated PostgreSQL database."""
from __future__ import annotations

import asyncio
import uuid
from unittest.mock import AsyncMock, patch

from app import core, db, registry, source_revisions, tool_sunset
from termination_lab_support import Checks, apply_schema

checks = Checks("로컬 판 채택과 개별 도구 승인")
SID = "test-source-" + uuid.uuid4().hex[:8]


def definition(name):
    return core._definition({"name": name, "description": name, "input_schema": {
        "type": "object", "properties": {"query": {"type": "string"}}}, "annotations": {"readOnlyHint": True}})


async def rows():
    return {r["name"]: r for r in await db.fetch_all("SELECT * FROM mcp_tools WHERE server_id=%s", (SID,))}


async def main():
    await apply_schema()
    old, new = str(uuid.uuid4()), str(uuid.uuid4())
    await db.execute("""INSERT INTO mcp_intake_requests(id,submitted_by,display_name,repository_url,
        requested_transport,purpose,status) VALUES (%s,'staff','search','https://example.test/search',
        'stdio','시험 자료 조회','APPROVED')""", (new,))
    existing = {name: definition(name) for name in ("get_index", "get_blocked", "get_detail")}
    approved = {name: registry.tool_hashes(t) for name, t in existing.items()}
    doc = registry.runtime()
    spec = doc["servers"][SID] = {
        "intake_id": old, "display_name": "search", "endpoint": "local:" + SID, "deployment": "local",
        "source_url": "https://example.test/search", "supplier": "test", "package": SID, "version": "b" * 40,
        "local": {"manifest": {"source": {"commit": "b" * 40}}}, "tools": {k: "r" for k in existing},
        "blocked_tools": ["get_blocked"], "tool_reviews": {k: {"purpose": "조회", "action": "r"} for k in existing},
        "reviewed_definitions": existing.copy(), "parameter_constraints": {}}
    contract = doc["contracts"][SID] = {"tools": approved.copy(), "server_version": "2.0"}
    live = {**existing, "get_detail": {**existing["get_detail"], "description": "상세 설명 추가"},
            "get_summary": definition("get_summary")}
    source_revisions.stage_tools(spec, contract, new, {"definitions": live})
    spec["intake_id"] = new
    registry.save_runtime(doc)
    await registry.sync()
    before = await rows()
    checks.ok("그대로인 도구만 기존 승인 유지", before["get_index"]["enabled"]
              and before["get_index"]["approved_schema_hash"] == approved["get_index"]["schema_sha256"])
    checks.ok("기존 관리자 차단 유지", not before["get_blocked"]["enabled"])
    checks.ok("추가 도구는 승인 전 비활성", not before["get_summary"]["enabled"]
              and not before["get_summary"]["approved_schema_hash"]
              and "get_summary" not in registry.reviewed_tools(SID) and "get_summary" not in registry.approved_tools(SID))
    checks.ok("변경된 정의를 덮어쓰지 않음",
              before["get_detail"]["approved_description_hash"] == approved["get_detail"]["description_sha256"])
    catalog = {"version": "2.0", "protocol_version": "2025-06-18", "tools": list(live.values())}

    async def approve(intake_id=new):
        return await core.approve_tool(SID, "get_summary", "직원에게 요약 조회 허용", "admin", intake_id)

    with patch.object(core, "_discover", AsyncMock(return_value=catalog)), patch.object(tool_sunset, "approve_review", AsyncMock()):
        for stale in (None, old):
            try:
                await approve(stale)
            except ValueError as exc:
                checks.ok("판 정보 누락 또는 오래된 승인 창 거부", "새로고침" in str(exc))
            else:
                checks.ok("현재 판 확인 필수", False)
        with patch.object(core, "_discover", AsyncMock(side_effect=TimeoutError())):
            try:
                await approve()
            except core.ToolCatalogUnavailable:
                checks.ok("관찰 PC 응답이 없으면 승인 보류", not (await rows())["get_summary"]["enabled"])
            else:
                checks.ok("PC 응답 전 승인 금지", False)
        with (patch.object(core.baseline, "security_changes", AsyncMock(return_value=[])),
              patch.object(core.ops_response, "catalog_alerts", AsyncMock()),
              patch.object(core.ops_response, "contain_drift", AsyncMock()),
              patch("app.alert_delivery.notify_review", AsyncMock())):
            report = await core.refresh_catalog(SID)
            findings = report["findings"]
            checks.ok("추가 도구 탐지와 기존 도구 변경 제한 분리",
                      any(f.get("added") == ["get_summary"] for f in findings)
                      and set(core.selective.restricted_tools(findings)) == {"get_detail"}
                      and not (await rows())["get_summary"]["enabled"])
        view = await core.revision_changes(SID)
        changes = {x["tool"]: x for x in view["changes"]}
        checks.ok("로컬 정의 비교에서 추가와 변경 구분", view["source_review"]
                  and {k: v["change"] for k, v in changes.items()} == {"get_summary": "added", "get_detail": "changed-approved"})
        checks.ok("이전 설명 보존", changes["get_detail"]["old"]["description"] == "get_detail")
        for key, value in [("description", "다른 정의"), ("output_schema", {"type": "object"}),
                           ("annotations", {"destructiveHint": True})]:
            with patch.dict(live["get_summary"], {key: value}):
                try:
                    await approve()
                except ValueError:
                    checks.ok("승인 직전 변경 거부 " + key, not (await rows())["get_summary"]["enabled"])
                else:
                    checks.ok("바뀐 도구 승인 금지 " + key, False)
        approved_tool = await approve()
        checks.ok("제안한 읽기 행위로 승인", approved_tool["action"] == "r")
        await registry.sync()
        after = await rows()
        summary = after["get_summary"]
        checks.ok("재동기화 뒤 호출 허용과 계약 유지", summary["enabled"] and "get_summary" in registry.reviewed_tools(SID)
                  and summary["approved_description_hash"] == registry.tool_hashes(live["get_summary"])["description_sha256"])
        checks.ok("개별 승인 뒤 다른 보류와 차단 유지", not after["get_blocked"]["enabled"]
                  and set(x["tool"] for x in (await core.revision_changes(SID))["changes"]) == {"get_detail"})
    doc = registry.runtime()
    source_revisions.stage_tools(doc["servers"][SID], doc["contracts"][SID], old, None)
    doc["servers"][SID]["intake_id"] = old
    registry.save_runtime(doc)
    await registry.sync()
    checks.ok("되돌리면 추가 도구 권한 제거", "get_summary" not in await rows() and "get_summary" not in registry.approved_tools(SID))
    return checks.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
