"""QA-UX-001·003·007 against isolated PostgreSQL.

A remote request carries the tool contract read at submission, so the review list rates it on the same basis the
approval screen does, before anyone opens it. A connector report listing nothing is recorded as a report, so the
console can tell 「no report」 from 「nothing reported」.
"""
from __future__ import annotations

import asyncio
import json
import os
import uuid

os.environ.setdefault("OTEL_SDK_DISABLED", "true")

import httpx2  # noqa: E402

from app import agent_service, connectors, db, intake_proposal, risk_tier, upstream  # noqa: E402
from termination_lab_support import Checks, apply_schema  # noqa: E402

CHECKS = Checks("신청 계약 기준 위험 등급·도구 조회 실패 사유·커넥터 보고 시각(QA-UX-001·003·007)")
TOOL = {"name": "resolve-library-id", "description": "Resolves a library name", "annotations": {"readOnlyHint": True},
        "input_schema": {"type": "object", "properties": {"libraryName": {"type": "string"}}}}


async def remote_request(evidence: dict) -> dict:
    request_id = uuid.uuid4()
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose,
                  status, intake_kind, endpoint_url, risk_input, requested_tools, repository_path, evidence)
           VALUES (%s,'ux-user','ux-remote','','streamable-http','공개 문서 검색 도구의 사용 흐름을 시험합니다.',
                   'HOLD','remote-endpoint',%s,%s,%s,'',%s)""",
        (request_id, f"https://{request_id.hex[:8]}.example.test/mcp", json.dumps({"data_class": "nonimportant"}),
         json.dumps([TOOL["name"]]), json.dumps(evidence)))
    rows = await agent_service.with_risk(await db.fetch_all("SELECT * FROM mcp_intake_requests WHERE id=%s", (request_id,)))
    return rows[0]


async def main() -> int:
    await apply_schema()
    collected = await remote_request({"intake_contract": {"server_name": "lab", "version": "1.0", "catalog_hash": "0" * 64,
                                                          "tools": [TOOL]}})
    expected = risk_tier.assess(intake_proposal.risk_input(collected, [TOOL]))
    CHECKS.ok("수집한 계약으로 승인 화면과 같은 등급 산정",
              collected["risk"]["status"] == "ok" and collected["risk"]["tier"] == expected["tier"] and collected["risk"]["defaulted"],
              risk=collected["risk"], expected=expected.get("tier"))
    bare = await remote_request({})
    CHECKS.ok("근거가 없으면 산정하지 않음", bare["risk"]["status"] != "ok" and not bare["risk"]["defaulted"], risk=bare["risk"])

    count = "SELECT count(*) AS n, coalesce(sum(items), 0) AS items FROM harness_reports WHERE workstation='ux-pc'"
    CHECKS.ok("보고 전에는 보고 기록 없음", (await db.fetch_one(count))["n"] == 0)
    await connectors.ingest("ux-user", "ux-pc", ["claude", "codex"], [])
    reported = await db.fetch_one(count)
    CHECKS.ok("항목이 없는 보고도 하네스별로 기록", reported["n"] == 2 and reported["items"] == 0, reported=reported)
    await connectors.ingest("ux-user", connectors.DEVICE_PREFIX + "ux-revoked", ["claude"], [])
    CHECKS.ok("폐기된 장치의 보고는 보고 엔드포인트 수에서 뺌", (await connectors.reported_endpoints())["pcs"] == 1,
              reports=await connectors.reported_endpoints())

    # QA-UX-001: a failed tool lookup says why, from the status a plain initialize gets (no network here).
    answers = {"auth": (401, "text/plain"), "page": (422, "text/html"), "down": (503, "text/html"), "mcp": (200, "text/event-stream")}
    upstream._client = lambda timeout, headers, endpoint, internal: httpx2.AsyncClient(transport=httpx2.MockTransport(
        lambda request: httpx2.Response(answers[request.url.host.split(".")[0]][0],
                                        headers={"content-type": answers[request.url.host.split(".")[0]][1]})))
    reasons = {key: await upstream.discovery_failure(f"https://{key}.example.test/mcp", ExceptionGroup("x", [RuntimeError("sdk")]))
               for key in answers}
    reasons["dns"] = await upstream.discovery_failure("https://dns.example.test/mcp", ExceptionGroup("x", [OSError("gaierror")]))
    CHECKS.ok("도구 조회 실패 사유 구분",
              "인증이 필요한" in reasons["auth"] and "MCP 서버 주소가 아닙니다" in reasons["page"]
              and "오류로 응답" in reasons["down"] and "도구 목록을 받지 못했습니다" in reasons["mcp"]
              and reasons["dns"] == upstream.UNREACHABLE, reasons=reasons)
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
