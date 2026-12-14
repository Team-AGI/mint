"""Address and purpose through approval, registration and both catalogs in an isolated lab."""
import os
from unittest.mock import AsyncMock, patch

import httpx

from app import agent_service as console, alert_delivery, core, main, mcp_facade, registry, supplier_reputation, upstream
from termination_lab_support import add_principal, apply_schema, run

ROOT = {"principal": "root", "user_id": "root", "roles": ["admin"]}
PERSON = {"principal": "staff", "user_id": "staff", "roles": ["employee"]}
REQUEST = {"endpoint_url": "https://docs.example.test/mcp", "purpose": "문서를 검색하고 요약 내용을 저장합니다."}


async def gateway(path, authorization, method="GET", body=None, timeout=15):
    if path == "/api/registry":
        return registry.catalog()
    if path == "/api/registry/intake-discover":
        return await main.registry_intake_discover(main.RegistryDiscover(**body), ROOT)
    if path == "/api/registry/discover":
        return await main.registry_discover(main.RegistryDiscover(**body), ROOT)
    assert path == "/api/registry/servers"
    return await main.registry_register(main.RegistryRegister(**body), ROOT)


async def check_lists(sid, expected):
    listed = next(s for s in (await console.list_approved_mcp(PERSON))["servers"] if s["server_id"] == sid)
    assert {t["name"] for t in listed["tools"]} == expected, listed
    assert {t.name for t in await mcp_facade._approved_tools("employee", sid, "staff")} == expected


async def check():
    await apply_schema()
    await add_principal("root", "admin")
    await add_principal("staff")
    tools = [{"name": name, "description": name, "input_schema": {"type": "object", "properties": {}},
              "output_schema": None, "annotations": {"readOnlyHint": name == "lookup"}} for name in ("lookup", "save")]
    tools[1]["description"] = "Save health reports"
    found = {"advertised_name": "documents", "version": "1", "protocol_version": "2025-06-18", "tools": tools}
    with patch.dict(os.environ, ROOT_SOLO_APPROVAL="1"), \
            patch.object(console, "current_identity", AsyncMock(return_value=ROOT)), \
            patch.object(console, "gateway_proxy", gateway), \
            patch.object(alert_delivery, "notify_review", AsyncMock()), \
            patch.object(supplier_reputation, "investigate", AsyncMock(return_value={"grade": "trusted"})), \
            patch.object(upstream, "discover", AsyncMock(return_value=found)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=console.app), base_url="http://lab") as client:
            async def post(body, suffix="", status=200):
                result = await client.post("/api/mcp-requests" + suffix, json=body)
                assert result.status_code == status, result.text
                return result.json()

            for invalid in ([], ["unknown"], ["lookup", "unknown"], None):
                await post(dict(REQUEST, requested_tools=invalid), status=422)
            for transport in ("stdio", "sse"):
                await post(dict(REQUEST, requested_transport=transport), status=422)
            repo = await post({"repository_url": "https://github.com/lab/sample", "purpose": REQUEST["purpose"]})
            assert repo["request"]["requested_transport"] == "stdio" and repo["request"]["status"] == "VALIDATION_QUEUED"
            for malformed in ([], [tools[0], tools[0]], [dict(tools[0], name=" ")]):
                found["tools"] = malformed
                await post(REQUEST, status=422)
            found["tools"] = tools

            for index, (submit, approval, expected) in enumerate([
                ({}, {}, {"lookup", "save"}),
                ({"intake_kind": "remote-endpoint", "requested_tools": ["lookup"]}, {}, {"lookup"}),
                ({}, {"tools": ["save"]}, {"save"}),
            ]):
                endpoint = REQUEST["endpoint_url"] + str(index)
                if not index:
                    endpoint = "https://" + ("a" * 60 + ".") * 2 + "example.test/" + "b" * 300
                row = (await post(dict(REQUEST, endpoint_url=endpoint, **submit)))["request"]
                assert row["requested_transport"] == "streamable-http"
                prefix = f"/{row['id']}/"
                out = await post({}, prefix + "approval-preview")
                scope = set(submit.get("requested_tools", ["lookup", "save"]))
                assert {t["name"] for t in out["request"]["evidence"]["intake_contract"]["tools"]} == scope
                assert set(out["proposal"]["tools"]) == scope
                if "save" in scope:
                    assert out["proposal"]["risk"]["tier"] == "very_high"
                # The reviewer sees each tool's action, risk and policies from the first look (list and report).
                listed = next(r for r in (await client.get("/api/mcp-requests")).json()["requests"] if r["id"] == row["id"])
                reported = (await client.get(f"/api/mcp-requests/{row['id']}/report")).json()["request"]
                for review in (listed["tool_review"], reported["tool_review"]):
                    by_name = {t["name"]: t for t in review["tools"]}
                    assert set(by_name) == scope, review
                    if "save" in scope:
                        save = by_name["save"]
                        assert save["action"] == "w" and save["risk"] in ("medium", "high"), save
                        assert any("POL-I-03" in f["policies"] for f in save["findings"]), save
                        assert any(f["code"] == "personal" for f in save["findings"]), save
                    if "lookup" in scope:
                        assert by_name["lookup"]["action"] == "r", by_name["lookup"]
                body = {"proposal_sha256": out["proposal_sha256"], **approval}
                approve = prefix + "approve-and-register"
                for invalid in ([], ["save" if submit else "unknown"], None):
                    await post(dict(body, tools=invalid), approve, 422)
                found["tools"] = tools + [dict(tools[0], name="extra")]
                await post(body, approve, 409)
                found["tools"] = tools
                result = await post(body, approve)
                assert result["status"] == "READY" and set(result["tools"]) == expected, result
                sid = result["server_id"]
                await check_lists(sid, expected)
                if "save" in expected:
                    await core.set_tool_blocked(sid, "save", True, "root")
                    await check_lists(sid, expected - {"save"})
    print("Remote intake, approved MCP list and gateway tools passed.")
    return 0


if __name__ == "__main__":
    run(check)
