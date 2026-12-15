"""Address and purpose through approval, registration and both catalogs in an isolated lab."""
import os
from contextlib import ExitStack
from unittest.mock import AsyncMock, Mock, patch

import httpx

from app import agent_service as console, alert_delivery, core, db, main, mcp_facade, org_units, registry, supplier_reputation, upstream
from app import intake_proposal, local_jobs, local_sources, review
from app.core import canonical_hash
from psycopg.types.json import Jsonb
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


async def local_approval(client, post, row, found):
    # Use a pinned, already-scanned source and model only the external publication and PC transport.
    rid = row["id"]
    tools = found["tools"]
    renamed = row["display_name"] == "renamed"
    scanned = [dict(t, name="previous_name") if renamed and t["name"] == "save" else t for t in tools]
    await db.execute(
        """UPDATE mcp_intake_requests SET status='VALIDATED',commit_sha=%s,validated_at=now(),source_ref='lab@1',
                  evidence=evidence || %s, provenance=%s WHERE id=%s""",
        ("c" * 40, Jsonb({"source_tools": scanned}), Jsonb({"artifact": {"sha256": "1" * 64}}), rid))
    grant = {"manifest": {"approval": {"generation": 1}}, "observer_device": "pc1",
             "manifest_sha256": "2" * 64, "signature": "test"}
    with ExitStack() as stack:
        def stub(module, name, result, sync=False):
            stack.enter_context(patch.object(module, name, (Mock if sync else AsyncMock)(return_value=result)))

        stub(console, "collect_proposal_provenance", ({"artifact": {"sha256": "1" * 64}}, None))
        stub(console, "publish_internal_repo", ("https://git.lab/repo", {"match": True, "sha256": "1" * 64}))
        stub(review, "intake_gate", {"ok": True, "blockers": []})
        stub(intake_proposal, "managed_source_spec", {"source": {"runtime": "python"}}, True)
        stub(local_sources, "source_errors", [], True)
        stub(console, "signed_local_run", grant)
        stub(local_jobs, "applicant_device", "pc1")
        stub(local_jobs, "local_block", grant, True)
        stub(local_jobs, "approve_manifest", None)
        stub(local_jobs, "_device", {"local_uid": 1001})
        stub(core, "discover_for_registration", dict(found, catalog_hash=canonical_hash(tools)))
        path = f"/{rid}/source-approve"
        scope = {"audience": "departments", "audience_org_ids": [row["requested_org"]["id"]]}
        await post(dict(scope, blocked_tools=["unknown"]), path, 422)
        requested = ["previous_name" if renamed else "save"]
        await post(dict(scope, blocked_tools=requested), path)
        async def inventory():
            return [r for r in (await client.get("/api/mcp-catalog/unregistered")).json()["servers"] if r["id"] == rid]
        items = await inventory()
        assert len(items) == 1 and items[0]["connecting"] and items[0]["blocked_tools"] == requested
        assert items[0]["departments"] == ["Lab"]
        # A dynamic public name may differ from the static tool. No running registration
        # until the administrator maps the block; preserve the original approval and audience.
        await core.provision_managed_sources()
        if renamed:
            assert (await inventory())[0]["connection_error"]
            fix = f"/{rid}/pending-blocks"
            updated = {"observed_tools": ["lookup", "save"], "blocked_tools": ["save"]}
            with patch.object(console, "current_identity", AsyncMock(return_value=PERSON)):
                await post(updated, fix, 403)
            await post(dict(updated, observed_tools=["lookup"]), fix, 409)
            await post(dict(updated, blocked_tools=["absent"]), fix, 422)
            await post(updated, fix)
            await post(updated, fix, 409)
            await core.provision_managed_sources()
        linked = await db.fetch_one("SELECT registered_server_id,evidence->>'managed_source_error' AS error"
                                    " FROM mcp_intake_requests WHERE id=%s", (rid,))
        sid = linked["registered_server_id"]
        assert sid and not await inventory(), linked
        assert registry.server(sid)["blocked_tools"] == ["save"] and not registry.usable(sid, "outside")
        await check_lists(sid, {"lookup"})
        await core.set_tool_blocked(sid, "save", False, "root")
        await check_lists(sid, {"lookup", "save"})
        await core.set_tool_blocked(sid, "save", True, "root")
        await check_lists(sid, {"lookup"})


async def check():
    await apply_schema()
    await add_principal("root", "admin")
    await add_principal("staff", department="Lab")
    await add_principal("outside", department="Sales")
    await org_units.migrate_departments()
    units = {u["name"]: u["id"] for u in await org_units.units()}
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
            for index, expand in enumerate((False, True)):
                request = dict(REQUEST, endpoint_url=f"https://docs.example.test/org{index}", requested_org_id=units["Lab"])
                with patch.object(console, "current_identity", AsyncMock(return_value=PERSON)):
                    await post(dict(request, requested_org_id=units["Sales"]), status=422)
                    assert (await client.get("/api/mcp-catalog/unregistered")).status_code == 403
                    row = (await post(request))["request"]
                rid = row["id"]
                assert row["requested_org"] == {"id": units["Lab"], "name": "Lab"}
                assert any(r["id"] == rid for r in (await client.get("/api/mcp-catalog/unregistered")).json()["servers"])
                prefix = f"/{rid}/"
                out = await post({}, prefix + "approval-preview")
                report = (await client.get(f"/api/mcp-requests/{rid}/report")).json()
                assert report["criteria"]["stars"] == supplier_reputation.STARS
                assert report["request"]["requested_org"] == row["requested_org"]
                body = {"proposal_sha256": out["proposal_sha256"], "blocked_tools": ["save", "save"]}
                if expand:
                    body["audience"] = "all"
                approve = prefix + "approve-and-register"
                await post(dict(body, blocked_tools=["missing"]), approve, 422)
                result = await post(body, approve)
                sid = result["server_id"]
                assert result["status"] == "READY" and set(result["tools"]) == {"lookup", "save"}
                assert registry.server(sid)["blocked_tools"] == ["save"]
                assert registry.usable(sid, "outside") == expand
                assert registry.usable(sid, "staff")
                await check_lists(sid, {"lookup"})
                assert not any(r["id"] == rid for r in (await client.get("/api/mcp-catalog/unregistered")).json()["servers"])
                assert not (await db.fetch_one("SELECT enabled FROM mcp_tools WHERE server_id=%s AND name='save'", (sid,)))["enabled"]
                await core.set_tool_blocked(sid, "save", False, "root")
                await check_lists(sid, {"lookup", "save"})
                await core.set_tool_blocked(sid, "save", True, "root")
                await check_lists(sid, {"lookup"})
            with patch.object(console, "current_identity", AsyncMock(return_value=PERSON)):
                local = await post({"repository_url": "https://github.com/lab/local", "purpose": REQUEST["purpose"],
                                    "requested_org_id": units["Lab"]})
            await local_approval(client, post, local["request"], found)
            with patch.object(console, "current_identity", AsyncMock(return_value=PERSON)):
                renamed = await post({"repository_url": "https://github.com/lab/renamed", "purpose": REQUEST["purpose"],
                                      "requested_org_id": units["Lab"]})
            await local_approval(client, post, renamed["request"], found)
    print("Remote and local intake, audience, inventory, blocks and catalogs passed.")
    return 0


if __name__ == "__main__":
    run(check)
