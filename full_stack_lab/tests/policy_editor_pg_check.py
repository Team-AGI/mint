"""Run on a fresh lab DB. Set OPA_URL to a test instance of the bundled policy for engine checks."""
import asyncio
import json
import os
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

from app import core, db, disposal, local_jobs, main, organization_policy, policy_editor
from app.policy_probes import self_test_cases
from termination_lab_support import APP, Checks, apply_schema, run

checks = Checks("web policy editor / gateway / OPA")


async def check():
    await apply_schema()
    baseline = json.loads((APP / "self_test_baseline.json").read_text(encoding="utf-8"))
    assert (await db.fetch_one("SELECT revision FROM policy_editor_state"))["revision"] == 0, "use an empty test DB"
    await db.execute("""INSERT INTO policy_versions(id,source_path,source_sha256,status)
                        VALUES ('editor-test','test','bundle','ACTIVE')""")

    async def local_version():
        return (await db.fetch_one("SELECT local_execution_policy_version() AS version"))["version"]

    async def local_job(state, started=False):
        return await db.fetch_one(
            """INSERT INTO local_jobs(id,device_id,server_id,manifest_sha256,manifest,signature,method,deadline,
                                      state,started_at,policy_version,control_sha256,device_epoch)
               VALUES (gen_random_uuid(),'pc','fixture','hash','{}','fixture','tools/call',now()+interval '1 minute',
                       %s,CASE WHEN %s THEN now() END,local_execution_policy_version(),'control','epoch')
               RETURNING *""", (state, started))

    async def still_current(job):
        with patch.object(disposal, "blocked", return_value=False), \
             patch.object(local_jobs, "control_generation", return_value="control"), \
             patch.object(local_jobs, "_same_control", AsyncMock(return_value=True)):
            async with db.transaction() as conn:
                return await local_jobs.current_job(conn, job, {"device_epoch": "epoch"})

    queued = await local_job("queued")
    leased = await local_job("claimed")
    running = await local_job("claimed", started=True)
    checks.ok("original bundle identity without an active edit",
              queued["policy_version"] == "bundle" and await still_current(queued))
    api = "/api/policy/editor"
    overlay = {"mode": "overlay", "rules": [
        {"base": "P-AUTHZ-ALLOW-001", "when": [{"field": "tool.name", "value": "read_text_file"}],
         "action": "Block", "name": "문서 읽기 차단"}]}
    blank = {"mode": "replace", "rules": []}
    if not os.getenv("OPA_URL"):
        # The PostgreSQL-only suite starts no engine. Exercise the real switching
        # transaction and guard independently, without contacting a default host.
        print("OPA_URL unset: database transitions only, no engine assertions")

        async def switch(action, revision, draft=None):
            request = policy_editor.Change(revision=revision, draft=draft)
            return await main.policy_editor_write(action, request, {"principal": "admin-test"})

        with patch.object(policy_editor, "verify", AsyncMock(return_value=[])):
            await switch("save", 0, overlay)
            await switch("validate", 1, overlay)
            try:
                await switch("apply", 1, overlay)
            except HTTPException as exc:
                assert exc.status_code == 409
            else:
                raise AssertionError("policy changed during local execution")
            checks.ok("active job preserves the current version and queued work",
                      (await policy_editor.state())["revision"] == 1 and await local_version() == "bundle"
                      and (await db.fetch_one("SELECT count(*) AS n FROM local_jobs WHERE stop_requested"))["n"] == 0)
            await db.execute("UPDATE local_jobs SET state='done',stopped_at=now() WHERE id=%s", (running["id"],))
            await switch("apply", 1, overlay)
            await switch("save", 2, blank)
            checks.ok("only application expires jobs and changes policy identity",
                      not await still_current(queued) and await local_version() == "bundle:web:2"
                      and (await db.fetch_one("SELECT count(*) AS n FROM local_jobs WHERE state='expired'"))["n"] == 2)
            await switch("rollback", 3)
            checks.ok("restore the deployment identity", await local_version() == "bundle")
        return checks.finish()

    replace = {"mode": "replace", "rules": [
        {"name": "문서 경보", "when": [{"field": "tool.name", "value": "read_text_file"},
                                       {"field": "tool.server", "value": "filesystem"}], "action": "Alert"},
        {"name": "그 외 차단", "when": [], "action": "Block"}]}
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")
    identity = AsyncMock(return_value={"principal": "employee", "roles": ["employee"]})
    async with client:
        with patch.object(main, "authenticated_user", identity):
            denied = await client.get(api)
            blocked = await client.post(api + "/apply", json={"revision": 0, "draft": overlay})
            checks.ok("read and write require a console administrator",
                      denied.status_code == blocked.status_code == 403
                      and identity.call_args.kwargs["require_scope"] == main.CONSOLE_SCOPE)
            identity.return_value = {"principal": "admin-test", "roles": ["admin"]}

            async def change(action, revision, draft=None, status=200):
                body = {"revision": revision}
                if draft is not None:
                    body["draft"] = draft
                res = await client.post(f"{api}/{action}", json=body)
                assert res.status_code == status, (res.status_code, res.text)
                return res.json()

            async def verdict(doc=baseline):
                return await core._policy(doc)

            saved = await change("save", 0, overlay)
            preview = await change("validate", 1, overlay)
            checks.ok("save and preview leave live allowance intact",
                      saved["state"]["revision"] == preview["state"]["revision"] == 1
                      and preview["samples"][0]["decision"] == "Block"
                      and (await verdict())["decision"] == "Allow")
            checks.ok("only committed policy is accepted by the live gateway",
                      (await verdict({**baseline, "web_policy": {**blank, "revision": 99}}))["decision"] == "Allow")
            await change("apply", 1, overlay, 409)
            checks.ok("save and preview do not stop local jobs, an unconfirmed stop rolls back the entire switch",
                      (await client.get(api)).json()["revision"] == 1 and await local_version() == "bundle"
                      and (await db.fetch_one("SELECT count(*) AS n FROM local_jobs WHERE stop_requested"))["n"] == 0)
            await db.execute("UPDATE local_jobs SET state='done',stopped_at=now() WHERE id=%s", (running["id"],))
            await change("apply", 1, overlay)
            expired = await db.fetch_all("SELECT id FROM local_jobs WHERE state='expired' AND stop_requested")
            checks.ok("activation expires queued and claimed jobs and invalidates the old policy identity",
                      {r["id"] for r in expired} == {queued["id"], leased["id"]}
                      and not await still_current(queued) and await local_version() == "bundle:web:2")
            edited = await verdict()
            checks.ok("the selected candidate changes inside OPA",
                      edited["policy_id"] == "P-AUTHZ-ALLOW-001" and edited["decision"] == "Block"
                      and edited["policy_version"] == "web-2")
            shadow = {**baseline, "principal": {**baseline["principal"], "shadow_listeners": 1}}
            other = await verdict(shadow)
            checks.ok("other priorities and conflict records survive",
                      other["policy_id"] == "MCP-SHADOW-002" and other["decision"] == "Alert"
                      and any(c["policy_id"] == "P-AUTHZ-ALLOW-001" and c["decision"] == "Block"
                              for c in other["conflicts"]))
            edited_job = await local_job("queued")
            await change("save", 2, blank)
            checks.ok("editing a new draft preserves an existing applied job",
                      await still_current(edited_job) and (await db.fetch_one(
                          "SELECT state FROM local_jobs WHERE id=%s", (edited_job["id"],)))["state"] == "queued")
            await db.execute((APP / "policy_editor.sql").read_text(encoding="utf-8"))
            state = (await client.get(api)).json()
            checks.ok("empty draft and active version survive bootstrap", state["draft"] == blank
                      and state["active"]["revision"] == 2 and (await verdict())["decision"] == "Block")
            await change("apply", 3, replace)
            live = await verdict()
            checks.ok("organisation-only first match and fallback",
                      live["decision"] == "Alert" and live["policy_id"] == "ORG-WEB-4-1"
                      and (await verdict({**baseline, "tool": {**baseline["tool"], "server": "other"}}))["decision"] == "Block")
            empty = await change("validate", 4, blank)
            checks.ok("no distribution candidates in an empty organisation policy",
                      all(sample["policy_id"] == "ORG-WEB-DEFAULT" and sample["decision"] == "Block"
                          for sample in empty["samples"]))
            examples = self_test_cases(baseline)
            results = await asyncio.gather(*(core.evaluate_policy(case["input"], None) for case in examples))
            checks.ok("the deployed bundle keeps all original self-test expectations",
                      all(all(result[key] == expected for key, expected in case["expected"].items())
                          for case, result in zip(examples, results)))
            await change("apply", 2, blank, 409)
            await change("apply", 4, {"mode": "replace", "rules": overlay["rules"]}, 422)
            await change("apply", 4, {**blank, "source": "not permitted"}, 422)
            await change("apply", 4, {"mode": "overlay", "rules": [{**overlay["rules"][0], "base": "unknown"}]}, 422)
            with patch.object(core, "OPA_URL", core.OPA_URL.replace("/mcp/authz/decision", "/missing/decision")):
                await change("apply", 4, blank, 503)
            incompatible = httpx.Response(200, json={"result": results[0]}, request=httpx.Request("POST", core.OPA_URL))
            with patch.object(core._opa(), "post", AsyncMock(return_value=incompatible)):
                await change("apply", 4, blank, 503)
            checks.ok("stale, invalid and unavailable policies do not replace live rules",
                      (await verdict()) == live and (await client.get(api)).json()["revision"] == 4)
            in_flight = await local_job("claimed", started=True)
            await change("rollback", 4, status=409)
            await change("restore", 4, status=409)
            checks.ok("rollback and restore preserve live rules until a stop is confirmed",
                      await local_version() == "bundle:web:4" and await still_current(in_flight))
            await db.execute("UPDATE local_jobs SET state='done',stopped_at=now() WHERE id=%s", (in_flight["id"],))
            await change("rollback", 4)
            checks.ok("rollback restores the exact earlier version",
                      (await verdict()) == edited and await local_version() == "bundle:web:2")
            await change("restore", 5)
            checks.ok("restore returns to the deployed bundle",
                      (await verdict())["decision"] == "Allow" and await local_version() == "bundle")
            requests = await asyncio.gather(*(client.post(api + "/save", json={"revision": 6, "draft": d})
                                              for d in (blank, overlay)))
            checks.ok("one concurrent writer wins", sorted(res.status_code for res in requests) == [200, 409])
            audits = await db.fetch_all("SELECT kind FROM approval_events WHERE kind LIKE 'policy-editor-%'")
            checks.ok("one audit per committed change", len(audits) == 7)
            checks.ok("every editor audit has a policy basis",
                      all(organization_policy.EVENT_BASIS.get(event["kind"]) for event in audits))
    return checks.finish()


if __name__ == "__main__":
    run(check)
