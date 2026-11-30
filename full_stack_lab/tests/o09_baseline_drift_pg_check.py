"""POL-O-09: a changed server version or security setting is a change of the approved baseline.

Schema and description stay identical in every case below; only the version or one security
setting moves. No MCP endpoint is called: discovery is replaced by a fixed answer."""
from __future__ import annotations

import uuid
from unittest.mock import patch

from app import baseline, core, db, registry, selective, upstream, user_credentials
from app.contract import canonical_hash
from termination_lab_support import (
    Checks,
    add_principal,
    apply_schema,
    call_payload,
    mint,
    run,
    signing_keys,
)

CHECKS = Checks("POL-O-09 baseline drift")
TOKEN = "o09-user"
TOOL = {"name": "read", "description": "read a page", "input_schema": {"type": "object", "properties": {}},
        "output_schema": None, "annotations": None}
SPECS: dict[str, dict] = {}
ANSWER = {"version": "1.2.0"}


async def fake_discover(_server_id):
    return {"advertised_name": "lab", "version": ANSWER["version"], "protocol_version": "2025-06-18", "tools": [TOOL]}


async def server(name: str, spec: dict | None = None) -> str:
    server_id = f"{name}-{uuid.uuid4().hex[:6]}"
    SPECS[server_id] = {"endpoint": f"https://{server_id}.example.com/mcp", "transport": "streamable-http",
                        "deployment": "provider", **(spec or {})}
    await db.execute(
        """INSERT INTO mcp_servers(id, display_name, transport, endpoint, source_url, source_ref, supplier, status, status_reason)
           VALUES (%s,%s,'streamable-http',%s,'https://example.test','lab','lab','READY','lab')""",
        (server_id, server_id, SPECS[server_id]["endpoint"]))
    await db.execute(
        """INSERT INTO mcp_tools(server_id,name,action,enabled,approved_description_hash,observed_description_hash,
                                 approved_schema_hash,observed_schema_hash,approved_server_version,observed_server_version)
           VALUES (%s,'read','r',true,%s,%s,%s,%s,'1.2.0','1.2.0')""",
        (server_id, canonical_hash(TOOL["description"]), canonical_hash(TOOL["description"]),
         canonical_hash(TOOL["input_schema"]), canonical_hash(TOOL["input_schema"])))
    return server_id


async def refresh(server_id: str, version: str = "1.2.0") -> dict:
    ANSWER["version"] = version
    return await core.refresh_catalog(server_id)


async def contract(server_id: str) -> dict:
    return await core._contract(server_id, "read")


async def call(server_id: str) -> dict:
    _header, claims = mint(TOKEN)
    return await core.execute_call(call_payload(TOKEN, server_id, "read", {}, claims))


async def version_only() -> None:
    sid = await server("o09-version")
    first = await refresh(sid)
    CHECKS.ok("same version: READY and baseline matches",
              first["status"] == "READY" and (await contract(sid))["baseline_match"], status=first["status"])
    moved = await refresh(sid, "1.3.0")
    snap = await db.fetch_one("SELECT * FROM catalog_snapshots WHERE server_id=%s ORDER BY id DESC LIMIT 1", (sid,))
    changes = (await contract(sid))["baseline_changes"]
    CHECKS.ok("version only: detected as drift", moved["status"] == "DRIFT"
              and any(f["type"] == "baseline-drift" for f in moved["findings"]), status=moved["status"])
    CHECKS.ok("version only: reason names both versions", changes == ["서버 판본 1.2.0 → 1.3.0"], changes=changes)
    CHECKS.ok("version only: the tool is restricted", not selective.available(snap, "read"),
              restricted=snap["restricted_tools"])
    verdict = await call(sid)
    CHECKS.ok("version only: the call is blocked as POL-O-09",
              verdict["decision"] == "Block" and verdict["policy_id"] == "POL-O-09" and "1.3.0" in verdict["reason"],
              policy=verdict.get("policy_id"), reason=verdict.get("reason"))
    done = await core.approve_baseline(sid, "o09-admin", "판본 변경 검토 완료")
    after = await refresh(sid, "1.3.0")
    CHECKS.ok("approved change: READY again and no longer stopped by POL-O-09",
              after["status"] == "READY" and (await contract(sid))["baseline_match"]
              and (await call(sid)).get("policy_id") != "POL-O-09", changed=done["changed"])
    event = await db.fetch_one(
        "SELECT actor FROM approval_events WHERE target_id=%s AND kind='baseline-reapprove'", (sid,))
    CHECKS.ok("approval is on the record", bool(event) and event["actor"] == "o09-admin")


async def security_setting(name: str, mutation, expect: str, spec: dict | None = None, via_call: bool = True) -> None:
    sid = await server(name, spec)
    await refresh(sid)
    recorded = (await db.fetch_one("SELECT approved_security FROM mcp_servers WHERE id=%s", (sid,)))["approved_security"]
    CHECKS.ok(f"{name}: settings recorded at approval", bool(recorded), security=recorded)
    with mutation:
        moved = await refresh(sid)
        changes = (await contract(sid))["baseline_changes"]
        CHECKS.ok(f"{name}: detected while schema and version stay the same",
                  moved["status"] == "DRIFT" and any(expect in change for change in changes),
                  status=moved["status"], changes=changes)
        if via_call:
            verdict = await call(sid)
            CHECKS.ok(f"{name}: the call is blocked as POL-O-09",
                      verdict["decision"] == "Block" and verdict["policy_id"] == "POL-O-09", policy=verdict.get("policy_id"))
        await core.approve_baseline(sid, "o09-admin", "설정 변경 검토 완료")
        after = await refresh(sid)
        CHECKS.ok(f"{name}: the approved change is the new baseline",
                  after["status"] == "READY" and (await contract(sid))["baseline_match"], status=after["status"])


async def legacy_server() -> None:
    sid = await server("o09-legacy")
    none = (await db.fetch_one("SELECT approved_security FROM mcp_servers WHERE id=%s", (sid,)))["approved_security"] is None
    c = await contract(sid)
    row = await db.fetch_one("SELECT approved_security FROM mcp_servers WHERE id=%s", (sid,))
    event = await db.fetch_one("SELECT 1 FROM approval_events WHERE target_id=%s AND kind='baseline-adopted'", (sid,))
    CHECKS.ok("legacy server: first observation is adopted, not blocked, and recorded",
              none and c["baseline_match"] and bool(row["approved_security"]) and bool(event))
    result = await refresh(sid)
    CHECKS.ok("legacy server: stays READY after adoption", result["status"] == "READY", status=result["status"])
    unversioned = await server("o09-unversioned")
    await db.execute("UPDATE mcp_tools SET approved_server_version=NULL WHERE server_id=%s", (unversioned,))
    result = await refresh(unversioned, "9.9.9")
    CHECKS.ok("a server with no recorded version takes the first one it reports",
              result["status"] == "READY" and (await contract(unversioned))["baseline_match"], status=result["status"])


async def build_id_opt_out() -> None:
    sid = await server("o09-build", {"version_tracking": "build"})
    await refresh(sid)
    moved = await refresh(sid, "build-4471")
    CHECKS.ok("a hosted server declared as reporting build ids keeps carrying its approval",
              moved["status"] == "READY" and (await contract(sid))["baseline_match"], status=moved["status"])


async def main() -> int:
    # Release numbers are compared; build ids from different pods of one hosted release are not.
    for approved, observed, changed in (("4.0.2", "4.0.2", False), ("4.0.2", "4.0.3", True), ("1.2.0", "1.2.0-rc.1", True),
                                        ("1.2.3+abc", "1.2.3+def", False), ("v2.1", "2.1.0", False),
                                        ("remote-1a2b3c", "remote-9f8e7d", False), ("1.0.0", "remote-abc", False)):
        CHECKS.ok(f"판본 비교 {approved} → {observed}",
                  bool(baseline.version_change({}, approved, observed)) is changed)
    signing_keys()
    await apply_schema()
    await add_principal(TOKEN)

    async def allowed(_endpoint):
        return True

    patch.object(registry, "server", lambda sid: SPECS.get(sid)).start()
    patch.object(registry, "servers", lambda: SPECS).start()
    patch.object(registry, "runtime_endpoints", lambda: set()).start()
    patch.object(registry, "allowed_principals", lambda _sid: None).start()
    patch.object(core, "_discover", fake_discover).start()
    patch.object(core, "egress_allowed", allowed).start()
    patch.object(core.disposal, "blocked", lambda **_: False).start()

    await CHECKS.case("version only", version_only())
    await CHECKS.case("authentication mode", security_setting(
        "o09-auth", patch.object(upstream, "credential_choice", lambda *_a, **_k: ({}, "operator")),
        "인증 방식 변경 (없음 → 정적 토큰)"))
    await CHECKS.case("oauth scope", security_setting(
        "o09-scope", patch.object(user_credentials, "DEVICE_SCOPES", "repo read:org read:user admin:org"),
        "OAuth 요청 범위 변경", {"endpoint": "https://api.githubcopilot.com/mcp"}, via_call=False))
    await CHECKS.case("tls verification", security_setting(
        "o09-tls", patch.object(upstream, "TLS_VERIFY", False), "TLS 검증 설정 변경", via_call=False))
    await CHECKS.case("legacy", legacy_server())
    await CHECKS.case("build id", build_id_opt_out())
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
