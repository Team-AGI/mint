"""POL-E-22: a completed write sent again is answered from its stored result and runs once.

Run through runpg.sh. Real: PostgreSQL, core.execute_call, dispatch.record, call_replays. Test hooks
(named here): the policy decision, the upstream send (a fake that counts what reached the document),
the registry lookup and the input scans are replaced; they are not what is under test.
"""
from __future__ import annotations

import asyncio
import uuid
from unittest.mock import patch

from app import (
    call_replay,
    classify,
    core,
    db,
    dispatch,
    endpoint_plane,
    mcp_facade,
    pac,
    privacy,
    registry,
    secret_scan,
)
from termination_lab_support import Checks, add_principal, add_server, apply_schema, run

CHECKS = Checks("POL-E-22 replay of completed writes")
SERVER, WRITE, READ = "e22-doc", "append_line", "document_changes"
ALICE, BOB = "e22-alice", "e22-bob"
document: list[str] = []
sends = {"n": 0}


async def fake_upstream(server_id, tool, arguments, approval_id, principal, dispatch_state, pac_payload, laps, **_):
    refused = await dispatch.record(dispatch_state["request_id"], dispatch_state["action"], approval_id,
                                    idempotency_key=pac_payload.get("idempotency_key"))
    if refused:
        raise core.DispatchRejected("duplicate", core.local_verdict("P-RATE-003", "Block", "중복"))
    dispatch_state["upstream_attempted"] = True
    sends["n"] += 1
    if tool == WRITE:
        document.append(arguments["line"])
    return {"content": [{"type": "text", "text": f"changes={len(document)} line={arguments.get('line')}"}], "is_error": False}


async def allow(_input):
    return core.local_verdict("P-ALLOW-LAB", "Allow", "허용")


async def nothing(*_a, **_k):
    return []


async def none(*_a, **_k):
    return None


async def empty(*_a, **_k):
    return {}


async def zero(*_a, **_k):
    return 0


async def call(token, line, key=None, tool=WRITE):
    payload = {"server_id": SERVER, "tool": tool, "arguments": {"line": line}, "user_token": token,
               "client": {"agent": "lab"}, "idempotency_key": key}
    return await core.execute_call(payload)


def fingerprint(line, tool=WRITE):
    return core.canonical_hash({"server": SERVER, "tool": tool, "arguments": {"line": line}})


async def broken(*_a, **_k):
    raise RuntimeError("store down")


async def scenarios() -> None:
    s = uuid.uuid4().hex[:6]
    first = await call(ALICE, f"a-{s}", key=f"a-{s}")
    second = await call(ALICE, f"a-{s}", key=f"a-{s}")
    CHECKS.ok("first write runs", first["upstream_executed"] and first["decision"] == "Allow", outcome=first["policy_id"],
              reason=first["reason"], error=first.get("error"))
    CHECKS.ok("the same write again returns the stored answer without a send",
              second["policy_id"] == "POL-E-22" and second["decision"] == "Allow" and second["result"] == first["result"]
              and not second["upstream_attempted"] and not second["upstream_executed"], second=second["policy_id"])
    CHECKS.ok("the document changed once", document.count(f"a-{s}") == 1 and sends["n"] == 1, sends=sends["n"])
    row = await db.fetch_one("SELECT * FROM decisions WHERE request_id=%s", (second["request_id"],))
    CHECKS.ok("the ledger names the original request and keeps no body",
              row["result_preview"].get("replay_of") == first["request_id"] and "changes=" not in str(row["result_preview"])
              and row["policy_id"] == "POL-E-22" and not row["upstream_executed"] and not row["upstream_attempted"])
    CHECKS.ok("reservation released after the replay", (await db.fetch_one(
        "SELECT count(*) n FROM call_reservations WHERE user_token=%s AND released_at IS NULL", (ALICE,)))["n"] == 0)

    k1 = await call(ALICE, f"k-{s}", key=f"key-{s}")
    k2 = await call(ALICE, f"k-{s}", key=f"key-{s}")
    CHECKS.ok("explicit key: same arguments replay", k2["policy_id"] == "POL-E-22" and k2["result"] == k1["result"]
              and document.count(f"k-{s}") == 1)
    before = sends["n"]
    conflict = await call(ALICE, f"other-{s}", key=f"key-{s}")
    CHECKS.ok("explicit key with other arguments is blocked and returns no stored answer",
              conflict["decision"] == "Block" and conflict["policy_id"] == "POL-E-22" and conflict.get("result") is None
              and sends["n"] == before and f"other-{s}" not in document, outcome=conflict["policy_id"])
    CHECKS.ok("the conflict reason tells what to do", "새 식별자" in conflict["reason"])

    other = await call(BOB, f"a-{s}")
    CHECKS.ok("another principal with the same arguments runs separately",
              other["upstream_executed"] and other["policy_id"] != "POL-E-22" and document.count(f"a-{s}") == 2)
    bob_key = await call(BOB, f"k-{s}", key=f"key-{s}")
    CHECKS.ok("another principal with the same key runs separately", bob_key["upstream_executed"])

    repeat = await call(ALICE, f"k-{s}", key=f"new-{s}")
    CHECKS.ok("a distinct key starts new work with identical arguments",
              repeat["upstream_executed"] and document.count(f"k-{s}") == 3)
    started = asyncio.Event()
    release = asyncio.Event()

    async def held_upstream(*args, **kwargs):
        started.set()
        await release.wait()
        return await fake_upstream(*args, **kwargs)

    line = f"concurrent-{s}"
    with patch.object(core, "_call_upstream", held_upstream):
        running = asyncio.create_task(call(ALICE, line, key=f"running-{s}"))
        try:
            await asyncio.wait_for(started.wait(), timeout=5)
            concurrent = await asyncio.wait_for(call(ALICE, line, key=f"concurrent-{s}"), timeout=5)
            rendered = mcp_facade._render(concurrent)
            CHECKS.ok("identical in-flight work produces a wait message with no additional send",
                      concurrent["policy_id"] == "P-RATE-003"
                      and concurrent["reason"] == dispatch.IN_PROGRESS_REASON
                      and "[MCP Gateway · 실행 중" in rendered.content[0].text
                      and not concurrent["upstream_attempted"] and line not in document)
        finally:
            release.set()
            await asyncio.wait_for(running, timeout=5)
    following = await call(ALICE, line, key=f"concurrent-{s}")
    CHECKS.ok("a blocked caller can start the same work once the active request settles",
              following["upstream_executed"] and document.count(line) == 2)

    u = f"u-{s}"
    await call(ALICE, u)
    await db.execute("DELETE FROM call_replays WHERE user_token=%s AND fingerprint=%s", (ALICE, fingerprint(u)))
    await db.execute("UPDATE dispatch_intents SET state='uncertain' WHERE user_token=%s AND fingerprint=%s",
                     (ALICE, fingerprint(u)))
    unsettled = await call(ALICE, u)
    CHECKS.ok("an unsettled earlier call is not run again and not answered",
              unsettled["decision"] == "Block" and unsettled["policy_id"] == "P-RATE-003"
              and not unsettled["upstream_attempted"] and document.count(u) == 1,
              outcome=unsettled["policy_id"])

    t = f"t-{s}"
    await call(ALICE, t, key=t)
    await db.execute("UPDATE call_replays SET expires_at=now()-interval '1 second' WHERE fingerprint=%s", (fingerprint(t),))
    await db.execute("UPDATE dispatch_intents SET resolved_at=now()-make_interval(secs => %s) WHERE fingerprint=%s",
                     (dispatch.IDEMPOTENCY_TTL_SECONDS + 1, fingerprint(t)))
    again = await call(ALICE, t, key=t)
    CHECKS.ok("after the retention period the request runs again", again["upstream_executed"] and document.count(t) == 2)
    await db.execute("UPDATE call_replays SET expires_at=now()-interval '1 second' WHERE user_token=%s", (BOB,))
    await call_replay.cleanup()
    CHECKS.ok("expired rows are removed", (await db.fetch_one(
        "SELECT count(*) n FROM call_replays WHERE user_token=%s", (BOB,)))["n"] == 0)

    r1 = await call(ALICE, "x", tool=READ)
    r2 = await call(ALICE, "x", tool=READ)
    CHECKS.ok("reads run every time and store nothing", r1["upstream_executed"] and r2["upstream_executed"]
              and r2["policy_id"] != "POL-E-22" and (await db.fetch_one(
                  "SELECT count(*) n FROM call_replays WHERE tool_name=%s", (READ,)))["n"] == 0)

    with patch.object(call_replay, "keep", broken):
        f1 = await call(ALICE, f"f-{s}", key=f"f-{s}")
    f2 = await call(ALICE, f"f-{s}", key=f"f-{s}")
    CHECKS.ok("a store failure leaves the original answer and the retry stays blocked",
              f1["upstream_executed"] and f1["decision"] == "Allow" and f2["decision"] == "Block"
              and document.count(f"f-{s}") == 1)

    g1 = await call(ALICE, f"g-{s}", key=f"g-{s}")
    with patch.object(call_replay, "lookup", broken):
        g2 = await call(ALICE, f"g-{s}", key=f"g-{s}")
    CHECKS.ok("a lookup failure blocks only that retry", g1["upstream_executed"] and g2["decision"] == "Block"
              and document.count(f"g-{s}") == 1)

    CHECKS.ok("meta key forms", [call_replay.explicit_key(m) for m in (
        {"idempotency_key": "a"}, {"idempotencyKey": "b"}, {"io.modelcontextprotocol/idempotency-key": "c"}, {"x": 1}, None)]
        == ["a", "b", "c", None, None])


async def main() -> int:
    await apply_schema()
    for token in (ALICE, BOB):
        await add_principal(token)
    await add_server(SERVER)
    for tool, action in ((WRITE, "w"), (READ, "r")):
        await db.execute(
            """INSERT INTO mcp_tools(server_id,name,action,enabled,approved_schema_hash,observed_schema_hash,
                      approved_description_hash,observed_description_hash)
               VALUES (%s,%s,%s,true,'s','s','d','d') ON CONFLICT (server_id,name) DO NOTHING""", (SERVER, tool, action))
    await db.execute("INSERT INTO catalog_snapshots(server_id,catalog_hash,tool_count,exact_match) VALUES (%s,'lab',2,true)",
                     (SERVER,))
    real = classify.classify

    def classified(server, tool, arguments, user):
        cls = real(server, tool, arguments, user)
        cls.action = "w" if tool == WRITE else "r"
        return cls

    spec = {"id": SERVER, "endpoint": "http://mcp-lab:8000/mcp", "deployment": "provider", "tool_reviews": {}}
    with (patch.object(classify, "classify", classified), patch.object(core, "_policy", allow),
          patch.object(core, "_call_upstream", fake_upstream), patch.object(core, "_contract", empty),
          patch.object(core, "policy_ledger", none), patch.object(registry, "server", lambda _s: spec),
          patch.object(registry, "permits", lambda *_a: True), patch.object(registry, "allowed_principals", lambda _s: []),
          patch.object(endpoint_plane, "shadow_count_for", zero), patch.object(endpoint_plane, "shadow_listener_count_for", zero),
          patch.object(endpoint_plane, "managed_failure", none),
          patch.object(pac, "build", empty), patch.object(secret_scan, "labels", nothing),
          patch.object(privacy, "analyze", nothing), patch.object(core, "_sequence_flags", nothing),
          patch.object(core, "_flow_sources", nothing)):
        await CHECKS.case("scenarios", scenarios())
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
