"""POL-E-20 against isolated PostgreSQL: execute_call asks the requester to confirm deleting, sharing and
sending calls, and runs only the request the requester confirmed. The upstream is a counter, the policy
engine a stub; the gateway, the ledger and the confirmation store are the production code.
"""
from __future__ import annotations

import asyncio
import os
from contextlib import ExitStack
from unittest.mock import AsyncMock, patch
from uuid import UUID

os.environ.setdefault("OTEL_SDK_DISABLED", "true")

from fastapi import HTTPException  # noqa: E402

from app import agent_service, core, db, endpoint_plane, self_confirm  # noqa: E402
from termination_lab_support import Checks, add_principal, add_server, apply_schema, run  # noqa: E402

CHECKS = Checks("POL-E-20 self confirmation")
SERVER = "e20-server"
OWNER, OTHER, ADMIN = "e20-owner", "e20-other", "e20-admin"
TOOLS = {"get_note": "r", "delete_note": "w", "share_note": "w", "post_note": "w", "list_notes": "w"}
SPEC = {"endpoint": "http://mcp-lab:8000/mcp", "data_class": "nonimportant", "tools": TOOLS, "tool_reviews": {}}

state = {"upstream": 0, "policy": "allow", "mode": "enforce"}


async def policy(_input):
    if state["policy"] == "down":
        raise ConnectionError("policy engine unreachable")
    return core.local_verdict("P-AUTHZ-ALLOW-001", "Allow", "허용")


async def upstream(*args, **kwargs):
    state["upstream"] += 1
    return {"content": [{"type": "text", "text": "ok"}], "is_error": False}


async def mode():
    return state["mode"]


def patches() -> ExitStack:
    stack = ExitStack()
    reg = core.registry
    stack.enter_context(patch.object(reg, "server", lambda _: SPEC))
    stack.enter_context(patch.object(reg, "allowed_principals", lambda _: None))
    stack.enter_context(patch.object(reg, "permits", lambda allowed, token: True))
    stack.enter_context(patch.object(reg, "approved_tools", lambda _: dict(TOOLS)))
    stack.enter_context(patch.object(reg, "catalog_version", lambda: "e20"))
    stack.enter_context(patch.object(reg, "pinned_protocol", lambda _: None))
    stack.enter_context(patch.object(endpoint_plane, "managed_failure", AsyncMock(return_value=None)))
    for name, value in {"_policy": policy, "_call_upstream": upstream, "enforcement_mode": mode,
                        "policy_ledger": AsyncMock(), "_contract": AsyncMock(return_value={"lifecycle": "OPERATING", "enabled": True}),
                        "_sequence_flags": AsyncMock(return_value=[]), "_flow_sources": AsyncMock(return_value=[]),
                        "_relationship_scope": AsyncMock(return_value={}),
                        "_inspected_result": AsyncMock(return_value=({"content": [{"type": "text", "text": "ok"}], "is_error": False}, []))}.items():
        stack.enter_context(patch.object(core, name, value))
    stack.enter_context(patch.object(core.pac, "build", AsyncMock(return_value={})))
    stack.enter_context(patch.object(core.privacy, "analyze", AsyncMock(return_value=[])))
    stack.enter_context(patch.object(core.secret_scan, "labels", AsyncMock(return_value=[])))
    stack.enter_context(patch.object(core.tool_sunset, "check", AsyncMock(return_value={})))
    stack.enter_context(patch.object(core.tool_sunset, "call_verdict", lambda _: None))
    return stack


async def call(tool: str, arguments: dict, user: str = OWNER) -> dict:
    return await core.execute_call({"server_id": SERVER, "tool": tool, "arguments": arguments, "user_token": user,
                                    "client": {"agent": "lab"}, "transport_claims": {}})


async def rows(user: str = OWNER) -> list[dict]:
    return await db.fetch_all("SELECT * FROM self_confirmations WHERE user_token=%s ORDER BY created_at", (user,))


async def events(kind: str) -> list[dict]:
    return await db.fetch_all("SELECT * FROM approval_events WHERE kind=%s ORDER BY id", (kind,))


async def reset() -> None:
    await db.execute("DELETE FROM self_confirmations")
    state.update(upstream=0, policy="allow", mode="enforce")


async def main_flow() -> None:
    args = {"path": "/notes/q4.txt"}
    # Reads and the ordinary write flow never ask.
    await reset()
    read = await call("get_note", {"id": "1"})
    CHECKS.ok("read runs without a confirmation", read["decision"] == "Allow" and state["upstream"] == 1 and not await rows(),
              decision=read["decision"], upstream=state["upstream"])
    listing = await call("list_notes", {"folder": "a"})
    CHECKS.ok("an ordinary write with no delete, share or outside recipient runs without a confirmation",
              listing["decision"] == "Allow" and state["upstream"] == 2 and not await rows())

    await reset()
    first = await call("delete_note", args)
    pending = await rows()
    CHECKS.ok("delete is not executed before confirmation (upstream 0)",
              first["decision"] == "Block" and first["policy_id"] == "POL-E-20" and state["upstream"] == 0
              and "본인 확인이 필요합니다" in first["reason"] and len(pending) == 1 and pending[0]["status"] == "PENDING",
              decision=first["decision"], policy=first["policy_id"], reason=first["reason"])
    CHECKS.ok("the response names the confirmation and the screen address",
              first.get("confirmation_id") == str(pending[0]["id"]) and "#/my?t=confirm" in self_confirm.confirm_url())
    again = await call("delete_note", args)
    CHECKS.ok("the same request before confirmation points at the existing request, not a new one",
              len(await rows()) == 1 and again.get("confirmation_id") == first.get("confirmation_id"))
    shown = pending[0]["display"]
    CHECKS.ok("the screen data carries target, tool and readable arguments",
              pending[0]["target"] and shown["arguments"][0] == {"name": "path", "value": "/notes/q4.txt"}, display=shown)

    done = await self_confirm.decide(str(pending[0]["id"]), OWNER, "confirm")
    CHECKS.ok("the requester confirms", done.get("status") == "CONFIRMED", done=done)
    ran = await call("delete_note", args)
    CHECKS.ok("the confirmed request runs once", ran["decision"] == "Allow" and ran["upstream_executed"] and state["upstream"] == 1,
              decision=ran["decision"], upstream=state["upstream"])
    second = await call("delete_note", args)
    # The identical request again is answered with the first run's result (POL-E-22) or refused; it never runs again.
    CHECKS.ok("the same confirmation does not run a second time (one-use)",
              ((second["decision"] == "Block" and second["policy_id"] == "POL-E-20")
               or (second["policy_id"] == "POL-E-22" and not second["upstream_executed"]))
              and state["upstream"] == 1 and (await rows())[0]["status"] == "USED",
              decision=second["decision"], policy=second["policy_id"])
    kinds = [e["kind"] for e in await db.fetch_all("SELECT kind FROM approval_events WHERE kind LIKE 'self-confirm%' ORDER BY id")]
    CHECKS.ok("request, confirmation and use are in the ledger", {"self-confirm", "self-confirm-use"} <= set(kinds), kinds=kinds)
    await call("delete_note", {"path": "/notes/q5.txt", "body": "BODY-TEXT-NOT-FOR-LEDGER"})
    kept = await db.fetch_one("SELECT scope FROM approval_events WHERE kind='self-confirm' ORDER BY id DESC LIMIT 1")
    leaked = await db.fetch_one("SELECT count(*) AS n FROM approval_events WHERE scope::text LIKE %s", ("%BODY-TEXT%",))
    CHECKS.ok("the ledger carries the target and the hash, not the argument text",
              leaked["n"] == 0 and kept["scope"]["target"] == "/notes/q5.txt" and len(kept["scope"]["arguments_sha256"]) == 64,
              scope=kept["scope"])


async def changed_after_confirmation() -> None:
    await reset()
    await call("delete_note", {"path": "/a.txt", "force": False})
    row = (await rows())[0]
    await self_confirm.decide(str(row["id"]), OWNER, "confirm")
    changed = await call("delete_note", {"path": "/a.txt", "force": True})
    open_rows = await rows()
    CHECKS.ok("one changed argument after confirmation does not run and opens a new request",
              changed["decision"] == "Block" and changed["policy_id"] == "POL-E-20" and state["upstream"] == 0
              and "달라" in changed["reason"] and len(open_rows) == 2
              and sorted(r["status"] for r in open_rows) == ["CONFIRMED", "PENDING"], statuses=[r["status"] for r in open_rows])
    CHECKS.ok("the mismatch is in the ledger", len(await events("self-confirm-mismatch")) == 1)
    original = await call("delete_note", {"path": "/a.txt", "force": False})
    CHECKS.ok("the originally confirmed request still runs as confirmed", original["decision"] == "Allow" and state["upstream"] == 1)
    await db.execute("DELETE FROM self_confirmations")
    await call("delete_note", {"path": "/a.txt"})
    await self_confirm.decide(str((await rows())[0]["id"]), OWNER, "confirm")
    other_target = await call("delete_note", {"path": "/b.txt"})
    CHECKS.ok("a different target is a different request", other_target["decision"] == "Block" and state["upstream"] == 1)


async def whose_confirmation() -> None:
    await reset()
    first = await call("share_note", {"id": "9", "with": "x@mint.local"})
    cid = first["confirmation_id"]
    forbidden = []
    for actor in (ADMIN, OTHER):
        result = await self_confirm.decide(cid, actor, "confirm")
        forbidden.append(result.get("forbidden") is True)
    CHECKS.ok("an administrator and another employee cannot confirm", all(forbidden) and (await rows())[0]["status"] == "PENDING")
    CHECKS.ok("each attempt is recorded as refused",
              len([e for e in await events("self-confirm") if e["outcome"] == "refused"]) == 2)
    blocked = await call("share_note", {"id": "9", "with": "x@mint.local"})
    CHECKS.ok("after those attempts the call still does not run", blocked["decision"] == "Block" and state["upstream"] == 0)
    statuses = []
    for actor in (ADMIN, OTHER):
        with patch.object(agent_service, "current_identity", AsyncMock(return_value={"principal": actor, "roles": ["admin" if actor == ADMIN else "employee"]})):
            try:
                await agent_service.decide_self_confirmation(UUID(cid), agent_service.SelfConfirmDecision(decision="confirm"), "Bearer x")
                statuses.append(200)
            except HTTPException as exc:
                statuses.append(exc.status_code)
    CHECKS.ok("the console endpoint answers 403 to them", statuses == [403, 403], statuses=statuses)
    with patch.object(agent_service, "current_identity", AsyncMock(return_value={"principal": OTHER, "roles": ["employee"]})):
        listed = await agent_service.my_self_confirmations("Bearer x")
    CHECKS.ok("another employee's list does not show it", listed["confirmations"] == [])
    with patch.object(agent_service, "current_identity", AsyncMock(return_value={"principal": OWNER, "roles": ["employee"]})):
        listed = await agent_service.my_self_confirmations("Bearer x")
        done = await agent_service.decide_self_confirmation(UUID(cid), agent_service.SelfConfirmDecision(decision="confirm"), "Bearer x")
    CHECKS.ok("the requester sees and confirms it through the endpoint", len(listed["confirmations"]) == 1 and done["status"] == "CONFIRMED")
    mine = await call("share_note", {"id": "9", "with": "x@mint.local"})
    theirs = await call("share_note", {"id": "9", "with": "x@mint.local"}, user=OTHER)
    CHECKS.ok("the confirmation covers the requester's call and no one else's",
              mine["decision"] == "Allow" and theirs["decision"] == "Block" and state["upstream"] == 1)


async def lapsing_and_rejecting() -> None:
    await reset()
    await call("delete_note", {"path": "/c.txt"})
    row = (await rows())[0]
    await self_confirm.decide(str(row["id"]), OWNER, "confirm")
    await db.execute("UPDATE self_confirmations SET expires_at=now()-interval '1 second' WHERE id=%s", (row["id"],))
    late = await call("delete_note", {"path": "/c.txt"})
    states = [r["status"] for r in await rows()]
    CHECKS.ok("an expired confirmation does not run and a new request is made",
              late["decision"] == "Block" and state["upstream"] == 0 and sorted(states) == ["EXPIRED", "PENDING"], states=states)
    fresh = next(r for r in await rows() if r["status"] == "PENDING")
    await self_confirm.decide(str(fresh["id"]), OWNER, "reject")
    after = await call("delete_note", {"path": "/c.txt"})
    CHECKS.ok("a declined request does not run and asks again on the next call",
              after["decision"] == "Block" and state["upstream"] == 0
              and sorted(r["status"] for r in await rows()).count("PENDING") == 1)
    closed = False
    try:
        await self_confirm.decide(str(fresh["id"]), OWNER, "confirm")
    except ValueError:
        closed = True
    CHECKS.ok("a declined request cannot be confirmed afterwards", closed)


async def outage_and_monitoring() -> None:
    await reset()
    await call("delete_note", {"path": "/d.txt"})
    await self_confirm.decide(str((await rows())[0]["id"]), OWNER, "confirm")
    state["policy"] = "down"
    down = await call("delete_note", {"path": "/d.txt"})
    CHECKS.ok("with the policy engine down the confirmed call does not run and the confirmation is kept",
              down["decision"] == "Block" and state["upstream"] == 0 and (await rows())[0]["status"] == "CONFIRMED")
    state["policy"] = "allow"
    state["mode"] = "monitor"
    await db.execute("DELETE FROM self_confirmations")
    watched = await call("delete_note", {"path": "/e.txt"})
    CHECKS.ok("in monitoring mode the obligation stays: no confirmation, no execution",
              watched["decision"] == "Block" and watched["policy_id"] == "POL-E-20" and state["upstream"] == 0)
    CHECKS.ok("POL-E-20 is among the verdicts monitoring never relaxes", "POL-E-20".startswith(core.ALWAYS_ENFORCED))
    await self_confirm.decide(str((await rows())[0]["id"]), OWNER, "confirm")
    ran = await call("delete_note", {"path": "/e.txt"})
    CHECKS.ok("in monitoring mode the confirmed call runs", ran["decision"] == "Allow" and state["upstream"] == 1)
    state["mode"] = "enforce"
    read = await call("get_note", {"id": "1"})
    CHECKS.ok("a read is untouched by all of this", read["decision"] == "Allow" and state["upstream"] == 2)


async def concurrent_use() -> None:
    await reset()
    await call("delete_note", {"path": "/f.txt"})
    await self_confirm.decide(str((await rows())[0]["id"]), OWNER, "confirm")
    results = await asyncio.gather(*(call("delete_note", {"path": "/f.txt"}) for _ in range(4)), return_exceptions=True)
    ran = [r for r in results if isinstance(r, dict) and r["decision"] == "Allow" and r.get("upstream_executed")]
    CHECKS.ok("four simultaneous requests spend one confirmation: one runs", len(ran) == 1 and state["upstream"] == 1,
              ran=len(ran), upstream=state["upstream"])


async def classification() -> None:
    from app import classify

    def op(tool, base, action="w", external=False, review=None):
        cls = classify.Classification(server="s", tool=tool, base_action=base, action=action)
        if external:
            cls.destinations.append(classify.url_destination("https://example.com/x"))
        return self_confirm.operation(cls, review or {})
    CHECKS.ok("tool names by delete, share and review flag",
              (op("deleteFile", "w"), op("remove-user", "x"), op("share_doc", "w"), op("get_thing", "w"), op("get_thing", "w", review={"confirm": True}))
              == ("delete", "delete", "share", None, "confirm"))
    CHECKS.ok("a read is never asked, whatever it is called or reaches",
              (op("delete_cache_info", "r"), op("fetch", "r", "x", external=True)) == (None, None))
    CHECKS.ok("a write to an outside recipient is an outside transfer", op("save", "w", external=True) == "transfer")
    CHECKS.ok("a review can only add the flag, never drop a read below it", op("get", "r", review={"confirm": True}) == "confirm")
    from app import review as reviewmod
    kept = reviewmod.normalize_tool_reviews({"t": "w"}, {"t": {"purpose": "purpose x", "asset": "asset", "confirm": True}}, "r")
    plain = reviewmod.normalize_tool_reviews({"t": "w"}, {"t": {"purpose": "purpose x", "asset": "asset"}}, "r")
    CHECKS.ok("the review keeps the flag only when set (existing review hashes do not move)",
              kept["t"].get("confirm") is True and "confirm" not in plain["t"])
    secret_shown = self_confirm._shown("api_key", "abc")
    long_shown = self_confirm._shown("body", "x" * 1500)
    CHECKS.ok("secret-like values are hidden and long values are cut",
              "가림" in secret_shown and long_shown.endswith("(전체 1500자)") and "ghp_" not in self_confirm._shown(
                  "note", "ghp_" + "a" * 36))


async def main() -> int:
    await apply_schema()
    for token, role in ((OWNER, "employee"), (OTHER, "employee"), (ADMIN, "admin")):
        await add_principal(token, role=role)
    await add_server(SERVER)
    with patches():
        for case in (main_flow, changed_after_confirmation, whose_confirmation, lapsing_and_rejecting,
                     outage_and_monitoring, concurrent_use, classification):
            await CHECKS.case(case.__name__, case())
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
