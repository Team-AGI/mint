"""POL-R-21: a consent names the provider and address the employee was shown and covers that server only.

Runs under runpg.sh (isolated PostgreSQL). The real consent module and user_consents table; the registry
entry is a stand-in whose endpoint the test changes.
"""
from __future__ import annotations

import asyncio
from unittest.mock import patch

from app import consent, db
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("POL-R-21 consent covers the shown server")
USER, SERVER, TOOL = "r21-user", "r21-wiki", "read_page"
REVIEW = {"purpose": "사내 문서 조회", "asset": "문서", "action": "r", "destinations": [], "inputs": None,
          "mask": False, "grade": "nonimportant", "accepts_from": [], "consent": True}
SPEC = {"endpoint": "https://mcp.wiki.example.com/mcp", "supplier": "Wiki Example"}


async def rows():
    return await db.fetch_all("SELECT id, status, server_terms, server_hash FROM user_consents WHERE user_token=%s ORDER BY id",
                              (USER,))


async def main() -> int:
    await apply_schema()
    spec = dict(SPEC)
    with patch.object(consent.registry, "server", lambda server_id: spec):
        reason = await consent.missing(USER, SERVER, TOOL, "nonimportant", REVIEW)
        first = await rows()
        CHECKS.ok("no consent: a request waits and the call is refused", bool(reason) and len(first) == 1
                  and first[0]["status"] == "PENDING")
        shown = first[0]["server_terms"]
        CHECKS.ok("the request records the provider and the address shown", shown == {
            "provider": "Wiki Example", "address": "https://mcp.wiki.example.com/mcp", "kind": "remote"}, shown=shown)
        listed = await consent.mine(USER)
        CHECKS.ok("the employee's consent list carries them for the screen", listed[0]["server_terms"] == shown)
        await consent.decide(first[0]["id"], USER, "grant")
        CHECKS.ok("after consent the call is covered", await consent.missing(USER, SERVER, TOOL, "nonimportant", REVIEW) is None)
        async with db.transaction() as connection:
            covered = await consent.for_dispatch(connection, USER, SERVER, TOOL, "nonimportant", REVIEW)
        CHECKS.ok("the dispatch lock finds the grant", covered is not None)

        spec["endpoint"] = "https://mcp.other.example.net/mcp"
        async with db.transaction() as connection:
            stale = await consent.for_dispatch(connection, USER, SERVER, TOOL, "nonimportant", REVIEW)
        CHECKS.ok("a grant for the old address is not used at dispatch", stale is None)
        reason = await consent.missing(USER, SERVER, TOOL, "nonimportant", REVIEW)
        after = await rows()
        CHECKS.ok("a changed address needs consent again", bool(reason) and after[0]["status"] == "PENDING"
                  and after[0]["server_terms"]["address"] == "https://mcp.other.example.net/mcp", rows=[dict(r) for r in after])
        events = await db.fetch_all("SELECT reason FROM approval_events WHERE kind='user-consent' AND outcome='rejected'")
        CHECKS.ok("the lapse is recorded", any("제공자 또는 주소" in (e["reason"] or "") for e in events))
        await consent.decide(after[0]["id"], USER, "grant")
        CHECKS.ok("consent to the new address covers it", await consent.missing(USER, SERVER, TOOL, "nonimportant", REVIEW) is None)

        spec["supplier"] = "Another Vendor"
        CHECKS.ok("a changed provider needs consent again", bool(await consent.missing(USER, SERVER, TOOL, "nonimportant", REVIEW)))

        # A consent given before this release has no recorded server: it is kept and takes the current one.
        await db.execute("DELETE FROM user_consents WHERE user_token=%s", (USER,))
        await db.execute(
            """INSERT INTO user_consents(user_token, server_id, tool_name, grade, terms_hash, purpose, terms, status,
                                         decided_at, expires_at)
               VALUES (%s,%s,%s,'nonimportant',%s,'',%s,'GRANTED',now(),now()+interval '30 days')""",
            (USER, SERVER, TOOL, consent.terms_hash(REVIEW), "{}"))
        CHECKS.ok("an earlier consent without a recorded server still covers the call",
                  await consent.missing(USER, SERVER, TOOL, "nonimportant", REVIEW) is None)
        legacy = await rows()
        CHECKS.ok("and now names the server it covers", legacy[0]["server_hash"] == consent.server_hash(SERVER)
                  and legacy[0]["server_terms"]["provider"] == "Another Vendor")

        local = {"endpoint": "stdio", "source_url": "https://github.com/example/time-mcp", "supplier": ""}
        with patch.object(consent.registry, "server", lambda server_id: local):
            CHECKS.ok("a PC-run server is shown by its source", consent.server_terms(SERVER) == {
                "provider": "github.com", "address": "https://github.com/example/time-mcp", "kind": "local"})
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
