"""The administrator's read of one person's tool consents: only that person's rows, none for an unknown or deleted account."""
from __future__ import annotations

import asyncio
import os

os.environ.setdefault("OTEL_SDK_DISABLED", "true")

from fastapi import HTTPException  # noqa: E402

from app import agent_service, db  # noqa: E402
from termination_lab_support import Checks, add_principal, add_server, apply_schema, run  # noqa: E402

CHECKS = Checks("account consents for administrators")
SERVER = "acc-consent-server"
ADMIN = {"roles": ["admin"], "user_id": "acc-admin", "principal": "acc-admin"}


async def consent(token: str, tool: str, status: str) -> None:
    await db.execute(
        """INSERT INTO user_consents(user_token, server_id, tool_name, grade, terms_hash, purpose, status)
           VALUES (%s,%s,%s,'nonimportant',%s,'lab',%s)""", (token, SERVER, tool, f"h-{token}-{tool}", status))


async def flow() -> None:
    mine = await agent_service.account_consents("acc-one", user=ADMIN)
    CHECKS.ok("the person's consents are listed", {c["tool_name"] for c in mine["consents"]} == {"read", "write"},
              rows=[c["tool_name"] for c in mine["consents"]])
    CHECKS.ok("each row carries the status the person sees", {c["status"] for c in mine["consents"]} == {"GRANTED", "PENDING"})
    other = await agent_service.account_consents("acc-two", user=ADMIN)
    CHECKS.ok("another person's consents are not mixed in", [c["tool_name"] for c in other["consents"]] == ["read"])
    empty = await agent_service.account_consents("acc-none", user=ADMIN)
    CHECKS.ok("a person without consents gets an empty list", empty["consents"] == [])
    try:
        await agent_service.account_consents("acc-missing", user=ADMIN)
        CHECKS.ok("an unknown account is not found", False)
    except HTTPException as error:
        CHECKS.ok("an unknown account is not found", error.status_code == 404, status=error.status_code)
    await db.execute("UPDATE principals SET status='deleted' WHERE token='acc-two'")
    try:
        await agent_service.account_consents("acc-two", user=ADMIN)
        CHECKS.ok("a deleted account is not found", False)
    except HTTPException as error:
        CHECKS.ok("a deleted account is not found", error.status_code == 404, status=error.status_code)


async def main() -> int:
    await apply_schema()
    for token in ("acc-one", "acc-two", "acc-none"):
        await add_principal(token)
    await add_server(SERVER)
    await consent("acc-one", "read", "GRANTED")
    await consent("acc-one", "write", "PENDING")
    await consent("acc-two", "read", "GRANTED")
    await CHECKS.case("flow", flow())
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
