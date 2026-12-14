"""A restarted policy engine leaves dead keep-alive sockets in the gateway's pool. The first decision request on one
must not turn an approved call into a fail-closed block: a dropped connection is sent once more, a timeout is not.
The egress allow list is kept for a short time and survives a failed read."""
from __future__ import annotations

import asyncio
from unittest.mock import patch

import httpx

from app import core
from termination_lab_support import Checks

CHECKS = Checks("policy engine resend")


class Pool:
    def __init__(self, failures):
        self.failures = list(failures)
        self.sent = 0

    async def request(self, method, url, **kwargs):
        self.sent += 1
        if self.failures:
            raise self.failures.pop(0)
        return httpx.Response(200, json={"result": {"allowed_hosts": ["docs.example.com"]}}, request=httpx.Request(method, url))


async def main() -> int:
    pool = Pool([httpx.RemoteProtocolError("Server disconnected without sending a response.")])
    with patch.object(core, "_opa", lambda: pool):
        doc = await core.opa_document("egress")
    CHECKS.ok("a dropped connection is sent once more", doc == {"allowed_hosts": ["docs.example.com"]} and pool.sent == 2, sent=pool.sent)

    pool = Pool([httpx.ReadTimeout("slow"), httpx.ReadTimeout("slow")])
    with patch.object(core, "_opa", lambda: pool):
        doc = await core.opa_document("egress")
    CHECKS.ok("a timeout is not retried", doc is None and pool.sent == 1, sent=pool.sent)

    pool = Pool([httpx.ConnectError("refused"), httpx.ConnectError("refused")])
    with patch.object(core, "_opa", lambda: pool):
        try:
            await core._opa_send("POST", core.OPA_URL, json={"input": {}})
            raised = False
        except httpx.ConnectError:
            raised = True
    CHECKS.ok("an engine that stays down still fails (two attempts only)", raised and pool.sent == 2, sent=pool.sent)

    core._egress_cache.update(at=0.0, hosts=None)
    pool = Pool([])
    with patch.object(core, "_opa", lambda: pool):
        first = await core.egress_allowed("https://docs.example.com/mcp")
        again = await core.egress_allowed("https://docs.example.com/mcp")
    CHECKS.ok("the allow list is read once within its lifetime", first and again and pool.sent == 1, sent=pool.sent)

    core._egress_cache["at"] = 0.0  # expired
    pool = Pool([httpx.ReadTimeout("down")])
    with patch.object(core, "_opa", lambda: pool):
        kept = await core.egress_allowed("https://docs.example.com/mcp")
        other = await core.egress_allowed("https://elsewhere.example.org/mcp")
    CHECKS.ok("a failed read keeps the last allow list", kept is True and other is False)

    core._egress_cache.update(at=0.0, hosts=None)
    pool = Pool([httpx.ReadTimeout("down")])
    with patch.object(core, "_opa", lambda: pool):
        nothing = await core.egress_allowed("https://docs.example.com/mcp")
    CHECKS.ok("with no copy at all a remote destination is not allowed", nothing is False)
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
