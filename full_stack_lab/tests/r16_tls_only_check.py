"""POL-R-16: remote MCP connections are encrypted only; no call path accepts plaintext or unverified TLS."""
from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path
from unittest.mock import patch

from app import destination, registry, upstream
from termination_lab_support import Checks

CHECKS = Checks("POL-R-16 TLS only")
APP = Path(__file__).resolve().parent.parent / "gateway" / "app"


def rejected(endpoint: str) -> bool:
    try:
        destination.registration_endpoint(endpoint)
    except ValueError:
        return True
    return False


async def session_refused(endpoint: str) -> str | None:
    try:
        async with upstream.session(endpoint, principal="r16-user"):
            return None
    except destination.PlaintextBlocked as exc:
        return exc.policy_id


async def main() -> int:
    CHECKS.ok("http address is refused at registration", rejected("http://mcp.example.com/mcp"))
    CHECKS.ok("http address with a bare host name is refused at registration", rejected("http://mcp-lab:8000/mcp"))
    CHECKS.ok("https address is accepted", not rejected("https://mcp.example.com/mcp"))
    with patch.object(registry, "runtime_endpoints", lambda: set()):
        for endpoint in ("http://mcp.example.com/mcp", "http://10.0.0.5:8000/mcp"):
            CHECKS.ok(f"plaintext connection is refused before any network use: {endpoint}",
                      await session_refused(endpoint) == "POL-R-16")
    with patch.object(registry, "runtime_endpoints", lambda: {"http://mcp-lab:8000/mcp"}):
        CHECKS.ok("a registered bare-host http endpoint is refused too",
                  await session_refused("http://mcp-lab:8000/mcp") == "POL-R-16")
    client = upstream._client(5, {}, "https://mcp.example.com/mcp", False)
    CHECKS.ok("redirects are not followed (no plaintext downgrade)", client.follow_redirects is False)
    await client.aclose()
    with patch.object(upstream, "TLS_VERIFY", False):
        try:
            upstream._client(5, {}, "https://mcp.example.com/mcp", False)
            refused = False
        except destination.PlaintextBlocked:
            refused = True
    CHECKS.ok("switching certificate verification off refuses the connection", refused)
    pattern = re.compile(r"verify\s*=\s*False|CERT_NONE|_create_unverified_context")
    offenders = [p.name for p in APP.glob("*.py") if pattern.search(p.read_text(encoding="utf-8"))]
    CHECKS.ok("no code path in the gateway disables certificate verification", not offenders, files=offenders)
    return CHECKS.finish()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
