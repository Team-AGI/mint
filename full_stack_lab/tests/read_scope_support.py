"""Drives core.execute_call for the read-scope checks (POL-E-09, POL-E-17, POL-E-18).

Real: the call path in core.execute_call, the reservation and audit ledger in PostgreSQL, the gates under test.
Doubles: the registry's server list, the policy engine (always Allow, so only the gates under test can refuse),
the MCP dispatch (counts calls and returns a canned answer), and the inspection services (find nothing).
"""
from __future__ import annotations

import os
import sys
import time
import uuid
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.setdefault("OTEL_SDK_DISABLED", "true")
os.environ.setdefault("IDP_ISSUER", "https://gateway.lab.test")
os.environ.setdefault("ENDPOINT_GATEWAY_IPS", "127.0.0.1")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gateway"))

from app import (
    classify,
    core,
    db,
    endpoint_plane,
    pac,
    privacy,
    registry,
    secret_scan,
    tool_sunset,
    upstream,
)
from app.agent_contract import AUDIENCE, ISSUER

WINDOW_TOOL = {"enabled": True, "input_schema": {"type": "object"}}


class Lab:
    """One fake registry plus counters. `servers` maps id -> spec; `tools` maps (id, tool) -> action."""

    def __init__(self) -> None:
        self.servers: dict[str, dict] = {}
        self.schemas: dict[tuple[str, str], dict] = {}
        self.answers: dict[tuple[str, str], object] = {}
        self.dispatched: list[tuple[str, str, dict]] = []

    def add(self, server_id: str, spec: dict, tools: dict[str, str], schemas: dict[str, dict] | None = None) -> None:
        self.servers[server_id] = {"tools": tools, "endpoint": f"https://{server_id}.lab.test/mcp", "tool_reviews": {},
                                   "data_class": "nonimportant", **spec}
        for name, schema in (schemas or {}).items():
            self.schemas[(server_id, name)] = schema

    async def upstream(self, server_id, tool, arguments, *args, **kwargs):
        self.dispatched.append((server_id, tool, arguments))
        answer = self.answers.get((server_id, tool), {"content": [{"type": "text", "text": "ok"}], "is_error": False})
        return answer(arguments) if callable(answer) else answer

    async def tool_row(self, query, params=()):
        if "FROM mcp_tools" in query:
            server_id, name = params
            return {"enabled": True, "input_schema": self.schemas.get((server_id, name)),
                    "approved_server_version": "", "approved_description_hash": "", "approved_schema_hash": ""}
        return await self.real_fetch_one(query, params)

    def patches(self) -> ExitStack:
        stack = ExitStack()
        self.real_fetch_one = db.fetch_one
        stack.enter_context(patch.object(registry, "server", lambda sid: self.servers.get(sid)))
        stack.enter_context(patch.object(registry, "approved_tools", lambda sid: (self.servers.get(sid) or {}).get("tools", {})))
        stack.enter_context(patch.object(registry, "allowed_principals", lambda sid: (self.servers.get(sid) or {}).get("allowed_principals")))
        stack.enter_context(patch.object(registry, "pinned_protocol", lambda sid: None))
        stack.enter_context(patch.object(db, "fetch_one", self.tool_row))
        stack.enter_context(patch.object(tool_sunset, "check", AsyncMock(return_value={"active": True})))
        stack.enter_context(patch.object(endpoint_plane, "managed_failure", AsyncMock(return_value=None)))
        stack.enter_context(patch.object(core, "policy_ledger", AsyncMock(return_value={})))
        stack.enter_context(patch.object(core, "_contract", AsyncMock(return_value={})))
        stack.enter_context(patch.object(pac, "build", AsyncMock(return_value={})))
        stack.enter_context(patch.object(core, "_policy", AsyncMock(return_value=core.local_verdict("LAB-ALLOW", "Allow", "lab"))))
        stack.enter_context(patch.object(core, "_call_upstream", self.upstream))
        stack.enter_context(patch.object(privacy, "analyze", AsyncMock(return_value=[])))
        stack.enter_context(patch.object(secret_scan, "labels", AsyncMock(return_value=[])))
        stack.enter_context(patch.object(secret_scan, "redact_error", AsyncMock(side_effect=lambda value: value)))

        async def keep(payload, ignore=None):
            return payload, []
        stack.enter_context(patch.object(privacy, "mask_payload", keep))
        stack.enter_context(patch.object(upstream, "missing_connection", AsyncMock(return_value=False)))
        return stack

    async def call(self, token: str, server_id: str, tool: str, arguments: dict) -> dict:
        now = time.time()
        claims = {"sub": token, "iss": ISSUER, "aud": AUDIENCE, "jti": str(uuid.uuid4()), "nbf": now - 5, "exp": now + 600,
                  "scope": "mcp"}
        return await core.execute_call({"server_id": server_id, "tool": tool, "arguments": arguments, "user_token": token,
                                        "client": {"agent": "lab"}, "transport_claims": claims})

    def calls_to(self, server_id: str) -> int:
        return sum(1 for s, _, _ in self.dispatched if s == server_id)


async def add_person(token: str, email: str, department: str = "플랫폼개발팀") -> None:
    await db.execute(
        """INSERT INTO principals(token, display_name, role, department, synthetic, user_id, email, status)
           VALUES (%s,%s,'employee',%s,true,%s,%s,'active')
           ON CONFLICT (token) DO UPDATE SET email=EXCLUDED.email, department=EXCLUDED.department""",
        (token, token, department, token, email))


def local_spec(mounts: list[str] | None, source: bool = False) -> dict:
    manifest = {"mounts": [{"path": m, "mode": "ro"} for m in mounts or []]}
    if source:
        manifest["source"] = {}
    return {"deployment": "local", "local": {"manifest": manifest, "manifest_sha256": "x"}, "runtime": True}


__all__ = ["Lab", "add_person", "classify", "local_spec"]
