"""A call that needs an administrator answers at once by default (L7: the 120 s hold outlasted the client's read timeout)."""
import asyncio
import os
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from mcp import types

from app import mcp_facade

ROOT = Path(__file__).resolve().parents[1]
APPROVAL = {"decision": "Approval", "approval_id": "a-1", "policy_id": "PAC-13", "reason": "관리자 승인이 필요합니다.",
            "upstream_executed": False}


class ApprovalHold(unittest.IsolatedAsyncioTestCase):
    def test_default_is_no_hold(self):
        env = {k: v for k, v in os.environ.items() if k != "APPROVAL_HOLD_SECONDS"}
        done = subprocess.run([sys.executable, "-c", "from app import mcp_facade as m; print(m.APPROVAL_HOLD_SECONDS)"],
                              cwd=ROOT, env=env, capture_output=True, text=True, check=True)
        self.assertEqual(float(done.stdout.split()[-1]), 0.0)

    async def call(self, hold: float):
        handler = mcp_facade.build_mcp()._request_handlers["tools/call"].handler
        waited = AsyncMock(return_value=None)
        with (patch.object(mcp_facade, "APPROVAL_HOLD_SECONDS", hold),
              patch.object(mcp_facade, "_caller", AsyncMock(return_value={"principal": "p", "roles": ["employee"], "claims": {}})),
              patch.object(mcp_facade, "_scope", return_value="srv"),
              patch.object(mcp_facade, "_conversation", return_value=None),
              patch.object(mcp_facade, "_client_context", return_value={}),
              patch.object(mcp_facade.registry, "server", return_value={}),
              patch.object(mcp_facade, "execute_call", AsyncMock(return_value=dict(APPROVAL))),
              patch.object(mcp_facade, "_await_approval", waited)):
            params = types.CallToolRequestParams(name="delete_records", arguments={"nonce": "n"})
            result = await asyncio.wait_for(handler(SimpleNamespace(protocol_version=None), params), 5)
        return result, waited

    async def test_approval_answers_at_once(self):
        result, waited = await self.call(0)
        waited.assert_not_awaited()
        self.assertTrue(result.is_error)
        self.assertIn("a-1", result.content[0].text)

    async def test_positive_hold_still_waits(self):
        _, waited = await self.call(1)
        waited.assert_awaited_once_with("a-1", 1)


if __name__ == "__main__":
    unittest.main()
