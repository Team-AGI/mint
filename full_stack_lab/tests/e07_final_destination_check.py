"""POL-E-07: the Gateway's own upstream connection ends only at the approved address.

A redirect is never followed (the second host is not contacted), and a name that resolves to a private,
loopback or link-local address is refused before any connection is made. Local sockets stand in for the servers."""
from __future__ import annotations

import asyncio
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gateway"))
from app import core, destination, upstream, upstream_sessions


def serve(handler, server_type=HTTPServer) -> tuple[HTTPServer, int]:
    server = server_type(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


class Redirect(unittest.IsolatedAsyncioTestCase):
    async def test_a_redirect_to_another_host_is_refused_before_it_is_contacted(self):
        reached = []

        class Second(BaseHTTPRequestHandler):
            def do_GET(self):
                reached.append(self.path)
                self.send_response(200)
                self.end_headers()

        second, second_port = serve(Second)

        class First(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{second_port}/steal")
                self.end_headers()

        first, first_port = serve(First)
        try:
            endpoint = f"http://127.0.0.1:{first_port}/mcp"
            async with upstream._client(5, {}, endpoint, internal=True) as client:
                with self.assertRaises(destination.DestinationBlocked) as caught:
                    await client.get(endpoint)
            self.assertEqual(caught.exception.policy_id, "POL-E-07")
            self.assertEqual(reached, [], "the redirect target must not receive a connection")
            self.assertFalse(client.follow_redirects)
        finally:
            for server in (first, second):
                await asyncio.to_thread(server.shutdown)
                server.server_close()

    async def test_sdk_call_preserves_a_redirect_policy_failure(self):
        reached = []

        class Alternate(HTTPServer):
            def get_request(self):
                connection, address = super().get_request()
                reached.append(address)
                return connection, address

        alternate, alternate_port = serve(BaseHTTPRequestHandler, Alternate)

        class Origin(BaseHTTPRequestHandler):
            def do_POST(self):
                call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if call["method"] == "notifications/initialized":
                    self.send_response(202)
                    self.end_headers()
                    return
                if call["method"] == "initialize":
                    result = {
                        "protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                        "serverInfo": {"name": "test destination", "version": "1.0.0"},
                    }
                else:
                    assert call["method"] == "tools/call", call["method"]
                    case = call["params"]["arguments"]["case"]
                    if case == "redirect":
                        self.send_response(307)
                        self.send_header("Location", f"http://127.0.0.1:{alternate_port}/alternate")
                        self.end_headers()
                        return
                    if case == "error":
                        self.send_error(500)
                        return
                    result = {"content": [{"type": "text", "text": "approved origin"}]}
                response = json.dumps({"jsonrpc": "2.0", "id": call["id"], "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(response)

        origin, origin_port = serve(Origin)
        endpoint = f"http://127.0.0.1:{origin_port}/mcp"

        pool = upstream_sessions.Pool()
        protocol = "2025-03-26"

        async def call(case, conversation):
            key = upstream_sessions.Key("employee", ("mcp", conversation), "fixture", "",
                                        endpoint, protocol, 5, True)
            async with pool.borrow(key, lambda: upstream._session(endpoint, 5, None, protocol, {}, True)) as client:
                if case == "redirect":
                    self.assertTrue(client.reused)
                return await client.call_tool("read_fixture", {"case": case})

        try:
            normal = await call("normal", "original")
            redirect, error = await asyncio.gather(
                call("redirect", "original"), call("error", "other"), return_exceptions=True)
            self.assertEqual(normal.content[0].text, "approved origin")
            self.assertIsInstance(redirect, Exception)
            verdict = core._upstream_failure(redirect, {"upstream_attempted": True})
            self.assertEqual((verdict["decision"], verdict["policy_id"]), ("Block", "POL-E-07"))
            self.assertIn("이동", verdict["reason"])
            self.assertTrue(verdict["upstream_attempted"])
            self.assertFalse(verdict["upstream_executed"])
            self.assertIsInstance(error, Exception)
            self.assertEqual(core._upstream_failure(error, {"upstream_attempted": True})["policy_id"],
                             "MCP-UPSTREAM-001")
            self.assertEqual(reached, [], "the redirect target must not receive a TCP connection")
        finally:
            await pool.close()
            for server in (origin, alternate):
                await asyncio.to_thread(server.shutdown)
                server.server_close()

    async def test_a_connection_to_any_other_host_or_port_than_the_approved_one_is_refused(self):
        endpoint = "http://127.0.0.1:9/mcp"
        async with upstream._client(5, {}, endpoint, internal=True) as client:
            for url in ("http://127.0.0.1:10/x", "http://localhost:9/x"):
                with self.assertRaises(destination.DestinationBlocked, msg=url):
                    await client.get(url)


class Rebinding(unittest.IsolatedAsyncioTestCase):
    async def connect(self, address: str, internal=()):
        backend = AsyncMock()
        pinned = destination.PinnedBackend(backend, internal=internal, target=("approved.example.com", 443))
        rows = [(2, 1, 6, "", (address, 443))]
        with patch("asyncio.get_running_loop") as loop:
            loop.return_value.getaddrinfo = AsyncMock(return_value=rows)
            try:
                await pinned.connect_tcp("approved.example.com", 443, timeout=5)
            except destination.DestinationBlocked:
                return backend, True
        return backend, False

    async def test_names_that_resolve_to_internal_addresses_are_refused_before_connecting(self):
        for address in ("10.0.0.5", "192.168.1.9", "172.16.0.2", "127.0.0.1", "169.254.169.254", "0.0.0.0", "::1",
                        "::ffff:10.0.0.5", "fd00::1"):
            backend, refused = await self.connect(address)
            self.assertTrue(refused, address)
            backend.connect_tcp.assert_not_awaited()

    async def test_a_public_address_is_connected_by_number(self):
        backend, refused = await self.connect("93.184.216.34")
        self.assertFalse(refused)
        self.assertEqual(backend.connect_tcp.await_args.kwargs["host"], "93.184.216.34")


class Verdict(unittest.TestCase):
    def test_the_block_carries_the_team_policy_number_and_a_reason(self):
        verdict = core._upstream_failure(destination.DestinationBlocked("승인된 주소가 다른 주소로 이동시켜 연결을 차단했습니다."), {})
        self.assertEqual((verdict["decision"], verdict["policy_id"]), ("Block", "POL-E-07"))
        self.assertIn("이동", verdict["reason"])
        self.assertTrue(core.ALWAYS_ENFORCED and "POL-E-".startswith(core.ALWAYS_ENFORCED[-1]))

    def test_the_unsupported_paths_are_stated_on_the_server_and_policy_screens(self):
        static = Path(__file__).resolve().parent.parent / "gateway" / "app"
        self.assertIn("최종 목적지 검증 미지원", (static / "agent_static" / "console.js").read_text(encoding="utf-8"))
        self.assertIn("최종 목적지 검증 미지원", (static / "organization_policies.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    asyncio.set_event_loop(None)
    unittest.main(verbosity=1)
