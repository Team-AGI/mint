"""The kit's stdio relay (mcp_relay.bridge) against a fake Gateway route: session id carried after initialize,
JSON and SSE answers, notifications without an answer, a stale token refreshed once on 401, and a slow call that
does not hold back a later one (the approval hold keeps a call open for up to 120 s)."""
import importlib.util
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

KIT = Path(__file__).resolve().parents[2] / "endpoint-agent"


def load(name):
    spec = importlib.util.spec_from_file_location(name, KIT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


access, relay_module = load("kit_access"), load("mcp_relay")

SEEN = []


class Gateway(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN.append((message.get("method"), self.headers.get("Authorization"), self.headers.get("Mcp-Session-Id"),
                     self.headers.get("MCP-Protocol-Version")))
        if self.headers.get("Authorization") == "Bearer stale":
            self.send_response(401); self.end_headers(); return
        method = message.get("method")
        if "id" not in message:
            self.send_response(202); self.end_headers(); return
        if method == "initialize":
            body = {"jsonrpc": "2.0", "id": message["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {}}}
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", "s-1"); self.end_headers(); self.wfile.write(json.dumps(body).encode())
            return
        if message["params"].get("name") == "slow":
            time.sleep(1.5)
        body = {"jsonrpc": "2.0", "id": message["id"], "result": {"method": method, "params": message.get("params")}}
        self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
        self.wfile.write(b"event: message\ndata: " + json.dumps(body).encode() + b"\n\n")


def merge_checks():
    """The employee's mcp.json keeps their entries; the kit's earlier relay entries are replaced; an unreadable file is left."""
    failures = []
    relay = lambda url: {"command": "/usr/local/lib/mcpgw-enforcement/mcpgw-a/mcp-bridge", "args": ["--url", url]}
    current = json.dumps({"theme": "dark", "mcpServers": {"mine": {"command": "npx", "args": ["x"]},
                                                          "old": relay("https://gw/mcp/old/")}})
    rendered = json.dumps({"mcpServers": {"new": relay("https://gw/mcp/new/")}})
    merged = json.loads(access.client_servers_json(current, rendered))
    if merged.get("theme") != "dark" or set(merged["mcpServers"]) != {"mine", "new"}:
        failures.append(f"merge keeps the employee's entries and other keys, drops old relays {merged}")
    if access.client_servers_json("{not json", rendered) is not None:
        failures.append("an unreadable mcp.json is left alone")
    windows = {"command": r"C:\Program Files\MCPGatewayManaged\python\python.exe",
               "args": ["-I", "-S", r"C:\Program Files\MCPGatewayManaged\managed-windows.py", "bridge", "--url", "https://gw/mcp/w/"]}
    if not (access.relay_entry(windows) and access.relay_url(windows) == "https://gw/mcp/w/"):
        failures.append("the Windows relay command is recognized with its route")
    small = {"command": r"C:\Program Files\MCPGatewayManaged\python\python.exe",
             "args": ["-I", "-S", r"C:\Program Files\MCPGatewayManaged\mcp_relay.py", "--url", "https://gw/mcp/s/"]}
    if not (access.relay_entry(small) and access.relay_url(small) == "https://gw/mcp/s/"):
        failures.append("the Windows mcp_relay.py command is recognized with its route")
    if access.relay_entry({"command": "npx", "args": ["--url", "https://evil/"]}):
        failures.append("an ordinary command with --url is not taken for the relay")
    spec = importlib.util.spec_from_file_location("agent", Path(__file__).resolve().parents[2] / "endpoint-agent" / "agent.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    seen = agent.describe("srv", {"type": "local", "command": ["/usr/local/lib/mcpgw-enforcement/mcpgw-a/mcp-bridge", "--url",
                                                               "https://gw/mcp/srv/"]})
    if seen != {"server_label": "srv", "transport": "streamable-http", "endpoint_ref": "https://gw/mcp/srv/"}:
        failures.append(f"inventory reports a relay entry by its Gateway route {seen}")
    seen = agent.describe("s", small)
    if seen != {"server_label": "s", "transport": "streamable-http", "endpoint_ref": "https://gw/mcp/s/"}:
        failures.append(f"inventory reports an mcp_relay.py entry by its Gateway route {seen}")
    return failures


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/mcp/srv/"
    tokens = iter(["Bearer stale", "Bearer fresh", "Bearer fresh", "Bearer fresh"])
    read_in, write_in = os.pipe()
    read_out, write_out = os.pipe()
    stdin, stdout = os.fdopen(read_in, "rb"), os.fdopen(write_out, "wb")
    relay = threading.Thread(target=relay_module.bridge, args=(url, lambda: {"Authorization": next(tokens)}),
                             kwargs={"stdin": stdin, "stdout": stdout}, daemon=True)
    relay.start()
    feed, answers = os.fdopen(write_in, "wb"), os.fdopen(read_out, "rb")
    messages = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "slow", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"name": "fast"}}]
    for m in messages:
        feed.write(json.dumps(m).encode() + b"\n"); feed.flush()
    got = [json.loads(answers.readline()) for _ in range(3)]
    feed.close()
    relay.join(5)
    failures = []
    if [g["id"] for g in got] != [1, 3, 2]:
        failures.append(f"answers in order initialize, fast, slow (got {[g['id'] for g in got]})")
    if got[0]["result"]["protocolVersion"] != "2025-06-18":
        failures.append("initialize result relayed")
    later = [s for s in SEEN if s[0] != "initialize"]
    if not all(s[2] == "s-1" and s[3] == "2025-06-18" for s in later):
        failures.append(f"session id and protocol version carried after initialize {later}")
    if [s[1] for s in SEEN if s[0] == "initialize"] != ["Bearer stale", "Bearer fresh"]:
        failures.append("a 401 fetches a fresh token and retries once")
    if relay.is_alive():
        failures.append("the relay ends when its input closes")
    server.shutdown()
    failures += merge_checks()
    seen, real = {}, relay_module.bridge
    relay_module.bridge = lambda url, authorization, ca: seen.update(url=url, ca=ca) or 0
    if relay_module.main(["--url", "https://gw/mcp/a/", "--ca", "C:/k/root.crt"]) or seen != {"url": "https://gw/mcp/a/", "ca": "C:/k/root.crt"}:
        failures.append(f"the relay takes --url and --ca from the rendered command {seen}")
    if relay_module.main(["--url"]) != 2 or relay_module.main(["--url", "https://gw/", "--x", "y"]) != 2:
        failures.append("a command line without a route or with another option is refused")
    relay_module.bridge = real
    print("FAIL: " + "; ".join(failures) if failures else "PASS kit_bridge_check")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
