"""Harness inventory in the managed kits: the shared readers in kit_access.py, the Linux service's wrapper and the
Windows path (the tray's `inventory` as the employee, the SYSTEM service reporting the finished reading).

Harnesses are fakes, so this runs anywhere; the Windows file and command parts run on Windows only, the Linux
wrapper on Linux only. The real harnesses are checked on pj3 (CHANGELOG, 12-01).
"""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "endpoint-agent"
RESULTS = []
GATEWAY = "https://gw.example"


def load(file, name):
    spec = importlib.util.spec_from_file_location(name, AGENT / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


CLAUDE_MCP = """Checking MCP server health...

claude.ai Mermaid Chart: https://chatgpt.mermaid.ai/anthropic/mcp - ✔ Connected
claude.ai Notion: https://mcp.notion.com/mcp?key=secret - ✘ Failed to connect
memory: https://gw.example/mcp/memory (HTTP) - ✔ Connected
plugin:context7:context7: npx -y @upstash/context7-mcp - ✔ Connected
"""
CLAUDE_PLUGINS = """Installed plugins:

  ❯ productivity@synced
    Version: 1.0.0
    Status: ✔ loaded
"""
CODEX_REPLIES = [json.dumps({"id": 2, "result": {"apps": [{"id": "gmail", "runtimeName": "Gmail", "enabled": True}]}}),
                 json.dumps({"id": 3, "result": {"config": {"web_search": "live"}}}),
                 json.dumps({"id": 4, "result": {"requirements": {"allowedWebSearchModes": ["cached"]}}})]


class Process:
    def __init__(self, output="", returncode=0, lines=()):
        self.output, self.returncode = output, returncode
        self.stdin = io.StringIO()
        self.stdout = iter(line + "\n" for line in lines)

    def communicate(self, timeout=None):
        return self.output, ""

    def kill(self):
        pass


def fake_start(outputs, calls):
    def start(tool, arguments, stdin=None):
        calls.append([tool, *arguments])
        key = " ".join([tool, *arguments])
        if key == "codex app-server":
            return Process(lines=CODEX_REPLIES)
        if key not in outputs:
            return Process(returncode=1)
        return Process(outputs[key])
    return start


access = load("kit_access.py", "kit_access")

# 1. readers: gateway servers left out, keys never leave the PC, kinds by name
servers = access.parse_claude_servers(CLAUDE_MCP, GATEWAY)
ok("claude servers", [(s["kind"], s["name"], s["target"]) for s in servers] == [
    ("connector", "claude.ai Mermaid Chart", "https://chatgpt.mermaid.ai"),
    ("connector", "claude.ai Notion", "https://mcp.notion.com"),
    ("plugin", "plugin:context7:context7", "stdio")], servers=servers)
plugins = access.parse_claude_plugins(CLAUDE_PLUGINS)
ok("claude plugins", plugins == [{"harness": "claude", "kind": "plugin", "name": "productivity@synced", "target": "stdio",
                                  "status": "✔ loaded", "active": True}], plugins=plugins)

# 2. one pass over both harnesses; a failed harness is left out, not reported empty
outputs = {"claude mcp list": CLAUDE_MCP, "claude plugin list": CLAUDE_PLUGINS,
           "codex mcp list --json": json.dumps([{"name": "mine", "enabled": True, "transport": {"url": "https://x.example/mcp"}}]),
           "codex features list": "apps   stable   true\nmemories   beta   false\n"}
calls = []
found = access.collect_inventory(fake_start(outputs, calls), ("claude", "codex"), GATEWAY)
codex = {(i["kind"], i["name"]): i for i in found.get("codex", [])}
ok("both harnesses read", sorted(found) == ["claude", "codex"] and len(found["claude"]) == 4
   and set(codex) == {("server", "mine"), ("app", "Gmail"), ("feature", "apps"), ("feature", "web_search")}
   and codex[("feature", "web_search")]["status"] == "cached", found=found)
missing = access.collect_inventory(fake_start({"codex mcp list --json": "[]"}, []), ("claude", "codex"), GATEWAY)
ok("a failed harness is left out", "claude" not in missing and "codex" not in missing, found=missing)
only = access.collect_inventory(fake_start(outputs, []), ("claude",), GATEWAY)
ok("only the harnesses given", sorted(only) == ["claude"])

# 3. Linux: the service's wrapper runs the same readers as the managed account
if os.name != "nt":
    linux = load("managed-linux.py", "managed_linux")
    calls = []
    start = fake_start(outputs, calls)
    linux.run_as_managed = lambda config, tool, arguments, stdin=None: start(tool, arguments, stdin)
    linux.read_versions = lambda config: None
    wrapped = linux.collect_inventory({"harnesses": ["claude"], "gateway_url": GATEWAY})
    ok("linux wrapper", sorted(wrapped) == ["claude"] and len(wrapped["claude"]) == 4 and ["claude", "mcp", "list"] in calls)

# 4. Windows: the tray's command as the employee, then the SYSTEM service reports the reading once
if os.name == "nt":
    windows = load("managed-windows.py", "managed_windows")
    with tempfile.TemporaryDirectory() as folder:
        settings = Path(folder) / "tray-settings.json"
        settings.write_text(json.dumps({"gateway_url": GATEWAY}), encoding="utf-8")
        calls = []
        start = fake_start(outputs, calls)
        windows.shutil.which = lambda name: r"C:\fake\claude.exe" if name == "claude" else None
        windows.NATIVE_HARNESSES = ()
        saved = subprocess.Popen
        windows.subprocess.Popen = lambda argv, **kw: start(Path(argv[0]).stem, argv[1:], kw.get("stdin"))
        printed = io.StringIO()
        try:
            with contextlib.redirect_stdout(printed):
                windows.inventory(type("Args", (), {"settings": str(settings)}))
        finally:
            subprocess.Popen = saved
        reading = json.loads(printed.getvalue())
        ok("tray reading", reading["harnesses"] == ["claude"] and len(reading["items"]) == 4
           and ["claude", "mcp", "list"] in calls, reading=reading)

        sid = "S-1-5-21-1-2-3-1001"
        tray = Path(folder) / "profile" / "AppData" / "Local" / "MCPGatewaySetup" / ("tray-" + sid)
        config = {"profile": str(Path(folder) / "profile"), "sid": sid}
        sent, posted = {}, []
        windows.request = lambda cfg, path, body: posted.append((path, body)) or {"accepted": len(body["items"])}
        ok("no reading yet", windows.report_inventory(config, sent) is None and not posted)
        tray.mkdir(parents=True)
        (tray / "inventory.json").write_text(json.dumps(reading), encoding="utf-8")
        first = windows.report_inventory(config, sent)
        again = windows.report_inventory(config, sent)
        ok("reported once under the device credential",
           first == {"accepted": 4, "harnesses": ["claude"]} and again is None
           and posted == [("/api/endpoint/harness-inventory", reading)], posted=len(posted))
        time.sleep(0.05)
        (tray / "inventory.json").write_text(json.dumps({**reading, "extra": 1}), encoding="utf-8")
        try:
            windows.report_inventory(config, sent)
            refused = False
        except ValueError:
            refused = True
        ok("a reading of another shape is refused", refused and len(posted) == 1)
        ok("and not read again until it changes or 15 minutes pass", windows.report_inventory(config, sent) is None)

    status = load("windows_status.py", "windows_status")
    with tempfile.TemporaryDirectory() as folder:
        status.publish(Path(folder) / "status.json", True, details={"policy_hash": "abc", "device_key": "no"})
        published = json.loads((Path(folder) / "status.json").read_text(encoding="utf-8"))
        ok("the tray sees the policy hash, nothing secret", published.get("policy_hash") == "abc" and "device_key" not in published)

# 5. Windows observer: servers added in the Claude desktop app (installer or Store build) are read as unregistered MCP
paths_kit = load("managed-windows.py", "managed_windows_paths")
observer = load("agent.py", "agent_desktop")
with tempfile.TemporaryDirectory() as folder:
    paths = paths_kit.desktop_configs(folder)
    store = Path(paths[1])
    store.parent.mkdir(parents=True)
    store.write_text(json.dumps({"mcpServers": {"langgraph": {"command": "python", "args": ["-m", "langgraph_mcp"]}}}),
                     encoding="utf-8")
    observer.SCAN_PATHS = [Path(path) for path in paths]
    seen = observer.collect_configs()
    ok("claude desktop app servers", [(e["server_label"], e["config_path"]) for e in seen] == [("langgraph", str(store))]
       and Path(paths[0]).parts[-4:] == ("AppData", "Roaming", "Claude", "claude_desktop_config.json"), seen=seen)

failed = RESULTS.count(False)
print(json.dumps({"title": "harness inventory kit", "checks": len(RESULTS), "failed": failed}), flush=True)
sys.exit(1 if failed or not RESULTS else 0)
