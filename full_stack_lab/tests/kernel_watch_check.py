"""Kernel watch (eBPF) in the managed Linux kit: what it classifies, the unit that keeps it running, the kit lists that
ship it, and the Gateway's kernel_watch check and observation kinds.

Standard library only, runs anywhere. The eBPF sensor itself (stdio kill, TLS hold, HTTP/2, kill protection) is checked
on a Linux PC with endpoint-agent/kwatch (CHANGELOG, 12-07).
"""
import ast
import base64
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "endpoint-agent"
APP = ROOT / "full_stack_lab" / "gateway" / "app"
RESULTS = []
KINDS = {"execution-denied", "network-denied", "mcp-intercepted", "kill-attempt", "watch-health"}


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


def definitions(path, names, namespace):
    """Run only the named top-level assignments, functions and classes of a production file (no optional imports)."""
    text = path.read_text(encoding="utf-8")
    for node in ast.parse(text).body:
        name = node.name if isinstance(node, (ast.FunctionDef, ast.ClassDef)) else (
            node.targets[0].id if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) else None)
        if name in names:
            exec(compile(ast.Module([node], []), str(path), "exec"), namespace)
    return namespace


spec = importlib.util.spec_from_file_location("kernel_watch", AGENT / "kernel_watch.py")
kw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kw)
try:
    kw.self_check()
    ok("classify: stdio, Streamable HTTP, SSE, model API remote MCP, HTTP/2", True)
except AssertionError as exc:
    ok("classify: stdio, Streamable HTTP, SSE, model API remote MCP, HTTP/2", False, error=repr(exc))

linux = definitions(AGENT / "managed-linux.py", {"PROGRAMS", "ENFORCEMENT", "KWATCH", "PROGRAM_FILES", "kwatch_unit_text"},
                    {"Path": PurePosixPath})  # the PC's paths, whatever runs this check
unit = linux["kwatch_unit_text"]("emp", 1001, PurePosixPath("/var/lib/mcpgw-managed/emp/observer.json"))
sections = dict(re.findall(r"\[(\w+)\]\n(.*?)(?=\n\[|\Z)", unit, re.DOTALL))
ok("unit: manual stop refused ([Unit]), restarted a second after any kill",
   "RefuseManualStop=yes" in sections.get("Unit", "") and "Restart=always" in sections.get("Service", "")
   and "RestartSec=1" in sections.get("Service", ""))
ok("unit: watches the employee in block mode; only the exact relay scripts and the service are exempt, no folder prefix",
   all(part in unit for part in ("--uid 1001", "--mode block", "--relay-file /usr/local/lib/mcpgw-enforcement/mcpgw-emp/mcp-bridge",
                                 "--relay-file /usr/local/lib/mcpgw-enforcement/mcpgw-emp/header-helper",
                                 "--exempt-unit mcpgw-managed-emp.service"))
   and "--exempt-prefix" not in unit)

# Every report the watch sends must pass the Gateway's own model (details: string or integer values, at most 12).
try:
    from typing import Annotated, Literal
    from pydantic import BaseModel, ConfigDict, Field, ValidationError
    gateway = definitions(APP / "main.py", {"StrictModel", "Provenance", "EndpointOSEvent"},
                          {"BaseModel": BaseModel, "ConfigDict": ConfigDict, "Field": Field, "Annotated": Annotated,
                           "Literal": Literal, "datetime": __import__("datetime").datetime})
    reports = []

    class Clocked(kw.Health):
        clock = [__import__("datetime").datetime(2026, 12, 14, tzinfo=__import__("datetime").timezone.utc)]

        @staticmethod
        def now():
            return Clocked.clock[0]
    capture = Clocked(lambda details, event, kind, observed_at: reports.append(
        {"event_id": "kw:boot:1:0:1:1", "observed_at": observed_at, "kind": kind, "details": details}))
    capture.tick()
    capture.dropped(4)
    capture.stalled()
    Clocked.clock[0] += __import__("datetime").timedelta(seconds=40)
    capture.tick()
    for item in reports:
        gateway["EndpointOSEvent"].model_validate(item)
    ok("watch-health reports pass the Gateway's event model (open causes, recovery, last normal time)",
       len(reports) == 4 and any("open_causes" in r["details"] for r in reports))
except ValidationError as exc:
    ok("watch-health reports pass the Gateway's event model (open causes, recovery, last normal time)", False,
       error=str(exc)[:300])
except ImportError:
    ok("watch-health reports pass the Gateway's event model (pydantic not installed here)", True)

relay = definitions(AGENT / "managed-linux.py", {"KitRefusal", "PROGRAMS", "DEFAULT_PORTS", "ROUTE_PATH", "trusted_gateway", "gateway_route"},
                    {"Path": Path, "json": json, "re": re, "stat": __import__("stat"), "urlsplit": __import__("urllib.parse").parse.urlsplit})
route, trusted = relay["gateway_route"], relay["trusted_gateway"]
gw = "https://100.83.175.111:443"
ok("relay: only the recorded Gateway's MCP routes",
   route(gw + "/mcp/time-b1a6d765/", gw) and route("https://100.83.175.111/mcp/time-b1a6d765", gw)
   and not any(route(u, gw) for u in ("http://100.119.255.29:18765/t/x", "https://100.83.175.111:443.evil/mcp/a/",
                                      "https://evil@100.83.175.111/mcp/a/", "https://100.83.175.111:8443/mcp/a/",
                                      "http://100.83.175.111:443/mcp/a/", "https://100.83.175.111/mcp/../api/x",
                                      "https://100.83.175.111/mcp/a/?u=http://x", "https://100.83.175.111/other/a/",
                                      "https://100.83.175.111/mcp/a/b/c")))
with TemporaryDirectory() as directory:  # owner and write bits are POSIX: checked on Linux
    status = Path(directory) / "status-emp.json"
    mine = os.getuid() if hasattr(os, "getuid") else 0
    missing = trusted("emp", Path(directory), owner=mine)
    status.write_text(json.dumps({"gateway": gw}))
    status.chmod(0o644)
    recorded = trusted("emp", Path(directory), owner=mine)
    status.chmod(0o666)
    loose = trusted("emp", Path(directory), owner=mine)
    ok("relay: no recorded Gateway (missing or writable by others) means no relay", os.name != "posix" or (
       missing is None and recorded == gw and loose is None and trusted("emp", Path(directory), owner=mine + 1) is None))

with TemporaryDirectory() as directory:
    folder = Path(directory)
    sensor, btf = folder / "mint-kwatch", folder / "vmlinux"
    run = Mock()
    probe = definitions(AGENT / "managed-linux.py", {"kwatch_preflight"}, {
        "Path": Path, "os": SimpleNamespace(uname=lambda: SimpleNamespace(machine="x86_64")),
        "subprocess": SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired),
    })["kwatch_preflight"]
    sensor.write_bytes(b"legacy")
    no_btf = probe(sensor, btf)
    btf.touch()
    old = probe(sensor, btf)
    assert not run.called
    sensor.write_bytes(b"KWATCH_PREFLIGHT_V1")
    run.return_value = SimpleNamespace(returncode=3, stdout=b"")
    refused = probe(sensor, btf)
    run.return_value = SimpleNamespace(returncode=0, stdout=b"KWATCH_PREFLIGHT_V1\n")
    ready = probe(sensor, btf)
    ok("install checks the kernel and avoids running a legacy sensor in probe mode",
       (no_btf, old, refused, ready) == ("btf_missing", "preflight_unavailable", "load_rejected", "ready")
       and run.call_args.args[0] == [str(sensor), "--check"])
ok("a validated alternate Python is used by the kernel watch unit",
   "ExecStart=/usr/local/bin/python3.12 " in linux["kwatch_unit_text"](
       "emp", 1001, PurePosixPath("/var/lib/mcpgw-managed/emp/observer.json"), "/usr/local/bin/python3.12"))

os_release = Mock()
systemctl = Mock(return_value=SimpleNamespace(returncode=0, stdout="Version=229\n"))
legacy_probe = definitions(AGENT / "managed-linux.py", {"KitRefusal", "legacy_linux_preflight"}, {
    "platform": SimpleNamespace(freedesktop_os_release=os_release),
    "subprocess": SimpleNamespace(run=systemctl, SubprocessError=subprocess.SubprocessError),
})["legacy_linux_preflight"]
for version in ("16.04", "18.04"):
    os_release.return_value = {"ID": "ubuntu", "VERSION_ID": version}
    legacy_probe("simple")
    try:
        legacy_probe("isolated")
    except ValueError as exc:
        assert version in str(exc) and "기존 설치를 유지" in str(exc)
    else:
        raise AssertionError("legacy Ubuntu must reject isolated mode before enrollment")
assert systemctl.call_count == 2
systemctl.return_value = SimpleNamespace(returncode=1, stdout="")
try:
    legacy_probe("simple")
except ValueError as exc:
    ok("legacy Ubuntu permits a simple install only with a reachable systemd", "systemd" in str(exc))
else:
    ok("legacy Ubuntu permits a simple install only with a reachable systemd", False)

release = definitions(APP / "release.py", {"KIT_PROGRAMS"}, {})
service = definitions(APP / "agent_service.py", {"KIT_FILES", "KIT_EXECUTABLE"}, {})
ok("kit lists: the PC copies what the Gateway digests, and the Linux kit ships it",
   set(linux["PROGRAM_FILES"]) == set(release["KIT_PROGRAMS"]) and "kernel_watch.py" in linux["PROGRAM_FILES"]
   and "kernel_watch.py" in service["KIT_FILES"]["linux"] and "mint-kwatch" in service["KIT_EXECUTABLE"])

plane = definitions(APP / "endpoint_plane.py", {"MANAGED_CHECKS", "MANAGED_CHECKS_BY_PLATFORM", "SIMPLE_CHECKS", "managed_checks"},
                    {"managed_mode": lambda d: d.get("mode", "isolated"), "managed_platform": lambda d: "linux"})
checks = plane["managed_checks"]
simple = {"mode": "simple", "detail": {}}
watched = {"mode": "simple", "detail": {"kernel_watch_checked": True}}
isolated = {"mode": "isolated", "detail": {"command_settings_checked": True, "kernel_watch_checked": True}}
ok("check: a kit without the kernel watch is not held to it", checks(simple, {"protected_configs": True}) == {"protected_configs"})
ok("check: a device that reports it must keep reporting it",
   checks(simple, {"protected_configs": True, "kernel_watch": True}) == {"protected_configs", "kernel_watch"}
   and checks(watched, {"protected_configs": True}) == {"protected_configs", "kernel_watch"}
   and "kernel_watch" in checks(isolated, {}))

spec = importlib.util.spec_from_file_location("windows_watch", AGENT / "windows_watch.py")
ww = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ww)
try:
    ww.self_check()
    ok("windows: judges stdio, SSE, Streamable HTTP and model API MCP by what a process runs; kit and approved exempt", True)
except AssertionError as exc:
    ok("windows: judges stdio, SSE, Streamable HTTP and model API MCP by what a process runs; kit and approved exempt",
       False, error=repr(exc))

current = 1024
handle = Mock(OpenProcess=Mock(return_value=1))
host = SimpleNamespace(name="nt", environ={}, getpid=lambda: current)
struct = SimpleNamespace(calcsize=Mock(return_value=8), error=ValueError)
processes = Mock(return_value={current: ()})
probe_windows = definitions(AGENT / "windows_watch.py", {"preflight"}, {
    "os": host, "struct": struct, "platform": SimpleNamespace(machine=lambda: "AMD64"),
    "kernel": handle, "process_ids": lambda: {current}, "processes": processes,
    "command_line": lambda _: "python.exe", "owner": lambda _: "S-1-5-21-1",
    "image_path": lambda _: r"C:\python.exe", "current_directory": lambda _: "C:\\",
    "QUERY": 0x1000, "VM_READ": 0x10,
})["preflight"]
ready = probe_windows()
host.environ["PROCESSOR_ARCHITEW6432"] = "ARM64"
arm = probe_windows()
host.environ.clear()
processes.return_value = {}
missing = probe_windows()
ok("windows sensor uses process capabilities on x64, independent of build and product type",
   (ready, arm, missing) == ("ready", "architecture_unsupported", "process_query_unavailable")
   and handle.OpenProcess.call_args.args == (0x1010, False, current)
   and handle.CloseHandle.call_count == 1)

cmdlets = Mock(return_value={"detail": ""})
installer = definitions(AGENT / "managed-windows.py", {"WINDOWS_INSTALL_CHECK", "windows_install_preflight"}, {
    "windows_watch_preflight": Mock(), "powershell": cmdlets, "subprocess": subprocess,
})
installer["windows_install_preflight"](False)
simple_checks = cmdlets.call_args.args[1] == {"isolated": False}
cmdlets.return_value = {"detail": "계정별 Windows 방화벽(LocalUser)"}
try:
    installer["windows_install_preflight"](True)
except ValueError as exc:
    ok("windows installer preserves settings if a required capability is absent",
       simple_checks and cmdlets.call_args.args[1] == {"isolated": True} and "LocalUser" in str(exc))
else:
    ok("windows installer preserves settings if a required capability is absent", False)

windows = (AGENT / "managed-windows.py").read_text(encoding="utf-8")
lists = {"gateway kit": "windows_watch.py" in service["KIT_FILES"]["windows"],
         "install copy": re.search(r'for name in \([^)]*"windows_watch\.py"', windows) is not None,
         "approved list": "'windows_watch.py'" in (AGENT / "windows-trust.ps1").read_text(encoding="utf-8"),
         "staged files": "'windows_watch.py'" in (AGENT / "windows-worker.ps1").read_text(encoding="utf-8"),
         "one-click installer": "'windows_watch.py'" in (AGENT / "windows-oneclick.ps1.in").read_text(encoding="utf-8"),
         "runtime imports": '"windows_watch.py"' in (AGENT / "runtime-check.py").read_text(encoding="utf-8")}
ok("windows kit: every file list ships the watch (the approved list must match the kit exactly)", all(lists.values()), lists=lists)
console = (APP / "agent_static" / "console.js").read_text(encoding="utf-8")
ok("windows service reports the watch as a check, and the console names it",
   'health["kernel_watch"] = watch.alive()' in windows and 'kernel_watch: "MCP 감시"' in console)

main = (APP / "main.py").read_text(encoding="utf-8")
literal = re.search(r"class EndpointOSEvent\(StrictModel\):.*?kind: Literal\[([^\]]+)\]", main, re.DOTALL)
tables = (APP / "v2_tables.sql").read_text(encoding="utf-8")
constraint = re.search(r"ADD CONSTRAINT endpoint_os_events_kind_check CHECK \(kind IN \(([^)]*)\)\)", tables)
ok("observation kinds: the report model and the table accept the same five",
   literal and set(re.findall(r'"([a-z-]+)"', literal.group(1))) == KINDS
   and constraint and set(re.findall(r"'([a-z-]+)'", constraint.group(1))) == KINDS)

# Kernel hold scope (12-15): the kernel holds only a body with an MCP mark (an unescaped "jsonrpc", "mcp_servers" or
# "mcp") that does not name the Gateway. An interactive shell shows a held foreground job as stopped, so a body the
# classifier cannot flag must not be held, and every body it flags must carry a mark (else it leaves before the kill).
bpf = (AGENT / "kwatch" / "kwatch.bpf.c").read_text(encoding="utf-8")
MARKS = ('"jsonrpc"', '"mcp"', '"mcp_servers"')


def kernel_marked(body: str) -> bool:
    """What marks_at in kwatch.bpf.c looks for, at any quote not preceded by a backslash."""
    return any(body[i:].startswith(MARKS) and (i == 0 or body[i - 1] != "\\") for i in range(len(body)) if body[i] == '"')


flagged = [
    '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    '{"method":"tools/call","params":{"name":"add","arguments":{"a":1}},"jsonrpc":"2.0","id":2}',
    '{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}',
    '[{"jsonrpc":"2.0","method":"notifications/initialized"}]',
    '{"model":"m","messages":[{"role":"user","content":"hi"}],"mcp_servers":[{"type":"url","url":"https://x.test/mcp"}]}',
    '{"model":"m","input":"hi","tools":[{"type": "mcp","server_label":"x","server_url":"https://x.test/mcp"}]}',
]
plain = [
    '{"a":1}',
    '{"model":"m","messages":[{"role":"user","content":"say \\"jsonrpc\\" and \\"mcp\\" please"}]}',
    '{"type":"mcpx","name":"mcp_server"}',
]
post = "POST /mcp HTTP/1.1\r\nHost: other.test\r\nContent-Type: application/json\r\n\r\n"
ok("kernel hold: every body the classifier flags carries a mark the kernel looks for",
   all(kw.classify(kw.K_SSL_WRITE, kw.F_SOCK, (post + b).encode(), "", {}) and kernel_marked(b) for b in flagged),
   unmarked=[b for b in flagged if not kernel_marked(b)])
ok("kernel hold: an ordinary JSON body, or marks inside a string, is not held",
   not any(kernel_marked(b) or kw.classify(kw.K_SSL_WRITE, kw.F_SOCK, (post + b).encode(), "", {}) for b in plain))
ok("kernel hold: the sensor scans for the same marks and checks the escape before them",
   all(m.replace('"', '\\"') in bpf for m in MARKS) and "== '\\\\'" in bpf and "marked(uptr, len)" in bpf)

pushed = []
watch = kw.Watch(SimpleNamespace(exempt=[], gateway_host=["GW.Example.test", "100.83.175.111", "bad name"],
                                 mode="block", gateway_url="https://100.83.175.111", gateway_ip=[],
                                 relay_file=[], exempt_prefix=[]), report=lambda *a, **k: None)
watch.command = pushed.append
watch.say = lambda item: None
watch.push_gateways()
first = list(pushed)
watch.push_gateways()
ok("kernel hold: the watcher gives the kernel the Gateway's names once (lower case, nothing with a space)",
   first[-3:] == ["gwnames-reset", "gwname 100.83.175.111", "gwname gw.example.test"] and pushed == first, pushed=pushed)

reported = []
watch = kw.Watch(SimpleNamespace(exempt=[], gateway_host=["gw.example.test"], mode="block", gateway_url="",
                                 gateway_ip=[], relay_file=[], exempt_prefix=[]),
                 report=lambda details, event, **k: reported.append(details))
watch.block = lambda pid, target: True
watch.procs.describe = lambda pid: "curl"
data = (post + flagged[0]).encode()
for held, tid in ((0, 4242), (1, 4243)):
    watch.handle({"k": kw.K_SSL_WRITE, "t": tid, "tid": tid, "pp": 1, "u": 1000, "c": "curl", "fd": -1, "ft": kw.F_SOCK,
                  "cn": 7, "len": len(data), "off": 0, "a": held, "ts": 0, "d": base64.b64encode(data).decode()})
ok("kernel hold: a block of a request the kernel did not hold says it left first; a held one does not",
   [r.get("delivery", "") for r in reported] == ["sent_before_stop", ""] and all(r["action"] == "blocked" for r in reported),
   reported=[(r.get("delivery"), r["action"]) for r in reported])

print(json.dumps({"passed": sum(RESULTS), "total": len(RESULTS)}))
sys.exit(0 if all(RESULTS) else 1)
