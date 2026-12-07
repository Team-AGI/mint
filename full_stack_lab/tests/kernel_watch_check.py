"""Kernel watch (eBPF) in the managed Linux kit: what it classifies, the unit that keeps it running, the kit lists that
ship it, and the Gateway's kernel_watch check and observation kinds.

Standard library only, runs anywhere. The eBPF sensor itself (stdio kill, TLS hold, HTTP/2, kill protection) is checked
on a Linux PC with endpoint-agent/kwatch (CHANGELOG, 12-07).
"""
import ast
import importlib.util
import json
import re
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "endpoint-agent"
APP = ROOT / "full_stack_lab" / "gateway" / "app"
RESULTS = []
KINDS = {"execution-denied", "network-denied", "mcp-intercepted", "kill-attempt"}


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


def definitions(path, names, namespace):
    """Run only the named top-level assignments and functions of a production file (no optional imports)."""
    text = path.read_text(encoding="utf-8")
    for node in ast.parse(text).body:
        name = node.name if isinstance(node, ast.FunctionDef) else (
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
ok("unit: watches the employee in block mode, the kit's own programs and relay exempt",
   all(part in unit for part in ("--uid 1001", "--mode block", "--exempt-prefix /usr/local/lib/mcpgw-managed/",
                                 "--exempt-prefix /usr/local/lib/mcpgw-enforcement/", "--exempt-unit mcpgw-managed-emp.service")))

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
ok("observation kinds: the report model and the table accept the same four",
   literal and set(re.findall(r'"([a-z-]+)"', literal.group(1))) == KINDS
   and constraint and set(re.findall(r"'([a-z-]+)'", constraint.group(1))) == KINDS)

print(json.dumps({"passed": sum(RESULTS), "total": len(RESULTS)}))
sys.exit(0 if all(RESULTS) else 1)
