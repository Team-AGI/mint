"""A source-mode approved local MCP is a child of the kit's root service and is not a shadow MCP; a process that only
looks like one (same command line, not root-owned) still is. Linux only; the root-owned case is checked on pj0·pj1.
"""
import importlib.util
import subprocess
import sys
import time
from pathlib import Path

if not sys.platform.startswith("linux"):
    print("skip: Linux only")
    sys.exit(0)

spec = importlib.util.spec_from_file_location("agent", Path(__file__).resolve().parents[2] / "endpoint-agent" / "agent.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

# A parent whose command line imitates the service but runs as this (non-root) user, with an MCP-looking child.
fake = subprocess.Popen(["bash", "-c", "exec -a '/usr/bin/python3 /usr/local/lib/mcpgw-managed/managed-linux.py serve' "
                         "bash -c 'python3 -c \"import time; time.sleep(30)\" mcp-server-time & wait'"])
try:
    time.sleep(1)
    child = next(p for p in Path("/proc").iterdir() if p.name.isdigit()
                 and b"mcp-server-time" in (p / "cmdline").read_bytes() and b"python3" in (p / "cmdline").read_bytes()
                 and b"bash" not in (p / "cmdline").read_bytes())
    failures = []
    if agent.RUNNER_SERVICE.search("/usr/bin/python3 -I -S /usr/local/lib/mcpgw-managed/managed-linux.py serve --config x") is None:
        failures.append("the real service command line is recognised")
    if agent._runner_started(child) and Path("/proc/self").stat().st_uid != 0:
        failures.append("a non-root imitation of the service is not trusted")
    if agent._runner_started(Path("/proc/self")):
        failures.append("an ordinary process is not a runner child")
finally:
    fake.kill()
print("FAIL: " + "; ".join(failures) if failures else "PASS runner_started_shadow_check")
sys.exit(1 if failures else 0)
