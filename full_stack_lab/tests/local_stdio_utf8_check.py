"""A PC-run Python MCP reads its stdio as UTF-8 whatever the Windows code page is (QA-SA-017).

Builds the real launch command (stdio_source.command) for a tiny server that reads sys.stdin itself,
runs it with a Korean JSON-RPC line on stdin, and checks the argument arrives intact.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "endpoint-agent"))
import stdio_source  # noqa: E402

SERVER = "\n".join([
    "import sys, json",
    "line = sys.stdin.readline()",
    "title = json.loads(line)['params']['arguments']['title']",
    "title.encode('utf-8')",
    "print(json.dumps({'title': title}), flush=True)",
    "",
])
TITLE = "E20 본인확인 시험"

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    (root / "source").mkdir()
    (root / "packages").mkdir()
    (root / "source" / "server.py").write_text(SERVER, encoding="utf-8")
    argv = stdio_source.command(root, {"runtime": "python", "entrypoint": "server.py"}, {"command": []}, {})
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "add_note", "arguments": {"title": TITLE}}}
    done = subprocess.run(argv, input=(json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8"),
                          capture_output=True, timeout=30)
    try:
        got = json.loads(done.stdout.decode("utf-8") or "{}").get("title")
    except ValueError:
        got = None
    ok = "-X" in argv and argv[argv.index("-X") + 1] == "utf8" and got == TITLE
    print(json.dumps({"check": "Korean argument arrives intact", "ok": ok, "got": got,
                      "stderr": done.stderr.decode("utf-8", "replace")[-200:]}, ensure_ascii=False))
    print(json.dumps({"title": "local stdio UTF-8", "checks": 1, "failed": int(not ok)}))
    raise SystemExit(0 if ok else 1)
