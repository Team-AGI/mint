"""stdio MCP fixture for POL-E-09: tools that take a file or folder path. Standard library only.

The Gateway judges each path before the call is sent; the server itself reads whatever it is given,
so a refused call is visible as one that never arrived.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TOOLS = [
    {"name": "read_text", "description": "지정한 경로의 텍스트 파일을 읽습니다.",
     "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
     "inputSchema": {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}},
    {"name": "list_folder", "description": "지정한 폴더의 항목 이름을 돌려줍니다.",
     "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
     "inputSchema": {"type": "object", "required": ["folder"], "properties": {"folder": {"type": "string"}}}},
    {"name": "server_info", "description": "서버 이름과 실행 위치를 돌려줍니다.",
     "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
     "inputSchema": {"type": "object", "properties": {}}},
]


def call(name: str, args: dict) -> dict:
    try:
        if name == "read_text":
            text = Path(args["path"]).read_text(encoding="utf-8")[:2000]
        elif name == "list_folder":
            text = json.dumps(sorted(os.listdir(args["folder"]))[:100], ensure_ascii=False)
        elif name == "server_info":
            text = json.dumps({"server": "mint-path-fixture", "cwd": os.getcwd()}, ensure_ascii=False)
        else:
            return {"content": [{"type": "text", "text": "알 수 없는 도구"}], "isError": True}
    except (OSError, KeyError, ValueError) as exc:
        return {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True}
    return {"content": [{"type": "text", "text": text}], "isError": False}


def answer(message: dict) -> dict | None:
    method, params = message.get("method"), message.get("params") or {}
    if "id" not in message:
        return None
    if method == "initialize":
        result = {"protocolVersion": params.get("protocolVersion") or "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "mint-path-fixture", "version": "1.0.0"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        result = call(params.get("name"), params.get("arguments") or {})
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def main() -> None:
    for line in sys.stdin:
        if line.strip():
            reply = answer(json.loads(line))
            if reply is not None:
                print(json.dumps(reply, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
