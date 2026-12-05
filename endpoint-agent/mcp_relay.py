#!/usr/bin/env python3
"""The kit's stdio MCP relay, started by AI clients that take no header command (Cursor, Copilot, OpenCode, Grok Build).

Each client runs one per approved server for as long as it is open, so the relay is its own small file and loads
nothing else of the kit. On Windows it also reads the device token from the kit service's pipe.
"""
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


# ── stdio MCP relay for AI clients other than Claude Code and Codex ────────────────────────────────────────
# Cursor, Copilot, OpenCode and the like take a static header or a local command, not a header command per
# request. They run this relay as a local MCP server; it adds the device-bound token (refreshed before it
# expires) and forwards every JSON-RPC message to one Gateway route, so the call is decided like any other.
BRIDGE_TOKEN_SECONDS = 120
BRIDGE_TIMEOUT = 600  # above the approval hold (120 s) and the longest tool timeout a managed harness gets


def bridge(url, authorization, cafile=None, stdin=None, stdout=None):
    """Relay newline-delimited JSON-RPC between stdin/stdout and the Gateway's Streamable HTTP route `url`.
    `authorization()` returns {"Authorization": "Bearer ..."} from the kit service."""
    import sys
    stdin, stdout = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    context = ssl.create_default_context(cafile=cafile) if cafile and Path(cafile).is_file() else ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    state = {"session": None, "protocol": None, "token": None, "at": 0.0}
    lock, out = threading.Lock(), threading.Lock()

    def headers(fresh=False):
        with lock:
            if fresh or not state["token"] or time.monotonic() - state["at"] > BRIDGE_TOKEN_SECONDS:
                state["token"], state["at"] = authorization()["Authorization"], time.monotonic()
            h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                 "Authorization": state["token"]}
            if state["session"]:
                h["Mcp-Session-Id"] = state["session"]
            if state["protocol"]:
                h["MCP-Protocol-Version"] = state["protocol"]
            return h

    def emit(message):
        with out:
            stdout.write(json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n")
            stdout.flush()

    def deliver(message, response):
        if message.get("method") == "initialize":
            session = response.headers.get("Mcp-Session-Id")
            with lock:
                state["session"] = session or state["session"]
        kind = (response.headers.get("Content-Type") or "").split(";")[0].strip()
        if kind == "text/event-stream":
            data = []
            for raw in response:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line.startswith("data:"):
                    data.append(line[5:].lstrip())
                elif not line and data:
                    received(json.loads("\n".join(data)), message)
                    data = []
            if data:
                received(json.loads("\n".join(data)), message)
            return
        body = response.read()
        if body.strip():
            document = json.loads(body)
            for item in document if isinstance(document, list) else [document]:
                received(item, message)

    def received(item, message):
        if message.get("method") == "initialize" and isinstance(item.get("result"), dict):
            with lock:
                state["protocol"] = item["result"].get("protocolVersion") or state["protocol"]
        emit(item)

    def handle(message):
        request_id = message.get("id")
        for attempt in (0, 1):
            data = json.dumps(message).encode("utf-8")
            try:
                with opener.open(urllib.request.Request(url, data=data, headers=headers(fresh=attempt == 1), method="POST"),
                                 timeout=BRIDGE_TIMEOUT) as response:
                    deliver(message, response)
                return
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and attempt == 0:
                    continue
                if exc.code == 404 and state["session"]:
                    with lock:
                        state["session"] = None
                text = f"MINT 게이트웨이가 요청을 거부했습니다 (HTTP {exc.code})"
            except (OSError, ValueError, KeyError) as exc:
                text = f"MINT 게이트웨이에 연결하지 못했습니다 ({type(exc).__name__})"
            if request_id is not None:
                emit({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32000, "message": text}})
            return

    workers = []
    for raw in iter(stdin.readline, b""):
        if not raw.strip():
            continue
        try:
            message = json.loads(raw)
        except ValueError:
            emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "JSON이 아닌 입력"}})
            continue
        if not isinstance(message, dict):
            emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "메시지 하나씩 보내야 합니다"}})
            continue
        # initialize sets the session the rest depend on, so it finishes before anything else is sent.
        if message.get("method") == "initialize":
            handle(message)
            continue
        worker = threading.Thread(target=handle, args=(message,), daemon=True)
        worker.start()
        workers.append(worker)
        workers = [w for w in workers if w.is_alive()]
    for worker in workers:
        worker.join(BRIDGE_TIMEOUT)
    return 0


# ── Windows: the device token from the kit service's per-account pipe ──────────────────────────────────────

def pipe_name(username):
    return r"\\.\pipe\mcpgw-" + username.lower()

def read_broker(username):
    """The service's one answer on its pipe, or None when the pipe cannot be reached (service stopped or restarting)."""
    for _ in range(20):
        try:
            # os.open, not open(): the buffered file object's setup fails on a pipe with EINVAL.
            descriptor = os.open(pipe_name(username), os.O_RDONLY | os.O_BINARY)
        except OSError:  # busy, or the service is restarting
            time.sleep(0.1)
            continue
        data = b""
        try:
            # One small answer, then the broker disconnects (reported as EINVAL/EPIPE, not EOF).
            while chunk := os.read(descriptor, 8192):
                data += chunk
        except OSError:
            pass
        finally:
            os.close(descriptor)
        try:
            return json.loads(data)
        except ValueError:
            continue
    return None


def broker_header():
    import getpass
    response = read_broker(getpass.getuser())
    if not isinstance(response, dict) or set(response) != {"Authorization"}:
        # 헤더가 없으면 하네스가 OAuth 인증 대기로 표시·캐시해 복구 뒤에도 연결하지 않는다.
        # 게이트웨이가 거부하는 고정 값이면 연결 실패로만 남아 다음 연결에서 다시 시도된다.
        print("관리형 연결 불가: 엔드포인트 활성화·정책 연결이 필요합니다", file=sys.stderr)
        response = {"Authorization": "Bearer endpoint-not-active"}
    return response


def main(argv=None):
    # The Gateway renders this command line; argparse alone would add about 1 MB to every relay.
    if sys.stderr is not None and hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:] if argv is None else argv
    options = dict(zip(args[::2], args[1::2]))
    if len(args) % 2 or not options.get("--url") or set(options) - {"--url", "--ca"}:
        print("사용법: mcp_relay.py --url <게이트웨이 서버 경로> [--ca <루트 인증서>]", file=sys.stderr)
        return 2
    return bridge(options["--url"], broker_header, options.get("--ca"))


if __name__ == "__main__":
    sys.exit(main())
