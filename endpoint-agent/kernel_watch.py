#!/usr/bin/env python3
"""Kernel MCP watch for Linux: eBPF (mint-kwatch) sees MCP JSON-RPC in the employee's stdio pipes, sockets and
OpenSSL TLS plaintext, including what an API-key script sends to a model API. Calls that do not go through the
Gateway are stopped and reported as device observations; only shapes (transport, method, tool, target) leave the PC.

A TLS or plain HTTP write whose body carries an MCP mark (an unescaped "jsonrpc", "mcp_servers" or "mcp") and does
not name the Gateway (SNI, else the Host header) is held by the kernel (SIGSTOP before SSL_write runs) until this
process decides. Other requests are not held: an interactive shell reports a held foreground job as stopped. An MCP
server outside the kit is ended by the kernel when it answers `initialize`.
"""
from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import socket
import stat
import signal
import subprocess
import sys
import threading
import time
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

K_WRITE, K_SSL_WRITE, K_SSL_READ, K_EXEC, K_SIGNAL, K_SNI, K_GWDENY = 1, 2, 3, 4, 5, 6, 7
F_PIPE, F_SOCK = 1, 2
A_STOPPED, A_KILLED, A_BLOCK_FAILED = 1, 2, 3
# The kit's relays: the only programs exempt by path, and only from the stdio rule (kwatch.bpf.c relay_paths).
RELAY_NAMES = ("mcp-bridge", "header-helper")
# watch-health: a loss interval is reported once, updated at most every 60 s, and closed after 30 s without loss.
HEALTH_UPDATE, HEALTH_QUIET, STALL_NS = 60, 30, 3_000_000_000
CAP = 8192 * 32
POLICY = "POL-R-01"  # Gateway는 승인 목록의 서버만 연결한다.
MCP_METHODS = {"initialize", "notifications/initialized", "tools/list", "tools/call", "resources/list",
               "resources/read", "resources/templates/list", "prompts/list", "prompts/get", "completion/complete"}
HERE = Path(__file__).resolve().parent
SENSOR = HERE / "mint-kwatch"
NOTICE = ("[MINT] 게이트웨이를 거치지 않은 MCP 연결을 막았습니다: {target} ({policy}). "
          "승인된 MCP는 게이트웨이로 사용하고, 새 MCP는 mint request로 도입을 요청하세요.\n")
REQUEST_LINE = re.compile(rb"^(POST|GET|PUT|DELETE) (\S+) HTTP/1\.[01]\r\n")
TOP_MCP_SERVERS = re.compile(r'(?<!\\)"mcp_servers"\s*:\s*\[')
TOP_MCP_TOOL = re.compile(r'(?<!\\)"type"\s*:\s*"mcp"')
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
URLS = re.compile(r'(?<!\\)"(?:url|server_url)"\s*:\s*"(https?://[^"\\]{1,200})"')


# ── 분류(순수 함수, 자체 점검 대상) ─────────────────────────────────────────

def json_messages(text: str) -> list:
    """NDJSON 한 줄씩, 한 덩어리 JSON, SSE의 data: 줄을 JSON-RPC 메시지 목록으로."""
    found = []
    for line in text.replace("\r\n", "\n").split("\n"):
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if not line.startswith(("{", "[")):
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict) and item.get("jsonrpc") == "2.0":
                found.append(item)
    if not found and text.lstrip().startswith("{"):
        try:
            value = json.loads(text)
            if isinstance(value, dict) and value.get("jsonrpc") == "2.0":
                found.append(value)
        except ValueError:
            pass
    return found


def mcp_summary(messages: list, *, stdio=False) -> dict | None:
    """MCP 메시지면 {method, tool, role, name}. initialize 응답(serverInfo)은 role=server."""
    for m in messages:
        result = m.get("result")
        if isinstance(result, dict) and "serverInfo" in result and "protocolVersion" in result:
            info = result["serverInfo"] if isinstance(result["serverInfo"], dict) else {}
            return {"method": "initialize", "role": "server", "tool": "", "name": str(info.get("name", ""))[:80]}
        method = m.get("method")
        if isinstance(method, str) and method in MCP_METHODS:
            params = m.get("params") if isinstance(m.get("params"), dict) else {}
            # JSON-RPC also carries editor and application handshakes over
            # pipes. An MCP initialize request negotiates a protocol version.
            if stdio and method == "initialize" and not params.get("protocolVersion"):
                continue
            tool = str(params.get("name", ""))[:80] if method in ("tools/call", "prompts/get") else ""
            info = params.get("clientInfo")
            name = str(info.get("name", ""))[:80] if method == "initialize" and isinstance(info, dict) else ""
            return {"method": method, "role": "client", "tool": tool, "name": name}
    return None


def split_http(data: bytes) -> tuple[dict | None, bytes]:
    """HTTP/1.x 요청이면 ({method, path, headers}, 본문 앞부분), 아니면 (None, data)."""
    match = REQUEST_LINE.match(data)
    if not match:
        return None, data
    head, _, body = data.partition(b"\r\n\r\n")
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        headers[name.strip().lower().decode("latin-1")] = value.strip().decode("latin-1")
    return {"method": match.group(1).decode(), "path": match.group(2).decode("latin-1")[:200], "headers": headers}, body


def h2_data(data: bytes) -> bytes | None:
    """HTTP/2 프레임 묶음(연결 서두 포함 가능)이면 DATA 프레임 본문을 이어 붙여 돌려준다."""
    data = data.removeprefix(H2_PREFACE)
    if len(data) < 9 or data[3] not in (0, 1, 4, 8):
        return None
    out, at = bytearray(), 0
    while at + 9 <= len(data):
        length = int.from_bytes(data[at:at + 3], "big")
        kind, flags = data[at + 3], data[at + 4]
        payload = data[at + 9:at + 9 + length]
        if kind == 0:
            if flags & 0x8 and payload:  # PADDED
                payload = payload[1:len(payload) - payload[0]]
            out += payload
        elif kind not in (1, 3, 4, 6, 7, 8, 9):
            return None
        at += 9 + length
    return bytes(out) if out else None


def llm_mcp(body: str) -> list | None:
    """모델 API 요청 본문이 공급자 쪽 MCP(Anthropic mcp_servers, OpenAI·xAI tools type=mcp)를 쓰면 서버 주소 목록."""
    try:
        value = json.loads(body)
    except ValueError:
        value = None
    if isinstance(value, dict):
        urls = []
        servers, tools = value.get("mcp_servers"), value.get("tools")
        for server in servers if isinstance(servers, list) else ():
            if isinstance(server, dict):
                urls.append(str(server.get("url", "")))
        for tool in tools if isinstance(tools, list) else ():
            if isinstance(tool, dict) and tool.get("type") == "mcp":
                urls.append(str(tool.get("server_url", "")))
        return urls or None
    # 잘린 본문: 이스케이프되지 않은 키만 본다(대화 내용 속 문자열은 \"로 이스케이프돼 있다).
    if TOP_MCP_SERVERS.search(body) or TOP_MCP_TOOL.search(body):
        return URLS.findall(body) or [""]
    return None


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "")[:120]
    except ValueError:
        return ""


def classify(kind: int, ftype: int, data: bytes, host: str, state: dict) -> dict | None:
    """한 번의 쓰기(조립된 것)를 판정한다. state는 연결별 요청 머리(HTTP/1 머리와 본문이 따로 쓰일 때)."""
    if kind == K_WRITE and ftype == F_PIPE:
        summary = mcp_summary(json_messages(data.decode("utf-8", "replace")), stdio=True)
        return {**summary, "transport": "stdio", "target": ""} if summary else None
    request, body = split_http(data)
    if request:
        state.clear()
        state.update(request)
        host = host or state["headers"].get("host", "").split(":")[0]
        state["host"] = host
    elif state.get("method"):
        host = host or state.get("host", "")
    else:
        frames = h2_data(data) if kind != K_WRITE else None
        body = frames if frames is not None else data
    text = body.decode("utf-8", "replace")
    if not text.lstrip().startswith(("{", "[")):
        if request and request["method"] == "GET" and "text/event-stream" in request["headers"].get("accept", ""):
            return {"method": "sse-open", "role": "client", "tool": "", "name": "", "transport": "sse",
                    "target": host, "path": request["path"]}
        return None
    servers = llm_mcp(text)
    if servers is not None:
        targets = sorted({host_of(url) for url in servers if host_of(url)})
        return {"method": "model-request", "role": "client", "tool": "", "name": "", "transport": "llm-api",
                "target": host + (" → " + ",".join(targets)[:120] if targets else "")}
    summary = mcp_summary(json_messages(text))
    if not summary:
        return None
    headers = state.get("headers", {})
    path = state.get("path", "")
    legacy = "/messages" in path and ("session_id=" in path.lower() or "sessionid=" in path.lower())
    transport = "sse" if legacy else "streamable-http"
    if "mcp-protocol-version" in headers or "mcp-session-id" in headers:
        transport = "streamable-http"
    return {**summary, "transport": transport, "target": host}


def is_gateway(host: str, gateway_hosts: set) -> bool:
    return bool(host) and host.lower() in gateway_hosts


def relay_files(prefixes: list[str], depth: int = 2, owner: int = 0) -> list[str]:
    """Earlier units name the kit folders (--exempt-prefix). Only the relay scripts in them are exempt now, and only
    root-owned files nobody else can write."""
    found = []
    for prefix in prefixes:
        base = Path(prefix)
        for path in sorted(base.glob("*/*") if depth > 1 else []) + sorted(base.glob("*")):
            try:
                info = path.lstat()
            except OSError:
                continue
            if (path.name in RELAY_NAMES and stat.S_ISREG(info.st_mode) and info.st_uid == owner
                    and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and str(path) not in found):
                found.append(str(path))
    return found


def gateway_endpoints(url: str, ips: list[str]) -> set[tuple[str, int]]:
    """Where the Gateway really is: its addresses (given, or the URL's host resolved) and its port."""
    try:
        parsed = urlsplit(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host = parsed.hostname or ""
    except ValueError:
        return set()
    addresses = set(ips)
    if host:
        try:
            addresses.add(str(ipaddress.ip_address(host)))
        except ValueError:
            try:
                addresses |= {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
            except OSError:
                pass
    return {(str(ipaddress.ip_address(a)), port) for a in addresses if a}


class Health:
    """Loss of observations (ring buffer full) and a stalled watcher, as `watch-health` reports per cause: degraded
    once, at most one update a minute while it lasts, recovered after 30 s without loss. Never a reason to cut
    traffic. `enforcement` is what the cause does to blocking (nothing in observe mode, nothing once recovered);
    `sensor_state` stays degraded while any other cause is still open. `last_ok_at` is the last check that found no
    open cause, omitted until there has been one."""

    def __init__(self, report, sensor="kernel_watch", enforce=True):
        self.report, self.sensor, self.enforce = report, sensor, enforce
        self.total, self.open, self.lock = None, {}, threading.Lock()
        self.last_ok = None

    @staticmethod
    def now():
        return datetime.now(timezone.utc)

    def dropped(self, total: int):
        with self.lock:
            delta = 0 if self.total is None else max(total - self.total, 0)
            if self.total is None and total:
                delta = total  # loss before this watcher started still counts once
            self.total = total
            if delta:
                self._lost("ringbuf_drop", delta)

    def stalled(self):
        with self.lock:
            self._lost("watcher_stall", 0)

    def _lost(self, cause, delta):
        now = self.now()
        item = self.open.get(cause)
        if item is None:
            self.open[cause] = item = {"since": now, "sent": None, "pending": 0, "last_loss": now}
        item["pending"] += delta
        item["last_loss"] = now
        if item["sent"] is None or (now - item["sent"]).total_seconds() >= HEALTH_UPDATE:
            self._send(cause, item, "degraded", now)

    def tick(self):
        with self.lock:
            now = self.now()
            for cause, item in list(self.open.items()):
                if (now - item["last_loss"]).total_seconds() >= HEALTH_QUIET:
                    del self.open[cause]
                    if not self.open:
                        self.last_ok = now
                    self._send(cause, item, "recovered", now)
                elif item["pending"] and (now - item["sent"]).total_seconds() >= HEALTH_UPDATE:
                    self._send(cause, item, "degraded", now)
            if not self.open:
                self.last_ok = now

    def _send(self, cause, item, state, now):
        open_causes = sorted(c for c in self.open if c != cause)
        details = {"sensor": self.sensor, "state": state, "cause": cause, "dropped": item["pending"],
                   "dropped_total": self.total or 0, "since": item["since"].isoformat(), "until": now.isoformat(),
                   "enforcement": "degraded" if state == "degraded" and self.enforce else "unaffected",
                   "sensor_state": "degraded" if state == "degraded" or open_causes else "ok"}
        if open_causes:
            details["open_causes"] = ",".join(open_causes)  # the Gateway takes string and integer detail values only
        if self.last_ok:
            details["last_ok_at"] = self.last_ok.isoformat()
        item["pending"], item["sent"] = 0, now
        self.report(details, {"t": os.getpid(), "tid": 0}, kind="watch-health", observed_at=now)


# ── 프로세스 정보 ──────────────────────────────────────────────────────────

class Processes:
    def __init__(self):
        self.seen: dict[int, dict] = {}

    def note_exec(self, tgid: int, data: bytes) -> None:
        """커널이 실행 순간에 읽은 경로와 인자(경로 NUL 인자들)."""
        path, _, argv = data.partition(b"\0")
        exe = path.decode("utf-8", "replace")
        self.seen[tgid] = {"exe": exe, "cmd": self._shown(argv.split(b"\0")) or self._cmd(tgid) or exe,
                           "at": time.time()}
        if len(self.seen) > 8192:
            for key in sorted(self.seen, key=lambda k: self.seen[k]["at"])[:2048]:
                self.seen.pop(key, None)

    @staticmethod
    def _cmd(tgid: int) -> str:
        try:
            raw = Path(f"/proc/{tgid}/cmdline").read_bytes()
        except OSError:
            return ""
        return Processes._shown(raw.split(b"\0"))

    @staticmethod
    def _shown(raw: list) -> str:
        parts = [p.decode("utf-8", "replace") for p in raw if p]
        # 인자 값에 비밀이 있을 수 있어 실행 파일과 스크립트 이름까지만 남긴다.
        shown = [Path(parts[0]).name] if parts else []
        for part in parts[1:3]:
            if part.startswith("-"):
                break
            shown.append(Path(part).name if "/" in part else part[:40])
        return " ".join(shown)[:160]

    def describe(self, tgid: int) -> str:
        if tgid not in self.seen:
            self.seen[tgid] = {"exe": "", "cmd": self._cmd(tgid), "at": time.time()}
        return self.seen[tgid]["cmd"]


def pipe_peer(tgid: int, fd: int) -> int | None:
    """이 파이프의 다른 끝을 연 프로세스(감시 예외 판단용). 없으면 None."""
    try:
        target = os.readlink(f"/proc/{tgid}/fd/{fd}")
    except OSError:
        return None
    for entry in glob.glob("/proc/[0-9]*/fd/*"):
        pid = int(entry.split("/")[2])
        if pid == tgid:
            continue
        try:
            if os.readlink(entry) == target:
                return pid
        except OSError:
            continue
    return None


def ancestors(pid: int, depth: int = 8) -> list[int]:
    chain = []
    for _ in range(depth):
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        except OSError:
            break
        pid = int(fields[1])
        if pid <= 1:
            break
        chain.append(pid)
    return chain


def ssl_targets(homes: list[str]) -> list[str]:
    patterns = ["/usr/lib/x86_64-linux-gnu/libssl.so.3", "/usr/lib/x86_64-linux-gnu/libssl.so.1.1",
                "/usr/lib/aarch64-linux-gnu/libssl.so.3", "/usr/lib64/libssl.so.3", "/usr/lib64/libssl.so.1.1",
                "/lib64/libssl.so.3", "/usr/lib/libssl.so.3", "/usr/local/bin/node", "/usr/bin/node", "/opt/*/bin/node"]
    for home in homes:
        patterns += [f"{home}/.nvm/versions/node/*/bin/node", f"{home}/.volta/tools/image/node/*/bin/node",
                     f"{home}/.local/share/fnm/node-versions/*/installation/bin/node",
                     f"{home}/.local/share/uv/python/*/lib/python3*/lib-dynload/_ssl*.so",
                     f"{home}/.pyenv/versions/*/lib/python3*/lib-dynload/_ssl*.so",
                     f"{home}/*conda*/lib/libssl.so.3", f"{home}/*conda*/envs/*/lib/libssl.so.3"]
    found = {}
    for pattern in patterns:
        for path in glob.glob(pattern):
            real = os.path.realpath(path)
            if os.path.isfile(real):
                found.setdefault(real, path)
    return sorted(found)


# ── 감시 ───────────────────────────────────────────────────────────────────

class Watch:
    def __init__(self, args, report):
        self.args, self.report = args, report
        self.enforce = args.mode == "block"
        self.procs = Processes()
        self.sni: dict[tuple, str] = {}
        self.http: dict[tuple, dict] = {}
        self.parts: dict[tuple, list] = {}
        self.pending: dict[int, float] = {}
        self.recorded: dict[tuple, float] = {}
        self.exempt: set[int] = set(args.exempt)
        self.gateway_hosts = {h.lower() for h in args.gateway_host if h}
        self.sensor = None
        self.lock = threading.Lock()
        self.attached: set[str] = set()
        self.send_guard = False
        self.endpoints: set[tuple[str, int]] = set()
        self.names: list[str] = []
        self.health = Health(report, enforce=args.mode == "block")
        self.relay_set = set(getattr(args, "relay_file", [])) | set(relay_files(getattr(args, "exempt_prefix", [])))
        self.relays: set[int] = set()

    def start(self):
        homes = sorted({str(Path(p)) for p in glob.glob("/home/*/.")} | set(self.args.home))
        targets = self.args.ssl or ssl_targets(homes)
        command = [str(self.args.sensor), "--uid", str(self.args.uid)]
        command += ["--enforce"] if self.enforce else []
        for path in sorted(self.relay_set):
            command += ["--relay-file", path]
        for pid in {os.getpid(), *self.args.exempt}:
            command += ["--exempt", str(pid)]
        for pid in {os.getpid(), *self.args.protect}:
            command += ["--protect", str(pid)]
        for path in targets:
            command += ["--ssl", path]
        self.sensor = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        ready = json.loads(self.sensor.stdout.readline() or "{}")
        if not ready.get("ready"):
            raise RuntimeError("커널 감시를 시작하지 못했습니다(eBPF·BTF 미지원 또는 권한 부족)")
        self.attached = set(ready.get("ssl", []))
        # Without the BPF LSM send guard a plain socket write is stopped only after the kernel sent it.
        self.send_guard = bool(ready.get("send_guard"))
        self.say({"kernel_watch": "ready", "mode": self.args.mode, "lsm_guard": bool(ready.get("lsm")),
                  "send_guard": self.send_guard, "tls_libraries": len(self.attached), "uprobes": ready.get("uprobes", 0)})
        self.push_gateways()
        threading.Thread(target=self.rescan, args=(homes,), daemon=True).start()
        threading.Thread(target=self.ticker, daemon=True).start()
        if self.args.exempt_unit:
            threading.Thread(target=self.exempt_units, daemon=True).start()
        return self.sensor.pid

    def exempt_units(self):
        """관리 서비스는 재시작마다 PID가 바뀐다. 주 프로세스를 따라가며 예외로 알린다."""
        known = set()
        while self.sensor and self.sensor.poll() is None:
            for unit in self.args.exempt_unit:
                try:
                    pid = int(subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit], capture_output=True,
                                             text=True, timeout=10).stdout.strip() or 0)
                except (OSError, ValueError, subprocess.SubprocessError):
                    continue
                if pid > 1 and pid not in known:
                    known.add(pid)
                    self.exempt.add(pid)
                    self.command(f"exempt {pid}")
            time.sleep(5)

    def push_gateways(self):
        """The Gateway's real addresses, for the kernel to check where a request judged as the Gateway's goes."""
        endpoints = gateway_endpoints(self.args.gateway_url, self.args.gateway_ip)
        if endpoints and endpoints != self.endpoints:
            self.command("gateways-reset")
            for ip, port in sorted(endpoints):
                self.command(f"gateway {ip} {port}")
            self.endpoints = endpoints
            self.say({"kernel_watch": "gateway_endpoints", "count": len(endpoints)})
        # The Gateway's names, for the kernel not to hold a request that names it (SNI, else Host) as is_gateway does.
        names = sorted(h for h in self.gateway_hosts if 0 < len(h) < 128 and h.isprintable() and " " not in h)
        if names != self.names:
            self.command("gwnames-reset")
            for name in names:
                self.command(f"gwname {name}")
            self.names = names

    def ticker(self):
        while self.sensor and self.sensor.poll() is None:
            time.sleep(5)
            try:
                self.health.tick()
            except Exception as exc:
                self.say({"kernel_watch": "health_failed", "error": type(exc).__name__})

    def rescan(self, homes):
        while self.sensor and self.sensor.poll() is None:
            time.sleep(300)
            self.push_gateways()
            for path in ssl_targets(homes):
                if path not in self.attached:
                    self.attached.add(path)
                    self.command(f"ssl {path}")

    def command(self, line: str):
        with self.lock:
            try:
                self.sensor.stdin.write(line + "\n")
                self.sensor.stdin.flush()
            except (OSError, ValueError):
                pass

    def say(self, item: dict):
        print(json.dumps(item, ensure_ascii=False), flush=True)

    def resume(self, pid: int):
        self.pending.pop(pid, None)
        try:
            os.kill(pid, signal.SIGCONT)
        except OSError:
            pass
        self.command(f"released {pid}")

    def allow_gateway(self, tgid: int, tid: int):
        """Resume a request judged as the Gateway's. With the send guard the kernel lets its next TCP send leave only
        for the Gateway's address, so a Host or SNI naming the Gateway on a connection elsewhere is refused."""
        if self.send_guard and self.endpoints:
            self.pending.pop(tgid, None)
            self.command(f"gwresume {tgid} {tid}")
        else:
            self.resume(tgid)

    @staticmethod
    def notice(pid: int, target: str):
        # Never truncate redirected stderr or stall the sensor on a full pipe.
        try:
            fd = os.open(f"/proc/{pid}/fd/2", os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_APPEND)
            try:
                if os.isatty(fd):
                    os.write(fd, NOTICE.format(target=target or "MCP", policy=POLICY).encode())
            finally:
                os.close(fd)
        except OSError:
            pass

    def block(self, pid: int, target: str) -> bool:
        self.notice(pid, target)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            # Do not leave a process suspended if enforcement failed.
            if pid in self.pending:
                self.resume(pid)
            return False
        self.pending.pop(pid, None)
        self.command(f"released {pid}")
        return True

    def record(self, event: dict, found: dict, action: str):
        key = (event["t"], found["transport"], found["method"], found.get("tool", ""), action)
        now = time.time()
        if now - self.recorded.get(key, 0) < 60:
            return
        self.recorded[key] = now
        if len(self.recorded) > 4096:
            self.recorded = {k: v for k, v in self.recorded.items() if now - v < 60}
        parent = self.procs.describe(event["pp"]) or ""
        details = {"transport": found["transport"], "method": found["method"], "tool": found.get("tool", ""),
                   "target": found.get("target", "")[:160], "server_name": found.get("name", ""),
                   "process": self.procs.describe(event["t"]) or event["c"], "parent": parent[:160],
                   "action": action, "policy_id": POLICY, "uid": int(event["u"])}
        if found.get("delivery"):
            details["delivery"] = found["delivery"]
        self.report(details, event)

    def handle(self, event: dict):
        kind, tgid = event["k"], event["t"]
        if kind == K_EXEC:
            data = base64.b64decode(event["d"])
            self.procs.note_exec(tgid, data)
            if data.partition(b"\0")[0].decode("utf-8", "replace") in self.relay_set:
                self.relays.add(tgid)  # a harness talking to the kit's relay is not an unapproved server
                if len(self.relays) > 4096:
                    self.relays = {pid for pid in self.relays if Path(f"/proc/{pid}").exists()}
            return
        if kind == K_GWDENY:
            raw = base64.b64decode(event["d"])[:16]
            address = ipaddress.ip_address(raw) if len(raw) == 16 else None
            address = (address.ipv4_mapped or address) if address else ""
            target = f"{address}:{event['len']}"
            accepted = self.block(tgid, target) if self.enforce else False
            self.record(event, {"transport": "network", "method": "destination-mismatch", "tool": "", "name": "",
                                "target": target}, "blocked" if accepted else "block_failed")
            return
        if kind == K_SNI:
            self.sni[(tgid, event["cn"])] = base64.b64decode(event["d"]).decode("latin-1")[:120].lower()
            if len(self.sni) > 16384:
                self.sni.clear()
            return
        if kind == K_SIGNAL:
            # off=1: the kernel refused the kill() (permission check or the LSM guard); otherwise a signal was raised.
            refused = event["off"] == 1
            details = {"transport": "signal", "method": "kill", "tool": "", "target": str(event["cn"]),
                       "server_name": "", "process": self.procs.describe(tgid) or event["c"], "parent": "",
                       "action": "blocked" if refused else "attempted", "policy_id": "", "uid": int(event["u"]),
                       "signal": int(event["len"])}
            if refused:
                details["result"] = f"errno {-int(event['fd'])}"
            self.report(details, event, kind="kill-attempt")
            return
        key = (event["tid"], kind, event["cn"], event["fd"], event["len"])
        chunk = base64.b64decode(event["d"])
        parts = self.parts.setdefault(key, [])
        parts.append(chunk)
        if event["a"] == A_STOPPED and event["off"] == 0:
            self.pending[tgid] = time.monotonic()
        have = sum(len(p) for p in parts)
        if have < min(event["len"], CAP) and event["off"] + len(chunk) < min(event["len"], CAP) and len(chunk) == 8192:
            return
        data = b"".join(self.parts.pop(key))
        conn = (tgid, event["cn"] if kind != K_WRITE else event["fd"])
        host = self.sni.get(conn, "") if kind in (K_SSL_WRITE, K_SSL_READ) else ""
        state = self.http.setdefault(conn, {})
        if len(self.http) > 16384:
            self.http.clear()
        try:
            found = classify(kind, event["ft"], data, host, state) if kind != K_SSL_READ else None
        except Exception as exc:  # 판정 실패가 멈춘 프로세스를 남기면 안 된다.
            self.say({"kernel_watch": "classify_failed", "error": type(exc).__name__})
            found = None
        stopped = event["a"] == A_STOPPED
        if kind == K_SSL_READ:
            text = data.decode("utf-8", "replace")
            if '"mcp_tool_use"' in text or '"mcp_call"' in text:
                self.record(event, {"transport": "llm-api", "method": "server-tool-use", "tool": "",
                                    "target": host, "name": ""}, "observed")
            return
        if not found:
            if stopped:
                self.resume(tgid)
            return
        target = found.get("target", "")
        if found["transport"] in ("streamable-http", "sse", "llm-api") and is_gateway(host or state.get("host", ""), self.gateway_hosts):
            if stopped:
                self.allow_gateway(tgid, event["tid"])
            return
        if found["transport"] == "stdio":
            if event["a"] == A_BLOCK_FAILED:
                found["target"] = self.procs.describe(tgid)
                self.record(event, found, "block_failed")
                return
            if event["a"] == A_KILLED:
                found["target"] = self.procs.describe(tgid)
                self.record(event, found, "blocked")
                peer = event["pp"]
                if peer > 1:
                    found_target = found["target"] or "MCP 서버"
                    self.notice(peer, found_target)
                return
            if found["role"] == "client" and found["method"] in ("initialize", "tools/call"):
                peer = pipe_peer(tgid, event["fd"])
                if peer is None or peer in self.exempt or peer in self.relays or any(p in self.exempt for p in ancestors(peer)):
                    return
                found["target"] = self.procs.describe(peer)
                # The client's write proves an attempt. Only the kernel
                # receipt above confirms acceptance of the termination request.
                self.record(event, found, "observed")
            elif found["role"] == "server" and not self.enforce:
                found["target"] = self.procs.describe(tgid)
                self.record(event, found, "observed")
            return
        if found["method"] == "sse-open":
            self.record(event, found, "observed")
            if stopped:
                self.resume(tgid)
            return
        if self.enforce:
            accepted = self.block(tgid, target)
            # Not held before it left: the kernel holds only bodies with an MCP mark that do not name the Gateway, and
            # holds a plain socket write without the LSM guard only after the kernel sent it.
            if (not stopped and event["a"] != A_KILLED) or (kind == K_WRITE and event["ft"] == F_SOCK and not self.send_guard):
                found["delivery"] = "sent_before_stop"
            self.record(event, found, "blocked" if accepted else "block_failed")
        else:
            self.record(event, found, "observed")
            if stopped:
                self.resume(tgid)

    def run(self):
        for line in self.sensor.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if "k" not in event:
                if "dropped" in event:
                    self.health.dropped(int(event["dropped"]))
                    continue
                if "attached" in event:
                    self.say({"kernel_watch": "tls_library_added", "uprobes": event.get("uprobes", 0)})
                continue
            if event.get("ts") and time.monotonic_ns() - int(event["ts"]) > STALL_NS:
                self.health.stalled()  # the kernel stops holding writes once the watcher falls 3 s behind
            if TRACE:
                print(json.dumps({"trace": {k: event[k] for k in ("k", "t", "tid", "c", "len", "off", "a", "ft")}}), flush=True)
            try:
                self.handle(event)
            except Exception as exc:
                self.say({"kernel_watch": "event_failed", "error": type(exc).__name__})
                if event.get("a") == A_STOPPED:
                    self.resume(event["t"])
            now = time.monotonic()
            for pid, since in list(self.pending.items()):
                if now - since > 2:  # 판정할 본문이 오지 않은 머리 쓰기 등: 되살린다
                    self.resume(pid)
        for pid in list(self.pending):
            self.resume(pid)
        return self.sensor.wait()


# ── 보고 ───────────────────────────────────────────────────────────────────

def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def kind_unsupported(body: bytes) -> bool:
    """A 422 whose every validation error is the event kind refusing "watch-health" (a Gateway older than the kind).
    Any other validation error is not this, and the records stay queued."""
    try:
        errors = json.loads(body).get("detail")
    except (ValueError, AttributeError):
        return False
    return bool(errors) and isinstance(errors, list) and all(
        isinstance(e, dict) and isinstance(e.get("loc"), list) and e["loc"][-1:] == ["kind"]
        and e.get("type") in ("literal_error", "enum") and e.get("input") == "watch-health" for e in errors)


class Reporter:
    """os-events로 보낸다(기기 관측). 게이트웨이가 안 되면 오프라인 버퍼에 쌓았다가 보낸다."""

    def __init__(self, config: Path | None):
        self.agent = None
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip() if Path("/proc/sys/kernel/random/boot_id").exists() else "boot"
        self.count = 0
        if config:
            # 관리 서비스가 observer.json을 쓰기 전에 시작될 수 있다(재부팅 직후).
            for _ in range(120):
                if config.exists():
                    break
                time.sleep(1)
            self.agent = load_module("agent", HERE / "agent.py")
            buffer_module = load_module("offline_buffer", HERE / "offline_buffer.py")
            self.outbox = buffer_module.WatchOutbox(
                config.with_name("kernel-" + hashlib.sha256(self.agent.endpoint_id().encode()).hexdigest()[:16] + ".jsonl"),
                lambda events: self.agent.call("POST", "/api/endpoint/os-events",
                                               {"endpoint_id": self.agent.endpoint_id(), "events": events}),
                lambda error: print(json.dumps({"kernel_watch": "report_failed", "error": error}), flush=True))
            threading.Thread(target=self.outbox.run, daemon=True).start()
            self.unsupported = 0
            self.health_outbox = buffer_module.WatchOutbox(
                config.with_name("kernel-health-" + hashlib.sha256(self.agent.endpoint_id().encode()).hexdigest()[:16] + ".jsonl"),
                self.send_health,
                lambda error: print(json.dumps({"kernel_watch": "health_report_failed", "error": error}), flush=True))
            threading.Thread(target=self.health_outbox.run, daemon=True).start()

    def __call__(self, details: dict, event: dict, kind: str = "mcp-intercepted", observed_at: datetime | None = None):
        details = {k: v for k, v in details.items() if v not in ("", None)}
        self.count += 1
        found = {"event_id": f"kw:{self.boot}:{event['t']}:{event['tid']}:{self.count}:{int(time.time() * 1000)}",
                 "observed_at": (observed_at or datetime.now(timezone.utc)).isoformat(), "kind": kind, "details": details,
                 "denial_class": "blocked_attempt" if details.get("action") == "blocked" else "unknown"}
        print(json.dumps({"kernel_watch": "event", **found}, ensure_ascii=False), flush=True)
        if self.agent:
            # Restart reports originate here, not in the kernel, so they do
            # not contain a trace record. The event id separates independent
            # observations that happen to have identical packet lengths.
            raw = {k: event[k] for k in ("k", "t", "tid", "pp", "u", "c", "len", "a") if k in event}
            raw["event_id"] = found["event_id"]
            sealed = self.agent.seal_os_event(found, json.dumps(raw, sort_keys=True), "ebpf-kwatch", ["shape_only", "argv_basename"])
            (self.health_outbox if kind == "watch-health" else self.outbox).put(sealed)

    def send_health(self, events: list) -> dict:
        """watch-health goes on its own: a Gateway that predates the kind refuses it (422) and only those records are
        set aside, counted here; every other observation keeps its own queue and is delivered as before."""
        try:
            return self.agent.call("POST", "/api/endpoint/os-events", {"endpoint_id": self.agent.endpoint_id(), "events": events})
        except urllib.error.HTTPError as exc:
            if exc.code == 422 and kind_unsupported(exc.read(65536)):
                self.unsupported += len(events)
                print(json.dumps({"kernel_watch": "health_unsupported", "count": self.unsupported}), flush=True)
                return {"received": len(events)}
            raise


RUN = Path("/run")
TRACE = os.environ.get("KW_TRACE") == "1"


def self_check():
    # Exemption is the exact relay scripts only: a kit folder prefix, a "/../" path or another file there exempts nothing.
    import tempfile
    if os.name == "posix":  # owner and write bits are POSIX: the relay selection is checked on Linux
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "mcpgw-emp").mkdir()
            for name in ("mcp-bridge", "header-helper", "managed-linux.py"):
                (base / "mcpgw-emp" / name).write_text("#!/bin/sh\n")
                (base / "mcpgw-emp" / name).chmod(0o755)
            mine = os.getuid()
            found = relay_files([folder], owner=mine)
            assert sorted(Path(p).name for p in found) == ["header-helper", "mcp-bridge"], found
            (base / "mcpgw-emp" / "mcp-bridge").chmod(0o777)
            assert [Path(p).name for p in relay_files([folder], owner=mine)] == ["header-helper"]  # writable by others
    # The Gateway is where the connection goes: its URL's address and port, or the addresses given.
    assert gateway_endpoints("https://100.83.175.111:443", []) == {("100.83.175.111", 443)}
    assert gateway_endpoints("https://10.0.0.5", ["fd00::5"]) == {("10.0.0.5", 443), ("fd00::5", 443)}
    assert gateway_endpoints("http://10.0.0.5:8080", []) == {("10.0.0.5", 8080)}
    # watch-health: one degraded report, no repeat within a minute, recovered after 30 s quiet; enforcement per cause.
    sent, clock = [], [datetime(2026, 12, 14, tzinfo=timezone.utc)]

    class Clocked(Health):
        @staticmethod
        def now():
            return clock[0]
    health = Clocked(lambda details, event, kind, observed_at: sent.append((kind, details, observed_at)))
    health.tick()  # a check with nothing open: the last normal observation
    health.dropped(0)
    health.dropped(5)
    clock[0] += timedelta(seconds=10)
    health.dropped(9)
    assert [d["state"] for _, d, _ in sent] == ["degraded"] and sent[0][1]["dropped"] == 5
    assert sent[0][0] == "watch-health" and sent[0][1]["enforcement"] == "degraded" and sent[0][1]["cause"] == "ringbuf_drop"
    assert sent[0][1]["last_ok_at"] == "2026-12-14T00:00:00+00:00" and sent[0][1]["sensor_state"] == "degraded"
    clock[0] += timedelta(seconds=30)
    health.stalled()  # a second cause opens while the first lasts
    health.dropped(12)
    clock[0] += timedelta(seconds=21)
    health.tick()  # 61 s after the first report, the 7 lost since are reported
    assert [(d["cause"], d["state"]) for _, d, _ in sent] == [("ringbuf_drop", "degraded"), ("watcher_stall", "degraded"),
                                                            ("ringbuf_drop", "degraded")], sent
    assert sent[2][1]["dropped"] == 7 and sent[2][1]["dropped_total"] == 12 and sent[1][1]["open_causes"] == "ringbuf_drop"
    clock[0] += timedelta(seconds=34)
    health.tick()  # 30 s without either: both recover; the first one out still reports the other as open
    states = [(d["cause"], d["state"], d["sensor_state"], d["enforcement"]) for _, d, _ in sent[3:]]
    assert states == [("ringbuf_drop", "recovered", "degraded", "unaffected"), ("watcher_stall", "recovered", "ok", "unaffected")], states
    assert sent[3][1]["open_causes"] == "watcher_stall" and sent[3][1]["since"] == sent[0][1]["since"]
    assert sent[4][1]["last_ok_at"] == sent[4][1]["until"] and sent[4][2].isoformat() == sent[4][1]["until"]
    quiet = []
    Clocked(lambda details, event, kind, observed_at: quiet.append(details), enforce=False).dropped(3)
    assert quiet[0]["enforcement"] == "unaffected" and "last_ok_at" not in quiet[0]  # observe mode; nothing known yet
    # Only a 422 that refuses the kind itself sets health records aside.
    refused = {"detail": [{"type": "literal_error", "loc": ["body", "events", 0, "kind"], "input": "watch-health"}]}
    assert kind_unsupported(json.dumps(refused).encode())
    other = {"detail": refused["detail"] + [{"type": "missing", "loc": ["body", "events", 0, "event_id"], "input": {}}]}
    assert not kind_unsupported(json.dumps(other).encode()) and not kind_unsupported(b"watch-health")
    assert not kind_unsupported(json.dumps({"detail": "watch-health invalid"}).encode())
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"clientInfo": {"name": "editor"}, "capabilities": {}}}
    assert classify(K_WRITE, F_PIPE, json.dumps(init).encode(), "", {}) is None
    init["params"]["protocolVersion"] = "2025-06-18"
    assert classify(K_WRITE, F_PIPE, json.dumps(init).encode(), "", {})["role"] == "client"
    assert mcp_summary([{"method": []}, {"method": "initialize", "params": {"clientInfo": 1}},
                        {"method": "tools/call", "params": {"name": "read"}}], stdio=True)["tool"] == "read"
    stdio = b'{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"demo","version":"1"}}}\n'
    found = classify(K_WRITE, F_PIPE, stdio, "", {})
    assert found["role"] == "server" and found["name"] == "demo" and found["transport"] == "stdio"
    call = b'{"method":"tools/call","params":{"name":"add","arguments":{"a":1}},"jsonrpc":"2.0","id":2}\n'
    assert classify(K_WRITE, F_PIPE, call, "", {})["tool"] == "add"
    assert classify(K_WRITE, F_PIPE, b'{"jsonrpc":"2.0","method":"textDocument/didOpen"}\n', "", {}) is None
    state = {}
    head = b"POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nAccept: application/json, text/event-stream\r\nMcp-Protocol-Version: 2025-06-18\r\n\r\n"
    assert classify(K_SSL_WRITE, F_SOCK, head, "", state) is None and state["host"] == "mcp.example.com"
    body = classify(K_SSL_WRITE, F_SOCK, call, "", state)
    assert body["transport"] == "streamable-http" and body["target"] == "mcp.example.com" and body["tool"] == "add"
    legacy = b"POST /messages/?session_id=abc HTTP/1.1\r\nHost: old.example\r\n\r\n" + call
    assert classify(K_SSL_WRITE, F_SOCK, legacy, "", {})["transport"] == "sse"
    model = {"model": "m", "messages": [{"role": "user", "content": 'say "mcp_servers": [] literally'}]}
    assert classify(K_SSL_WRITE, F_SOCK, json.dumps(model).encode(), "api.anthropic.com", {}) is None
    model["mcp_servers"] = [{"type": "url", "url": "https://mcp.example.com/sse", "name": "x"}]
    found = classify(K_SSL_WRITE, F_SOCK, json.dumps(model).encode(), "api.anthropic.com", {})
    assert found["transport"] == "llm-api" and found["target"] == "api.anthropic.com → mcp.example.com"
    openai = {"model": "m", "input": "hi", "tools": [{"type": "mcp", "server_label": "d", "server_url": "https://d.example/mcp"}]}
    assert classify(K_SSL_WRITE, F_SOCK, json.dumps(openai).encode()[:60] + json.dumps(openai).encode()[60:], "api.openai.com", {})["transport"] == "llm-api"
    truncated = json.dumps(model).encode()[:-5]
    assert classify(K_SSL_WRITE, F_SOCK, truncated, "api.anthropic.com", {})["transport"] == "llm-api"
    payload = call.strip()
    frame = len(payload).to_bytes(3, "big") + b"\x00\x01" + (1).to_bytes(4, "big") + payload
    assert classify(K_SSL_WRITE, F_SOCK, frame, "mcp.example.com", {})["transport"] == "streamable-http"
    sse = b"GET /sse HTTP/1.1\r\nHost: old.example\r\nAccept: text/event-stream\r\n\r\n"
    assert classify(K_SSL_WRITE, F_SOCK, sse, "", {})["method"] == "sse-open"
    settings = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    assert classify(K_SSL_WRITE, F_SOCK, H2_PREFACE + settings + frame, "m.example", {})["tool"] == "add"
    procs = Processes()
    procs.note_exec(999999, b"/usr/bin/python3\0python3\0/home/u/srv.py\0--token\0secret\0")
    assert procs.describe(999999) == "python3 srv.py"
    assert is_gateway("gw.corp", {"gw.corp"}) and not is_gateway("", {"gw.corp"})
    print("kernel watch classify check OK")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="observer.json (없으면 보고하지 않고 표준 출력에만)")
    parser.add_argument("--uid", type=int, default=0xFFFFFFFF)
    parser.add_argument("--mode", choices=("block", "observe"), default="block")
    parser.add_argument("--sensor", type=Path, default=SENSOR)
    parser.add_argument("--gateway-host", action="append", default=[])
    parser.add_argument("--exempt-prefix", action="append", default=[],
                        help="(이전 판 호환) 이 폴더의 중계 스크립트(mcp-bridge·header-helper)만 stdio 판정에서 뺀다")
    parser.add_argument("--relay-file", action="append", default=[], help="stdio 판정에서 빼는 키트 중계 스크립트(정확한 경로)")
    parser.add_argument("--gateway-ip", action="append", default=[], help="게이트웨이 주소(없으면 게이트웨이 URL의 호스트)")
    parser.add_argument("--exempt", type=int, action="append", default=[])
    parser.add_argument("--protect", type=int, action="append", default=[])
    parser.add_argument("--exempt-unit", action="append", default=[],
                        help="이 systemd 서비스의 주 프로세스 아래(승인 MCP 실행기)는 감시에서 뺀다")
    parser.add_argument("--ssl", action="append", default=[])
    parser.add_argument("--home", action="append", default=[])
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args()
    if args.self_check:
        self_check()
        return 0
    if os.geteuid() != 0:
        parser.error("root로 실행하세요")
    import fcntl  # Linux only; the classify self-check runs anywhere
    state_file = RUN / f"mint-kwatch-{args.uid}.state"
    lock = open(RUN / f"mint-kwatch-{args.uid}.lock", "w")
    try:
        # 감시가 둘이면 서로 모르는 멈춤이 생긴다. 하나만 돈다.
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        parser.error("커널 감시가 이미 실행 중입니다")
    reporter = Reporter(args.config)
    args.gateway_url = ""
    if reporter.agent:
        args.gateway_host.append(host_of(reporter.agent.GATEWAY_URL))
        args.gateway_url = reporter.agent.GATEWAY_URL
    previous = {}
    try:
        previous = json.loads(state_file.read_text())
    except (OSError, ValueError):
        pass
    state_file.write_text(json.dumps({"pid": os.getpid(), "clean": False}))
    if isinstance(previous, dict) and previous and not previous.get("clean"):
        # 앞선 감시가 정상 종료 없이 끝났다(강제 종료·전원 차단). 기록으로 남긴다.
        reporter({"transport": "signal", "method": "restart", "process": "kernel_watch", "action": "restarted",
                  "uid": 0}, {"t": previous.get("pid", 0), "tid": 0}, kind="kill-attempt")
    watch = Watch(args, reporter)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: watch.sensor and watch.sensor.terminate())
    sensor_pid = watch.start()
    # 관리 서비스의 점검(kernel_watch)이 읽는다: 센서가 붙은 뒤에만 ready.
    state_file.write_text(json.dumps({"pid": os.getpid(), "sensor_pid": sensor_pid, "clean": False, "ready": True}))
    code = watch.run()
    state_file.write_text(json.dumps({"pid": os.getpid(), "clean": code == 0}))
    return code


if __name__ == "__main__":
    sys.exit(main())
