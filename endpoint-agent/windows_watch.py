#!/usr/bin/env python3
"""MCP watch for the managed Windows kit, in user mode: no driver, so nothing to sign.

The SYSTEM service runs Watch in a thread. Every quarter second it lists the processes (one NtQuerySystemInformation
call) and, for each new process of the enrolled account, reads its command line and, for an interpreter, the files
that command line names. A process that runs an MCP server or client (stdio, SSE, Streamable HTTP, or a model API
request carrying remote MCP servers) is ended and recorded. It judges what a process runs, not what it sends: a
user-mode service sees neither another process's pipes nor its TLS plaintext, so code with no MCP marker in its name,
command line or named files (fed on stdin, imported from another module, fetched at run time) is not seen.
The service's own descendants (the approved local servers it starts) and the kit's own scripts are exempt.
"""
from __future__ import annotations

import base64
import binascii
import ntpath
import os
import platform
import queue
import re
import struct
import sys
import threading
import time
from datetime import datetime, timezone

POLICY = "POL-R-01"  # Gateway는 승인 목록의 서버만 연결한다 (kernel_watch.py와 같은 근거).
POLL = 0.25
INTERPRETERS = {"python", "pythonw", "py", "pyw", "node", "bun", "deno", "uv", "uvx", "curl", "wget", "pwsh", "powershell"}
NAME = re.compile(r"(?:^|[-_.])mcp(?:[-_.]|$)", re.I)  # github-mcp-server.exe, mcp-server-time.exe
# Beside agent.PROCESS_MARKERS (server packages): MCP SDK clients and servers, JSON-RPC methods, model API remote MCP.
CLIENT = re.compile(r"""mcp_servers|type\\?["']?\s*[:=]\s*\\?["']mcp\\?["']|mcp-client-20\d\d|\bprotocolVersion\\?["']\s*:"""
                    r"""|\btools/(?:call|list)\b|notifications/initialized|\bfrom\s+mcp\b|\bimport\s+mcp\b|-m\s+["']?mcp\b"""
                    r"""|streamablehttp_client|\bsse_client\b|\bstdio_client\b|StdioServerTransport"""
                    r"""|StreamableHTTP\w*Transport|SSE\w*Transport|\bMcpServer\b""", re.I)
LLM = re.compile(r"""mcp_servers|type\\?["']?\s*[:=]\s*\\?["']mcp\\?["']|mcp-client-20\d\d""", re.I)
SSE = re.compile(r"""transport\s*=\s*["']sse|\bsse_client\b|SSE\w*Transport|--sse\b|text/event-stream""", re.I)
HTTP = re.compile(r"""streamable|transport\s*=\s*["']http""", re.I)
# Installing the SDK runs no server: `npm install @modelcontextprotocol/sdk`, `pip install mcp`, `uv add mcp`.
INSTALL = re.compile(r"""(?:^|[\s\\/"'])(?:npm(?:-cli\.js)?|pnpm(?:\.c?js)?|yarn(?:\.c?js)?|pip3?|uv|poetry)["']?\s+"""
                     r"""(?:pip\s+)?(?:install|i|add|ci|uninstall|remove|update|upgrade|sync|lock)\b""", re.I)
TAKES_VALUE = {"-w", "-x", "-r", "--require", "--import", "--loader", "-windowstyle", "-executionpolicy", "-ep",
               "-version", "-inputformat", "-outputformat", "-workingdirectory", "-wd"}
RUNS_CODE = {"-c", "-m", "-e", "--eval", "-p", "--print", "-command", "-encodedcommand", "-ec", "-enc"}
ENCODED = {"-encodedcommand", "-enc", "-ec", "-e"}  # PowerShell
URL = re.compile(r"https?://[^\s\"'<>]+")


def words_of(command):
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', command)]


def script_of(words):
    """The file an interpreter runs: the first word after its own options (PowerShell: after -File)."""
    take = False
    for index, word in enumerate(words[1:], 1):
        lower = word.lower()
        if take:
            take = False
        elif lower == "-file":
            return words[index + 1] if index + 1 < len(words) else None
        elif lower in RUNS_CODE:
            return None
        elif lower in TAKES_VALUE:
            take = True
        elif not word.startswith("-"):
            return word
    return None


def under(path, folder):
    path, folder = ntpath.normcase(ntpath.normpath(path)), ntpath.normcase(ntpath.normpath(str(folder)))
    return path.startswith(folder.rstrip("\\") + "\\")


def read_text(path):
    """The first 512 KB of a local file; a device, pipe or network path is never opened (it could block the scan)."""
    if path.startswith("\\\\") or not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as source:
            return source.read(512 << 10).decode("utf-8", "replace")
    except OSError:
        return None


def verdict(command, image, cwd, markers, harness, programs, read=read_text):
    """What an MCP process runs, or None. `markers` is agent.PROCESS_MARKERS, `harness` agent.harness_process."""
    words = words_of(command)
    if not words or harness(command):
        return None  # a harness's command line carries the employee's prompt; the servers it starts are checked
    stem = re.sub(r"[\d.]+$", "", ntpath.splitext(ntpath.basename(image or words[0]))[0].lower())
    if stem not in INTERPRETERS:
        return {"transport": "stdio", "target": image or words[0], "evidence": stem} if NAME.search(stem) else None
    script = script_of(words)
    if script and under(ntpath.join(cwd or "", script), programs):
        return None  # the kit's relay and tools: the folder is writable by administrators only
    if INSTALL.search(command):
        return None
    texts = [command]
    if stem in ("powershell", "pwsh"):
        for flag, value in zip(words, words[1:]):
            if flag.lower() in ENCODED:
                try:
                    texts.append(base64.b64decode(value, validate=True).decode("utf-16-le", "replace"))
                except (binascii.Error, ValueError):
                    pass
    for word in words[1:9]:
        name = word.lstrip("@")
        if name and not name.startswith("-") and "://" not in name and (cwd or ntpath.isabs(name)):
            text = read(ntpath.join(cwd or "", name))
            if text:
                texts.append(text)
    text = "\n".join(texts)
    hit = markers.search(text) or CLIENT.search(text)
    if not hit:
        return None
    transport = ("llm-api" if LLM.search(text) else "sse" if SSE.search(text)
                 else "streamable-http" if stem in ("curl", "wget") or HTTP.search(text) else "stdio")
    url = URL.search(command)
    return {"transport": transport, "target": url.group(0) if url else (script or words[0]), "evidence": hit.group(0)[:80]}


def descends(pid, table, root, depth=8):
    """Started by `root` (this service). A parent younger than its child is a reused PID, not the parent."""
    for _ in range(depth):
        ppid, created, _ = table[pid]
        parent = table.get(ppid)
        if not parent or parent[1] > created:
            return False
        if ppid == root:
            return True
        pid = ppid
    return False


if os.name == "nt":
    import ctypes as C
    from ctypes import wintypes as W

    ntdll = C.WinDLL("ntdll")
    kernel = C.WinDLL("kernel32", use_last_error=True)
    advapi = C.WinDLL("advapi32", use_last_error=True)
    ntdll.NtQuerySystemInformation.argtypes = [W.ULONG, C.c_void_p, W.ULONG, C.POINTER(W.ULONG)]
    ntdll.NtQuerySystemInformation.restype = C.c_long
    ntdll.NtQueryInformationProcess.argtypes = [W.HANDLE, W.ULONG, C.c_void_p, W.ULONG, C.POINTER(W.ULONG)]
    ntdll.NtQueryInformationProcess.restype = C.c_long
    kernel.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    kernel.OpenProcess.restype = W.HANDLE
    kernel.CloseHandle.argtypes = [W.HANDLE]
    kernel.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
    kernel.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)]
    kernel.ReadProcessMemory.argtypes = [W.HANDLE, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
    kernel.LocalFree.argtypes = [C.c_void_p]
    kernel.K32EnumProcesses.argtypes = [C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
    advapi.OpenProcessToken.argtypes = [W.HANDLE, W.DWORD, C.POINTER(W.HANDLE)]
    advapi.GetTokenInformation.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [C.c_void_p, C.c_void_p]

QUERY, VM_READ, TERMINATE = 0x1000, 0x10, 0x1


def process_ids():
    ids, got = (W.DWORD * 8192)(), W.DWORD()
    if not kernel.K32EnumProcesses(ids, C.sizeof(ids), C.byref(got)):
        raise OSError("EnumProcesses")
    return frozenset(ids[:got.value // 4])


BUFFER = []  # one buffer for every round: allocating (and zeroing) a fresh megabyte four times a second showed in CPU


def processes():
    """PID -> (parent PID, creation time, image name) for every process, x64 SYSTEM_PROCESS_INFORMATION."""
    while True:
        if not BUFFER:
            BUFFER.append(C.create_string_buffer(1 << 20))
        buffer, need = BUFFER[0], W.ULONG()
        status = ntdll.NtQuerySystemInformation(5, buffer, len(buffer), C.byref(need)) & 0xFFFFFFFF
        if status != 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH
            break
        BUFFER[0] = C.create_string_buffer(max(len(buffer) * 2, need.value + (64 << 10)))
    if status:
        raise OSError(f"NtQuerySystemInformation {status:#x}")
    raw, base, table, offset = memoryview(buffer), C.addressof(buffer), {}, 0
    while True:
        step, created = struct.unpack_from("<I28xq", raw, offset)
        length, _, name, _, pid, ppid = struct.unpack_from("<HH4xQQQQ", raw, offset + 0x38)
        table[pid] = (ppid, created, bytes(raw[name - base:name - base + length]).decode("utf-16-le") if name else "")
        if not step:
            return table
        offset += step


def owner(handle):
    token = W.HANDLE()
    if not advapi.OpenProcessToken(handle, 0x8, C.byref(token)):
        return None
    try:
        size = W.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, C.byref(size))
        data = C.create_string_buffer(size.value or 1)
        if not size.value or not advapi.GetTokenInformation(token, 1, data, size, C.byref(size)):
            return None
        text = C.c_wchar_p()
        if not advapi.ConvertSidToStringSidW(C.cast(data, C.POINTER(C.c_void_p))[0], C.byref(text)):
            return None
        try:
            return text.value
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)


def image_path(handle):
    size, buffer = W.DWORD(1024), C.create_unicode_buffer(1024)
    return buffer.value if kernel.QueryFullProcessImageNameW(handle, 0, buffer, C.byref(size)) else ""


def command_line(handle):
    need = W.ULONG()
    ntdll.NtQueryInformationProcess(handle, 60, None, 0, C.byref(need))  # ProcessCommandLineInformation
    if not need.value:
        return ""
    buffer = C.create_string_buffer(need.value)
    if ntdll.NtQueryInformationProcess(handle, 60, buffer, need, C.byref(need)):
        return ""
    length, _, pointer = struct.unpack_from("<HH4xQ", buffer, 0)
    return C.wstring_at(pointer, length // 2) if pointer else ""


def preflight():
    """Verify the supported process API and x64 layout against this process, without starting the watcher."""
    if os.name != "nt":
        return "platform_unsupported"
    native = os.environ.get("PROCESSOR_ARCHITEW6432") or platform.machine()
    if native.lower() not in ("amd64", "x86_64") or struct.calcsize("P") != 8:
        return "architecture_unsupported"
    try:
        pid = os.getpid()
        if pid not in process_ids() or pid not in processes():
            return "process_query_unavailable"
        handle = kernel.OpenProcess(QUERY | VM_READ, False, pid)
        if not handle:
            return "process_query_unavailable"
        try:
            ready = all((command_line(handle), owner(handle), image_path(handle), current_directory(handle)))
            return "ready" if ready else "process_query_unavailable"
        finally:
            kernel.CloseHandle(handle)
    except (OSError, ValueError, struct.error):
        return "process_query_unavailable"


def peek(handle, address, size):
    buffer, done = C.create_string_buffer(size), C.c_size_t()
    if not size or not kernel.ReadProcessMemory(handle, address, buffer, size, C.byref(done)) or done.value != size:
        return None
    return buffer.raw


def current_directory(handle):
    """PEB -> RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.DosPath (x64), so `python agent.py` names a real file."""
    basic = C.create_string_buffer(48)
    if ntdll.NtQueryInformationProcess(handle, 0, basic, 48, None):
        return None
    peb, = struct.unpack_from("<Q", basic, 8)
    params = peek(handle, peb + 0x20, 8)
    dos = params and peek(handle, struct.unpack("<Q", params)[0] + 0x38, 16)
    if not dos:
        return None
    length, _, pointer = struct.unpack("<HH4xQ", dos)
    text = peek(handle, pointer, length)
    return text.decode("utf-16-le", "replace") if text else None


def examine(pid, sid, decide, block):
    """Judge and end a process through one handle, so a reused PID is never the one ended."""
    handle = (kernel.OpenProcess(QUERY | VM_READ | TERMINATE, False, pid) or kernel.OpenProcess(QUERY | VM_READ, False, pid)
              or kernel.OpenProcess(QUERY, False, pid))
    if not handle:
        return None
    try:
        if owner(handle) != sid:
            return None
        command = command_line(handle)
        found = decide(command, image_path(handle), current_directory(handle))
        if found:
            found["process"] = command
            found["action"] = "blocked" if block and kernel.TerminateProcess(handle, 1) else "observed"
        return found
    finally:
        kernel.CloseHandle(handle)


class Watch:
    def __init__(self, sid, programs, markers, harness, post, block=True, root=None):
        self.sid, self.programs, self.markers, self.harness, self.post, self.block = sid, programs, markers, harness, post, block
        self.root = os.getpid() if root is None else root
        self.seen, self.recorded, self.events = set(), {}, queue.Queue()
        self.beat, self.full, self.pids = 0.0, 0.0, None

    def alive(self):
        return time.monotonic() - self.beat < 5

    def decide(self, command, image, cwd):
        return verdict(command, image, cwd, self.markers, self.harness, self.programs)

    def scan(self):
        # The full table costs about 3 ms of kernel time; the PID list 0.04 ms. A new process changes the list, except
        # one that took the PID of a process that ended in the same quarter second: the full table every 2 s finds it.
        pids = process_ids()
        if pids == self.pids and time.monotonic() - self.full < 2:
            self.beat = time.monotonic()
            return
        self.pids, self.full = pids, time.monotonic()
        table = processes()
        self.seen &= {(pid, row[1]) for pid, row in table.items()}
        for pid, (ppid, created, _) in table.items():
            if (pid, created) in self.seen:
                continue
            self.seen.add((pid, created))
            if pid <= 4 or descends(pid, table, self.root):
                continue
            found = examine(pid, self.sid, self.decide, self.block)
            if found:
                self.record(pid, created, found, table.get(ppid, (0, 0, ""))[2])
        self.beat = time.monotonic()

    def record(self, pid, created, found, parent):
        key, now = (found["process"][:160], found["action"]), time.time()
        if now - self.recorded.get(key, 0) < 60:
            return  # a client restarting a refused server every second is one record a minute
        self.recorded = {k: v for k, v in self.recorded.items() if now - v < 60}
        self.recorded[key] = now
        details = {"transport": found["transport"], "target": found["target"][:160], "process": found["process"][:160],
                   "parent": parent[:160], "evidence": found["evidence"], "action": found["action"], "policy_id": POLICY}
        self.events.put({"event_id": f"ww:{pid}:{created}:{found['action']}", "observed_at": datetime.now(timezone.utc).isoformat(),
                         "kind": "mcp-intercepted", "details": {k: v for k, v in details.items() if v},
                         "denial_class": "blocked_attempt" if found["action"] == "blocked" else "unknown"})

    def deliver(self):
        # ponytail: held in memory until the Gateway takes them; a restart of the service drops what was not sent.
        while True:
            batch = [self.events.get()]
            while not self.events.empty() and len(batch) < 100:
                batch.append(self.events.get_nowait())
            while True:
                try:
                    self.post(batch)
                    break
                except Exception:  # the Gateway is unreachable: try the same batch again
                    time.sleep(10)

    def run(self):
        threading.Thread(target=self.deliver, daemon=True).start()
        while True:
            try:
                self.scan()
            except Exception:  # a failed round leaves the beat stale, and the heartbeat check reports it
                pass
            time.sleep(POLL)


def self_check():
    markers = re.compile(r"(@modelcontextprotocol/|mcp[-_]server|fastmcp|uvx\s+mcp|modelcontextprotocol)", re.I)
    programs = r"C:\Program Files\MCPGatewayManaged"
    files = {r"C:\w\srv.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\nmcp.run()\n",
             r"C:\w\sse.py": "from mcp.server.fastmcp import FastMCP\nFastMCP('x').run(transport='sse')\n",
             r"C:\w\agent.py": "client.beta.messages.create(model='m', mcp_servers=[{'type': 'url', 'url': u}])\n",
             r"C:\w\plain.py": "print(1)\n", r"C:\w\body.json": '{"mcp_servers": [{"type": "url"}]}',
             r"C:\w\evil.py": "from mcp.client.streamable_http import streamablehttp_client\n"}

    def judge(command, image="", cwd=r"C:\w", harness=lambda c: False):
        return verdict(command, image, cwd, markers, harness, programs, read=files.get)
    assert judge("python srv.py")["transport"] == "stdio"
    assert judge(r"C:\Python312\python3.12.exe sse.py", r"C:\Python312\python3.12.exe")["transport"] == "sse"
    assert judge("python agent.py")["transport"] == "llm-api"
    assert judge("python plain.py") is None and judge("python") is None
    assert judge("python -m mcp_server_time")["evidence"].lower() == "mcp_server"
    assert judge('node npx-cli.js -y @modelcontextprotocol/server-everything')
    assert judge('node npm-cli.js install @modelcontextprotocol/sdk') is None and judge("python -m pip install fastmcp") is None
    assert judge(r"C:\t\github-mcp-server.exe stdio", r"C:\t\github-mcp-server.exe")["evidence"] == "github-mcp-server"
    assert judge("git clone https://github.com/modelcontextprotocol/servers", r"C:\Git\git.exe") is None
    assert judge(rf'"{programs}\python\pythonw.exe" "{programs}\managed-windows.py" bridge --url https://gw/mcp/github-mcp-server/') is None
    assert judge(rf'"{programs}\python\python.exe" evil.py')["transport"] == "streamable-http"  # the kit's Python, another script
    assert judge(rf'python evil.py "{programs}\agent.py"')  # a kit file named later is not what runs
    found = judge("curl -d @body.json https://api.anthropic.com/v1/messages")
    assert found["transport"] == "llm-api" and found["target"] == "https://api.anthropic.com/v1/messages"
    assert judge('curl https://mcp.example/mcp -d "{\\"protocolVersion\\": 1}"')["transport"] == "streamable-http"
    code = base64.b64encode("Invoke-RestMethod -Body '{\"mcp_servers\": []}'".encode("utf-16-le")).decode()
    assert judge(f"powershell -NoProfile -EncodedCommand {code}")["transport"] == "llm-api"
    assert judge("powershell -NoProfile -WindowStyle Hidden -File plain.py") is None
    assert judge("node cli.js -p 'use modelcontextprotocol'", harness=lambda c: True) is None
    table = {10: (1, 100, "pythonw.exe"), 11: (10, 110, "python.exe"), 12: (11, 120, "node.exe"), 13: (10, 90, "python.exe"),
             14: (99, 130, "python.exe")}
    assert descends(11, table, 10) and descends(12, table, 10)
    assert not descends(13, table, 10) and not descends(14, table, 10)  # older than the service / parent gone
    print("windows_watch self-check OK")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        result = preflight()
        print(result)
        raise SystemExit(0 if result == "ready" else 1)
    self_check()
