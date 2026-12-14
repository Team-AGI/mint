#!/usr/bin/env python3
"""Administrator-installed enrollment, policy service and header broker.

New installations run in the employee's own account. Existing installations
can retain AppArmor and UID-based network rules on their original account.
Only the root service holds the device key. SO_PEERCRED and, in the
isolated enforcement stage, SO_PEERSEC bind the token socket to the enrolled UID and AppArmor identity.
This is not remote attestation against compromised root.
"""
import argparse
import grp
import hashlib
import importlib.util
import json
import os
import platform
import pwd
import re
import secrets
import contextlib
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import threading
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


class KitRefusal(ValueError):
    """A sentence this kit wrote itself, never built from a URL, a response body or a secret: installer screens show it whole."""

    @property
    def kit_reason(self):
        return str(self)


FILES = {"managed-mcp.json": Path("/etc/claude-code/managed-mcp.json"),
         "managed-settings.json": Path("/etc/claude-code/managed-settings.json"),
         "requirements.toml": Path("/etc/codex/requirements.toml"),
         "managed_config.toml": Path("/etc/codex/managed_config.toml")}
PROGRAMS = Path("/usr/local/lib/mcpgw-managed")
STATE = Path("/var/lib/mcpgw-managed")
PRIVILEGED = {"sudo", "wheel", "docker", "lxd", "libvirt", "root"}
TOKEN_CACHE_SECONDS = 180
# Copied to PROGRAMS by install. The digest of their text is the kit version, the same one /api/health reports
# The release manifest and continuity check keep the two lists equal.
PROGRAM_FILES = ("managed-linux.py", "enforce-linux.py", "broker_binding.py", "agent.py", "os-observer.py",
                 "offline_buffer.py", "local-runner.py", "stdio_source.py", "stdio_windows.py", "kit_screen.py", "kit_access.py",
                 "mcp_relay.py", "kernel_watch.py")
# Optional eBPF sensor of kernel_watch.py (kwatch/build.sh).
KWATCH = PROGRAMS / "mint-kwatch"
STATUS_SHIM = Path("/usr/local/bin/mint")
OLD_STATUS_SHIM = Path("/usr/local/bin/mcpgw-status")
SHIM_MARK = "# mcpgw managed status"
STATUS_STALE_SECONDS = 180
ADDED_SHOWN_SECONDS = 3600
ENFORCEMENT = Path("/usr/local/lib/mcpgw-enforcement")
# Simple mode: the employee's own harnesses trust the Gateway's private CA through the session environment
# pam_env reads /etc/environment for every login, including SSH; no shell rc file is edited.
ENVIRONMENT = Path("/etc/environment")
CA_BEGIN, CA_END = "# >>> mcpgw managed ca >>>", "# <<< mcpgw managed ca <<<"
# A login-time variable misses the desktop session that ran the install: its terminal server and Codex's background
# app-server keep the environment they started with. Codex reads the system roots when no CA variable is set,
# so simple mode puts the Gateway root in the system store; Claude keeps the managed-settings variable.
SYSTEM_TRUST = ((Path("/usr/local/share/ca-certificates"), ("update-ca-certificates",)),
                (Path("/etc/pki/ca-trust/source/anchors"), ("update-ca-trust", "extract")))
HARNESS_VERSIONS = {}


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def harness_paths(binaries):
    paths = list(binaries.values())
    entry = Path(binaries.get("codex", "")).resolve()
    node = shutil.which("node")
    if not node or entry.parts[-4:] != ("@openai", "codex", "bin", "codex.js") or not entry.is_file():
        return paths
    # Resolve without executing the npm wrapper, which would start a harness as root.
    script = r'''
const fs = require('node:fs'), path = require('node:path');
const entry = process.argv[1], resolve = require('node:module').createRequire(entry).resolve;
const machine = {x64: 'x86_64', arm64: 'aarch64'}[process.arch];
const suffix = {linux: 'unknown-linux-musl', darwin: 'apple-darwin', win32: 'pc-windows-msvc'}[process.platform];
if (!machine || !suffix) process.exit(1);
let vendor;
try {
  vendor = path.join(path.dirname(resolve('@openai/codex-' + process.platform + '-' + process.arch + '/package.json')), 'vendor');
} catch {
  vendor = path.join(path.dirname(entry), '..', 'vendor');
}
const binary = path.join(vendor, machine + '-' + suffix, 'bin', process.platform === 'win32' ? 'codex.exe' : 'codex');
if (fs.existsSync(binary)) process.stdout.write(fs.realpathSync(binary));
'''
    try:
        result = subprocess.run([node, "-e", script, str(entry)], capture_output=True, text=True, timeout=5,
                                check=True, env={k: v for k, v in os.environ.items()
                                                 if k not in ("NODE_OPTIONS", "NODE_PATH")})
        native = Path(result.stdout.strip())
        if result.stdout.strip() and native.is_absolute() and native.is_file() and str(native) not in paths:
            paths.append(str(native))
    except (OSError, subprocess.SubprocessError):
        pass
    return paths


def kit_version(folder):
    digest = hashlib.sha256()
    for name in PROGRAM_FILES:
        digest.update(name.encode() + b"\0" + (Path(folder) / name).read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()


def machine_id():
    """Names this PC to the Gateway, so a reinstall here continues the earlier device and a copy elsewhere does not.
    A hash with a fixed label: the raw /etc/machine-id is never sent."""
    try:
        raw = Path("/etc/machine-id").read_text().strip()
    except OSError:
        return None
    return hashlib.sha256(b"mcpgw-machine:" + raw.encode()).hexdigest() if raw else None


def protected(path):
    return all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in (path, *path.parents))


def private_write(path, content):
    # Atomic and never follow an existing output symlink.
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, filename = tempfile.mkstemp(dir=path.parent, prefix=".mcpgw-")
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as output:
            output.write(content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def request(config, path, body=None, *, credential=True, download=None, deadline=None):
    context = verify_transport(config)
    headers = {"Content-Type": "application/json"}
    if credential:
        headers["X-Endpoint-Key"] = config["device_key"]
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(config["gateway_url"] + path, data=data, headers=headers)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise KitRefusal("장치 자격을 다른 주소로 전달하지 않습니다")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=context))
    with opener.open(req, timeout=min(15, max(.001, deadline-time.monotonic())) if deadline is not None else 15) as response:
        if download is not None:
            total = 0
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError('소스 수신 기한이 지났습니다')
                block = response.read(65536)
                if not block:
                    break
                total += len(block)
                if total > 128 << 20:
                    raise KitRefusal('소스 크기 상한')
                download.write(block)
            return response.headers
        return json.loads(response.read(131072))


def revoke_self(config):
    """키트를 제거할 때 이 장치의 서버 자격도 함께 철회한다(관리자의 등록 해제와 같은 결과).
    서버에 닿지 않아도 PC 제거는 계속하고, 그때는 관리자 콘솔의 등록 해제가 남는다고 알린다."""
    if not (isinstance(config, dict) and config.get("device_key") and config.get("gateway_url")):
        return
    try:
        request(config, "/api/endpoint/self/revoke", {}, deadline=time.monotonic() + 10)
        print("서버의 장치 등록을 해제했습니다")
    except urllib.error.HTTPError as exc:
        print("서버에서 이미 등록 해제된 장치입니다" if exc.code == 401
              else f"서버 등록 해제 실패(HTTP {exc.code}): 관리자 콘솔에서 등록 해제하세요")
    except Exception as exc:  # noqa: BLE001 - 오프라인·인증서 문제여도 PC 제거는 이어 간다
        print(f"서버에 연결하지 못해 등록 해제를 못 했습니다({type(exc).__name__}): 관리자 콘솔에서 등록 해제하세요")


def verify_transport(config):
    observer = load_module("transport_observer", Path(__file__).with_name("agent.py"))
    observer.GATEWAY_URL = config["gateway_url"]
    observer.CONFIG["ENDPOINT_TAILSCALE_NODE_ID"] = config.get("tailscale_node_id", "")
    observer.validate_gateway()
    parsed = urlsplit(config["gateway_url"])
    if parsed.path not in ("", "/") or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise KitRefusal("Gateway 기본 주소만 허용합니다")
    return observer.tls_context(config.get("ca_certificate", ""), config.get("ca_sha256", ""))


def apply_policy(policy):
    if set(policy["files"]) != set(FILES):
        raise KitRefusal("지원하지 않는 관리형 파일 목록")
    for name, target in FILES.items():
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        if not protected(target.parent) or target.is_symlink():
            raise KitRefusal("관리형 설정 경로가 보호되지 않았습니다")
        private_write(target, policy["files"][name])
        target.chmod(0o644)


CLIENT_SYSTEM = {"copilot-managed-settings.json": Path("/etc/github-copilot/managed-settings.json"),
                 "opencode.json": Path("/etc/opencode/opencode.json")}


def user_file(path, uid, text=None):
    """Read (text None) or replace a file in the employee's own folder as root without following a link they placed:
    the folder is opened O_NOFOLLOW and owned by them, the file is opened relative to it, and a new file is theirs."""
    folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(folder).st_uid != uid:
            return None
        if text is None:
            try:
                fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=folder)
            except FileNotFoundError:
                return ""
            with os.fdopen(fd, encoding="utf-8") as handle:
                return handle.read() if os.fstat(handle.fileno()).st_uid == uid else None
        temporary = "." + path.name + "." + secrets.token_hex(4)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            os.fchown(handle.fileno(), uid, pwd.getpwuid(uid).pw_gid)
        os.rename(temporary, path.name, src_dir_fd=folder, dst_dir_fd=folder)
        return text
    finally:
        os.close(folder)


def system_client_file(target, text):
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if not protected(target.parent) or target.is_symlink():
        raise KitRefusal("AI 클라이언트 관리형 설정 경로가 보호되지 않았습니다")
    private_write(target, text)
    target.chmod(0o644)


def apply_client_files(config, policy, files=None):
    """Cursor, Grok Build, Copilot and OpenCode settings for the Gateway's relay; the names written."""
    uid = pwd.getpwnam(config["username"]).pw_uid
    access = load_module("kit_access", Path(__file__).with_name("kit_access.py"))
    return access.apply_client_files(policy.get("client_files") or {} if files is None else files,
                                     pwd.getpwuid(uid).pw_dir, CLIENT_SYSTEM, system_client_file,
                                     lambda path: user_file(path, uid), lambda path, text: user_file(path, uid, text))


def kwatch_unit(user):
    return f"mcpgw-kwatch-{user}.service"


def kwatch_preflight(sensor, btf=Path("/sys/kernel/btf/vmlinux")):
    if not sensor.is_file():
        return "sensor_missing"
    if os.uname().machine != "x86_64":
        return "architecture_unsupported"
    if not btf.is_file():
        return "btf_missing"
    try:
        # Legacy builds would start the sensor on an unknown option.
        marker = b"KWATCH_PREFLIGHT_V1"
        if marker not in sensor.read_bytes():
            return "preflight_unavailable"
        probe = subprocess.run([str(sensor), "--check"], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return "preflight_failed"
    if probe.returncode == 0 and probe.stdout.strip() == marker:
        return "ready"
    return {3: "load_rejected", 4: "attach_rejected"}.get(probe.returncode, "preflight_failed")


def kwatch_for_install(username):
    watch = kwatch_preflight(Path(__file__).with_name(KWATCH.name))
    if watch != "ready":
        previous = STATE / username / "config.json"
        if previous.is_file() and json.loads(previous.read_text()).get("kernel_watch"):
            raise KitRefusal(f"센서 점검 실패({watch}). 기존 관리형 설치를 유지합니다.")
        print(f"커널 센서 설치 생략({watch}). 관리형 PC 설정은 계속 설치합니다.", file=sys.stderr)
    return watch


def managed_python():
    selected = Path(sys.executable)
    system = Path("/usr/bin/python3")
    if sys.version_info < (3, 10):
        raise KitRefusal("관리형 키트에 Python 3.10 이상이 필요합니다")
    if selected.resolve() == system.resolve() and protected(system) and protected(system.resolve()):
        return str(system)
    if re.fullmatch(r"/usr/(?:local/)?bin/python3\.(?:10|11|12)", str(selected)) and protected(selected) and protected(selected.resolve()):
        return str(selected)
    raise KitRefusal("관리자가 설치한 Python 경로에서 install.sh로 실행하세요")


def legacy_linux_preflight(mode):
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        return
    version = release.get("VERSION_ID")
    if release.get("ID") != "ubuntu" or version not in {"16.04", "18.04"}:
        return
    if mode == "isolated":
        raise KitRefusal(f"Ubuntu {version}에서는 이전 격리 계정을 갱신할 수 없습니다. 기존 설치를 유지합니다.")
    try:
        service = subprocess.run(["systemctl", "show", "--property=Version"],
                                 capture_output=True, text=True, timeout=5)
        if service.returncode == 0 and service.stdout.strip().startswith("Version="):
            return
    except (OSError, subprocess.SubprocessError):
        pass
    raise KitRefusal(f"Ubuntu {version}에서 관리형 연결을 설치하려면 실행 중인 시스템 systemd가 필요합니다")


def kwatch_unit_text(user, uid, observer, python="/usr/bin/python3"):
    # Restart=always brings it back a second after any kill; RefuseManualStop refuses `systemctl stop` even to root.
    # Staying down (masked, sensor unloadable) fails the kernel_watch check and the Gateway quarantines the PC.
    return ("[Unit]\nDescription=MCP Gateway kernel watch\nAfter=network-online.target "
            f"mcpgw-managed-{user}.service\nRefuseManualStop=yes\n\n[Service]\nType=simple\n"
            f"ExecStart={python} -I -S {PROGRAMS}/kernel_watch.py --config {observer} --uid {uid} --mode block "
            f"--sensor {KWATCH} --relay-file {ENFORCEMENT}/mcpgw-{user}/mcp-bridge "
            f"--relay-file {ENFORCEMENT}/mcpgw-{user}/header-helper "
            f"--exempt-unit mcpgw-managed-{user}.service\n"
            "Restart=always\nRestartSec=1\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n")


def kernel_watch_alive(uid, wait=10):
    # A killed watch is back within about five seconds (Restart=always); a heartbeat in that gap must not quarantine.
    for attempt in range(wait + 1):
        try:
            state = json.loads(Path(f"/run/mint-kwatch-{uid}.state").read_text())
            if isinstance(state, dict) and state.get("ready"):
                pid = int(state["pid"])
                if b"kernel_watch.py" in Path(f"/proc/{pid}/cmdline").read_bytes():
                    if "sensor_pid" not in state:  # Rolling upgrade from a controller without child status.
                        return True
                    child = Path(f"/proc/{int(state['sensor_pid'])}")
                    status = dict(line.split(":", 1) for line in (child / "status").read_text().splitlines() if ":" in line)
                    if int(status["PPid"]) == pid and (child / "exe").resolve(strict=True) == KWATCH:
                        return True
        except (OSError, ValueError, KeyError, TypeError):
            pass
        if attempt < wait:
            time.sleep(1)
    return False


def checks(config, policy, *, findings=None):
    hashes, health = confinement_checks(config, policy, findings=findings)
    if config.get("kernel_watch"):
        health["kernel_watch"] = kernel_watch_alive(config["uid"])
    return hashes, health


def confinement_checks(config, policy, *, findings=None):
    uid, name = config["uid"], "mcpgw-" + config["username"]
    account = pwd.getpwnam(config["username"])
    commands_ok, commands = load_module("command_settings", Path(__file__).with_name("agent.py")).user_command_settings(getattr(account, "pw_dir", ""))
    if findings is not None:
        findings.extend(commands)
    if config.get("mode") == "simple":
        # Nothing is confined: the managed files, as rendered and root-owned, are all there is to report.
        hashes = {name: hashlib.sha256(target.read_bytes()).hexdigest() for name, target in FILES.items()}
        return hashes, {"protected_configs": all(protected(p) and not p.is_symlink() and p.stat().st_mode & 0o777 == 0o644
                                                 for p in FILES.values())}
    groups = {grp.getgrgid(g).gr_name for g in os.getgrouplist(account.pw_name, account.pw_gid)}
    profiles = set(Path("/sys/kernel/security/apparmor/profiles").read_text().splitlines())
    rule_file = Path("/usr/local/lib/mcpgw-enforcement") / name / "egress.nft"
    nft = subprocess.run(["nft", "-j", "list", "table", "inet", f"mcpgw_uid_{uid}"], capture_output=True, check=True, text=True)
    # Compare the actual kernel expressions to the root-installed file, excluding
    # volatile packet counters/handles. Removing or broadening a rule is a mismatch.
    expected = subprocess.run(["nft", "-j", "-c", "-f", str(rule_file)], capture_output=True, text=True, check=True)
    # nft -c checks syntax but does not emit a ruleset. Retain a canonical kernel
    # baseline captured immediately after installation; read it on every heartbeat.
    baseline = json.loads(Path(config["nft_baseline"]).read_text())
    def stable(value):
        if isinstance(value, dict):
            return {k: stable(v) for k, v in value.items() if k not in {"handle", "counter", "metainfo"}}
        if isinstance(value, list):
            return [stable(item) for item in value if not (isinstance(item, dict) and set(item) <= {"counter", "metainfo"})]
        return value
    hashes = {name: hashlib.sha256(target.read_bytes()).hexdigest() for name, target in FILES.items()}
    suffixes = (("", "-codex-entry", "-claude-entry", "-bound-codex", "-bound-claude",
                 "-bound-codex-tool", "-bound-claude-tool", "-bound-credential")
                if config.get("broker_binding", "warn") == "enforce" else ("", "-codex", "-claude", "-credential"))
    absent = {"codex", "claude"} - set(config.get("harnesses", ("codex", "claude")))
    suffixes = [suffix for suffix in suffixes if not any(h in suffix for h in absent)]
    return hashes, {"apparmor_enforcing": all(f"{name}{suffix} (enforce)" in profiles for suffix in suffixes),
                    "nftables_active": expected.returncode == 0 and stable(json.loads(nft.stdout)) == stable(baseline),
                    "protected_configs": all(protected(p) and not p.is_symlink() and p.stat().st_mode & 0o777 == 0o644 for p in FILES.values()),
                    "user_command_helpers": commands_ok,
                    "ordinary_account": account.pw_uid == uid and account.pw_shell == str(rule_file.parent / "login-shell")
                       and not groups & PRIVILEGED}


def host_report(config):
    """Every other login account on this device. The managed profile confines one UID;
    the rest are reported so the Console shows them as bypass paths, not as enforced."""
    accounts = []
    for entry in pwd.getpwall():
        if (entry.pw_uid in (0, config["uid"], 65534) or entry.pw_uid < 1000
                or entry.pw_shell.endswith(("nologin", "false", "sync"))):
            continue
        groups = set()
        for gid in os.getgrouplist(entry.pw_name, entry.pw_gid):
            try:
                groups.add(grp.getgrgid(gid).gr_name)
            except KeyError:  # a gid with no group entry grants nothing by name
                continue
        accounts.append({"name": entry.pw_name[:64], "uid": entry.pw_uid, "privileged_groups": sorted(groups & PRIVILEGED)})
    return {"kernel": os.uname().release[:120], "wsl": "microsoft" in Path("/proc/version").read_text().lower(),
            "other_accounts": accounts[:64], **({"harnesses": dict(HARNESS_VERSIONS)} if HARNESS_VERSIONS else {})}


def forget_stale_sign_in(home: str) -> None:
    """Claude Code keeps "needs sign-in" marks for MCP servers in the account's home, and the home
    outlives a reinstall. The managed servers sign in with this device's helper, so a mark left by
    an earlier device hides them as unauthenticated. Every path component is opened without
    following links: the folders belong to the employee's managed account, this runs as root."""
    folder = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in (*Path(home).parts[1:], ".claude"):
            inner = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)
            os.close(folder)
            folder = inner
        os.unlink("mcp-needs-auth-cache.json", dir_fd=folder)
    except FileNotFoundError:
        pass
    finally:
        os.close(folder)


# -- Launchers the employee's own shells find first. A terminal opened before the install has no launcher
# function, and its PATH (from the session's ~/.profile) lists ~/.local/bin ahead of /usr/local/bin, so
# `claude` there could run an unmanaged copy under the employee's account.
# Claude Code's native installer leaves a launcher the user replaced in place and keeps installing versions
# beside it; other installers may rewrite theirs, so the service puts ours back . --
HOME_LAUNCHER_DIRS = (".local/bin", "bin", ".npm-global/bin")
HOME_MARK = b"#!/bin/sh\n# mcpgw home launcher\n"
HOME_LAUNCHER_EVERY = 300


def _open_dir(home, sub):
    """The folder under the employee's home, every component opened without following links."""
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in sub.split("/"):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
    except OSError:
        os.close(fd)
        raise
    return fd


def _is_ours(name, folder):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=folder)
    except OSError:
        return False
    try:
        return os.read(fd, len(HOME_MARK)) == HOME_MARK
    finally:
        os.close(fd)


def home_launchers(config):
    """Point the employee's own harness launchers at the managed ones; keep what was there to restore."""
    if config.get("owner_uid") is None:
        return []
    person = pwd.getpwuid(config["owner_uid"])
    keep = STATE / config["username"] / "home-launchers"
    keep.mkdir(mode=0o700, parents=True, exist_ok=True)
    replaced = []
    for sub in HOME_LAUNCHER_DIRS:
        try:
            folder = _open_dir(person.pw_dir, sub)
        except OSError:
            continue
        try:
            for name in config.get("harnesses") or ("codex", "claude"):
                try:
                    info = os.stat(name, dir_fd=folder, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                key = sub.replace("/", "_") + "-" + name
                if stat.S_ISLNK(info.st_mode):
                    (keep / (key + ".symlink")).write_text(os.readlink(name, dir_fd=folder), encoding="utf-8")
                elif stat.S_ISREG(info.st_mode) and not _is_ours(name, folder):
                    source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=folder)
                    with os.fdopen(source, "rb") as handle:
                        (keep / key).write_bytes(handle.read())
                else:
                    continue
                os.unlink(name, dir_fd=folder)
                target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755, dir_fd=folder)
                try:
                    os.write(target, HOME_MARK + f'exec /usr/local/bin/{name} "$@"\n'.encode())
                    os.fchown(target, person.pw_uid, person.pw_gid)
                    os.fchmod(target, 0o755)
                finally:
                    os.close(target)
                replaced.append(f"~/{sub}/{name}")
        finally:
            os.close(folder)
    return replaced


def restore_home_launchers(config):
    if config.get("owner_uid") is None:
        return
    person = pwd.getpwuid(config["owner_uid"])
    keep = STATE / config["username"] / "home-launchers"
    for sub in HOME_LAUNCHER_DIRS:
        try:
            folder = _open_dir(person.pw_dir, sub)
        except OSError:
            continue
        try:
            for name in ("codex", "claude"):
                key = sub.replace("/", "_") + "-" + name
                link, copied = keep / (key + ".symlink"), keep / key
                if not (link.is_file() or copied.is_file()) or not _is_ours(name, folder):
                    continue
                os.unlink(name, dir_fd=folder)
                if link.is_file():
                    os.symlink(link.read_text(encoding="utf-8"), name, dir_fd=folder)
                    os.chown(name, person.pw_uid, person.pw_gid, dir_fd=folder, follow_symlinks=False)
                else:
                    target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755, dir_fd=folder)
                    try:
                        os.write(target, copied.read_bytes())
                        os.fchown(target, person.pw_uid, person.pw_gid)
                    finally:
                        os.close(target)
        finally:
            os.close(folder)


def ours(text, gateway_url):
    """A file this kit rendered: backing it up as the employee's own would put the managed copy back on removal."""
    return (gateway_url + "/mcp/") in text or '"allowManagedHooksOnly": true' in text or "allow_managed_hooks_only = true" in text


def edit_environment(values):
    """Our block in /etc/environment: the CA variables, or none. A value the organization already set wins."""
    try:
        text = ENVIRONMENT.read_text(encoding="utf-8")
    except FileNotFoundError:
        text = ""
    kept = re.sub(rf"\n?{re.escape(CA_BEGIN)}.*?{re.escape(CA_END)}\n", "\n", text, flags=re.S)
    kept = kept if kept.strip() else ""
    taken = {line.split("=", 1)[0].strip() for line in kept.splitlines() if "=" in line and not line.lstrip().startswith("#")}
    values = {k: v for k, v in values.items() if k not in taken}
    if values:
        kept = (kept.rstrip("\n") + "\n" if kept.strip() else "") + CA_BEGIN + "\n" + "".join(
            f'{k}="{v}"\n' for k, v in values.items()) + CA_END + "\n"
    if kept != text:
        private_write(ENVIRONMENT, kept)
        ENVIRONMENT.chmod(0o644)


def ca_environment(config):
    path = PROGRAMS / f"ca-{config['uid']}.crt"
    if not config.get("ca_certificate"):
        return {}
    # With the root in the system store Codex needs no variable, and one would hide a store that lost the root.
    if config.get("system_trust"):
        return {"NODE_EXTRA_CA_CERTS": str(path)}
    return {"NODE_EXTRA_CA_CERTS": str(path), "CODEX_CA_CERTIFICATE": str(path)}


def system_trust(uid, certificate):
    """Put this install's Gateway root in the system store, or take it out (certificate None).
    True when the store now holds it; False on a distribution without a known store."""
    for folder, command in SYSTEM_TRUST:
        if not (folder.is_dir() and shutil.which(command[0])):
            continue
        anchor = folder / f"mcpgw-{uid}.crt"
        if certificate:
            private_write(anchor, certificate)
            anchor.chmod(0o644)
        elif anchor.exists():
            anchor.unlink()
        else:
            return False
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=180)
        return bool(certificate)
    return False


def restart_codex_daemons(uid):
    """Codex's background app-server loaded its roots when it started. End the employee's running one so the next
    `codex` starts a fresh one that trusts the Gateway; an open Codex window reconnects or is started again."""
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != uid:
                continue
            argv = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if Path(os.fsdecode(argv[0])).name == "codex" and b"app-server" in argv and (
                b"--managed-daemon" in argv or b"daemon" in argv):
            with contextlib.suppress(OSError):
                os.kill(int(entry.name), signal.SIGTERM)


DEFAULT_PORTS = {"https": 443, "http": 80}
ROUTE_PATH = re.compile(r"/mcp/[A-Za-z0-9][A-Za-z0-9._-]{0,127}/?")


def trusted_gateway(user, folder=PROGRAMS, owner=0):
    """The Gateway the managed service recorded for this account: a root-owned status file nobody else can write.
    None when there is no such record."""
    path = Path(folder) / f"status-{user}.json"
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return None
        gateway = json.loads(path.read_text(encoding="utf-8")).get("gateway")
    except (OSError, ValueError, AttributeError):
        return None
    return gateway if isinstance(gateway, str) and gateway else None


def gateway_route(url, gateway):
    """One of the Gateway's MCP routes: the recorded Gateway's scheme, host and port, a /mcp/<server>/ path, and no
    credentials, query or fragment."""
    try:
        want, got = urlsplit(gateway), urlsplit(url)
        same_port = (want.port or DEFAULT_PORTS[want.scheme]) == (got.port or DEFAULT_PORTS[got.scheme])
    except (ValueError, KeyError):
        return False
    return (got.scheme == want.scheme and bool(got.hostname) and got.hostname == want.hostname and same_port
            and want.path in ("", "/") and not (got.username or got.password or got.query or got.fragment)
            and ROUTE_PATH.fullmatch(got.path) is not None)


def bridge(args):
    """The relay adds the device-bound token, so it relays to the recorded Gateway's MCP routes only; with no record
    of the Gateway it relays nothing."""
    user = Path(args.socket).name.removeprefix("mcpgw-").removesuffix(".sock")
    gateway = trusted_gateway(user)
    if not gateway:
        print("게이트웨이 주소를 확인하지 못해 중계하지 않습니다. `mint --check`로 연결 상태를 확인하세요.", file=sys.stderr)
        raise SystemExit(3)
    if not gateway_route(args.url, gateway):
        print("게이트웨이의 MCP 경로만 중계합니다.", file=sys.stderr)
        raise SystemExit(2)
    return load_module("mcp_relay", Path(__file__).with_name("mcp_relay.py")).bridge(
        args.url, lambda: broker_header(args.socket), args.ca)


def write_helper(user, python):
    """Simple mode's header helper, at the path the Gateway renders for every Linux device. A script, not the
    helper script runs without a user profile or compiler."""
    folder = ENFORCEMENT / ("mcpgw-" + user)
    for node in (ENFORCEMENT, folder):
        node.mkdir(mode=0o755, exist_ok=True)
        node.chmod(0o755)
    helper = folder / "header-helper"
    private_write(helper, f"#!/bin/sh\nexec {python} -I -S {PROGRAMS}/managed-linux.py header --socket /run/mcpgw-{user}.sock\n")
    helper.chmod(0o755)
    # AI clients without a header command (Cursor, Copilot, OpenCode, ...) start this as a local MCP server.
    relay = folder / "mcp-bridge"
    private_write(relay, f"#!/bin/sh\nexec {python} -I -S {PROGRAMS}/managed-linux.py bridge --socket /run/mcpgw-{user}.sock \"$@\"\n")
    relay.chmod(0o755)


def redact_diagnostic(text, credentials=()):
    for value in credentials:
        if value:
            text = text.replace(str(value), "[비밀 숨김]")
    return "\n".join(line for line in text.splitlines() if not re.search(
        r"token|secret|credential|api[_-]?key|device[_ -]?key|bearer|authorization|password|passwd|비밀번호|장치.?키", line, re.I))


def diagnostic(stage, error, credentials=()):
    """Keep stderr across attempts, without command arguments or response bodies."""
    detail = (getattr(error, "stderr", "") or "") if isinstance(error, subprocess.SubprocessError) else ""
    if isinstance(detail, bytes):
        detail = detail.decode("utf-8", "replace")
    detail = redact_diagnostic(detail, credentials)
    try:
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not protected(STATE):
            raise KitRefusal("설치 로그 경로가 보호되지 않았습니다")
        fd = os.open(STATE / "setup.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {stage} {type(error).__name__}"
                         f" {preparation_error(error) if error else ''}\n{detail}\n")
    except (OSError, ValueError):
        pass  # 기록 실패가 원래 오류를 가리면 안 된다(권한 없는 상태 폴더 등)


def preparation_error(error):
    """The kit's own sentence (kit_reason) whole; otherwise only error classes/codes: a URL or response body may
    contain credentials."""
    if isinstance(error, ValueError) and getattr(error, "kit_reason", None):
        return error.kit_reason
    if isinstance(error, urllib.error.HTTPError):
        return f"HTTP {error.code}"
    reason = getattr(error, "reason", error)
    if isinstance(reason, ssl.SSLError):
        return "TLS 인증서·연결 확인 필요"
    if isinstance(reason, TimeoutError):
        return "게이트웨이 응답 시간 초과"
    if isinstance(error, OSError):
        return f"네트워크 연결 실패 ({type(reason).__name__})"
    return {KeyError: "정책 응답 필수 항목 누락", ValueError: "설치 설정·정책 검증 실패"}.get(
        type(error), type(error).__name__)


def preparation_request(config, path, body=None, *, credential=True):
    for attempt in range(3):
        try:
            return request(config, path, body, credential=credential)
        except OSError as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(exc, urllib.error.HTTPError):
                retry = body is None and exc.code in (502, 503, 504)
            else:
                # A lost POST response can already have consumed the one-use token; only refusal/DNS is safe.
                retry = (not isinstance(reason, ssl.SSLError) and
                         (body is None or isinstance(reason, ConnectionRefusedError) or
                          isinstance(reason, socket.gaierror) and reason.errno == socket.EAI_AGAIN))
            if not retry or attempt == 2:
                raise
            time.sleep(attempt + 1)


def enroll(bundle, username, uid, mode="isolated", platform="linux"):
    """Network preparation only; no installed file or OS task is changed."""
    python = managed_python() if platform == "linux" else None
    watch = kwatch_for_install(username) if platform == "linux" else None
    verify_transport(bundle)
    if not bundle.get("enrollment_token"):
        access = load_module("kit_access", Path(__file__).with_name("kit_access.py"))
        bundle = access.login(bundle, request, kit_screen.login_inputs)
    bundle = dict(bundle, device_key=secrets.token_urlsafe(32))
    machine = machine_id() if platform == "linux" else None
    access = load_module("kit_access", Path(__file__).with_name("kit_access.py"))
    previous = access.previous_install(bundle, [STATE / username / "config.json"])
    if platform == "linux" and mode == "isolated" and not previous:
        raise KitRefusal("기존 격리 설치의 등록 정보가 이 키트의 서버 주소·인증서와 맞지 않습니다"
                         " · 이 서버로 옮기려면 install.sh --remove로 기존 연결을 지운 뒤 새 키트로 다시 설치하세요")
    try:
        enrolled = preparation_request(previous or bundle, "/oauth/device-enroll", {"enrollment_token": bundle["enrollment_token"],
            "device_key": bundle["device_key"], "hostname": socket.gethostname(), "local_username": username,
            "local_uid": uid, "mode": mode, "platform": platform, **({"machine_id": machine} if machine else {}),
            **({"linux_python": python} if python and python != "/usr/bin/python3" else {})}, credential=previous is not None)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 409, 410):
            raise access.LoginError(access.reject_reason(exc) or "등록 자격 확인 필요 · 새 키트로 다시 시도") from None
        raise
    config = {k: bundle[k] for k in ("gateway_url", "tailscale_node_id", "device_key")}
    config.update({k: bundle[k] for k in ("ca_certificate", "ca_sha256", "manifest_pubkey", "local_engine") if k in bundle})
    config["endpoint_id"] = enrolled["endpoint_id"]
    if watch is not None:
        config["kernel_watch_preflight"] = watch
    policy = preparation_request(config, "/api/endpoint/managed-policy")
    if (policy["tailscale_node_id"] != config["tailscale_node_id"]
            or policy.get("gateway_url", config["gateway_url"]) != config["gateway_url"]):
        raise KitRefusal("설치 키트와 정책의 게이트웨이가 다릅니다")
    if set(policy["files"]) != set(FILES):
        raise KitRefusal("지원하지 않는 관리형 파일 목록")
    config.update(gateway_ips=policy["gateway_ips"], gateway_port=policy["gateway_port"], policy_hash=policy["policy_hash"],
                  proxy_port=policy.get("proxy_port"))
    return config, policy, enrolled


def install(args, prepared=None):
    if os.geteuid() != 0:
        raise KitRefusal("조직 관리자가 root로 설치해야 합니다")
    python = managed_python()
    # Direct installs never select a companion. Only bootstrap can supply
    # the authenticated renewal of a previously isolated registration.
    if prepared is None:
        config_path = STATE / args.user / "config.json"
        if config_path.exists() and json.loads(config_path.read_text()).get("mode") != "simple":
            raise KitRefusal("기존 설치는 install.sh로 갱신하세요.")
        args.mode = "simple"
    simple = args.mode == "simple"
    if prepared is None:
        legacy_linux_preflight(args.mode)
    bundle = json.loads(args.enrollment.read_text())
    verify_transport(bundle)
    person = pwd.getpwnam(args.user)
    if person.pw_uid < 1000 or not person.pw_dir.startswith("/home/"):
        raise KitRefusal("/home의 실제 일반 사용자만 지원합니다")
    groups = {grp.getgrgid(g).gr_name for g in os.getgrouplist(person.pw_name, person.pw_gid)}
    binaries = {}
    selected_clients = dict(s.split("=", 1) for s in args.client)
    if simple:
        # The employee's own harnesses, wherever their installer put them: nothing is copied or pinned.
        binaries = {name: path for name, path in selected_clients.items() if name in ("codex", "claude")}
    else:
        if groups & PRIVILEGED:
            raise KitRefusal("관리 권한이 있는 계정에는 일반 사용자 집행을 설치할 수 없습니다")
        if subprocess.run(["pgrep", "-u", str(person.pw_uid)], capture_output=True).returncode == 0:
            raise KitRefusal("해당 계정의 기존 비관리 세션을 종료한 뒤 설치하세요")
        for dependency in ("gcc", "nft", "apparmor_parser", "systemctl"):
            if not shutil.which(dependency):
                raise KitRefusal("관리자가 먼저 설치할 필수 구성요소: " + dependency)
        if not Path("/sys/module/apparmor/parameters/enabled").read_text().startswith("Y"):
            raise KitRefusal("이 시스템에서 AppArmor 집행을 사용할 수 없습니다")
        enforcer = load_module("enforcer", Path(__file__).with_name("enforce-linux.py"))
        # Reject a mistaken owner before spending the one-time enrollment token.
        enforcer.nft_rules(person.pw_uid, [], 443, owner_uid=args.owner_uid)
        if args.owner_uid is not None:
            pwd.getpwuid(args.owner_uid)
        for name in ("codex", "claude"):
            candidate = selected_clients.get(name) or str(Path("/opt/mcpgw-approved") / name)
            if name not in selected_clients and not Path(candidate).is_file():
                continue  # 이 PC에 없는 하네스는 관리 대상에서 뺀다
            binary = enforcer.trusted_binary(candidate)
            if binary.read_bytes()[:4] != b"\x7fELF":
                raise KitRefusal("공식 native ELF 배포판이 필요합니다: " + name)
            binaries[name] = str(binary)
        # Before the one-time enrollment token is spent, not halfway through the install.
        if not binaries:
            raise KitRefusal("관리할 하네스(codex·claude)가 없습니다")
        if "codex" in binaries:
            enforcer.companions("codex", Path(binaries["codex"]))
    source = Path(__file__).parent
    config, policy, enrolled = prepared if prepared is not None else enroll(bundle, args.user, person.pw_uid, args.mode)
    watch = config.get("kernel_watch_preflight") or kwatch_for_install(args.user)
    if (STATE / args.user).exists():
        rollback(args)
    PROGRAMS.mkdir(mode=0o755, parents=True, exist_ok=True)
    if not protected(PROGRAMS):
        raise KitRefusal("프로그램 경로가 root 관리 경로가 아닙니다")
    for name in PROGRAM_FILES:
        private_write(PROGRAMS / name, (source / name).read_text())
        (PROGRAMS / name).chmod(0o755)
    if watch == "ready":
        KWATCH.write_bytes((source / KWATCH.name).read_bytes())
        KWATCH.chmod(0o755)
    pip_archive = source / 'pip.zip'
    if pip_archive.is_file():
        (PROGRAMS / 'pip.zip').write_bytes(pip_archive.read_bytes())
        (PROGRAMS / 'pip.zip').chmod(0o644)
    folder = STATE / args.user
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.chmod(0o700)
    if not protected(folder):
        raise KitRefusal("장치 비밀 경로가 root 관리 경로가 아닙니다")
    config_path = folder / "config.json"
    ca_path = PROGRAMS / f"ca-{person.pw_uid}.crt"
    if config.get("ca_certificate"):
        private_write(ca_path, config["ca_certificate"])
        ca_path.chmod(0o644)
    trusted = bool(simple and config.get("ca_certificate") and system_trust(person.pw_uid, config["ca_certificate"]))
    # Simple mode answers any process of the employee by UID (broker_binding "uid"): there is no profile to bind to.
    config.update(endpoint_id=enrolled["endpoint_id"], username=args.user, uid=person.pw_uid,
                  owner_uid=None if simple else args.owner_uid, mode=args.mode, system_trust=trusted,
                  broker_binding="uid" if simple else args.broker_binding, harnesses=sorted(binaries),
                  harness_paths=harness_paths(binaries),
                  socket=f"/run/mcpgw-{args.user}.sock", nft_baseline=str(folder / "nft-baseline.json"),
                  kernel_watch=watch == "ready", kernel_watch_preflight=watch)
    private_write(config_path, json.dumps(config))
    for target in FILES.values():
        if target.exists() and not ours(target.read_text(), config["gateway_url"]):
            private_write(folder / (target.name + ".backup"), target.read_text())
    apply_policy(policy)
    forget_stale_sign_in(person.pw_dir)
    if simple:
        write_helper(args.user, python)
        edit_environment(ca_environment(config))
        if trusted:
            restart_codex_daemons(person.pw_uid)
    else:
        subprocess.run([python, str(PROGRAMS / "enforce-linux.py"), "--user", args.user,
                        *(["--owner-uid", str(args.owner_uid)] if args.owner_uid is not None else []),
                        "--gateway-port", str(policy["gateway_port"]),
                        *(["--ca", str(ca_path)] if config.get("ca_certificate") else []),
                        *(["--proxy-port", str(policy["proxy_port"]), "--proxy-env", json.dumps(policy["proxy_environment"])]
                          if policy.get("proxy_port") else []),
                        *[part for ip in policy["gateway_ips"] for part in ("--gateway-ip", ip)],
                        *[part for name, binary in binaries.items() for part in ("--client", name + "=" + binary)],
                        "--broker-binding", args.broker_binding,
                        "--managed-agent", str(PROGRAMS / "managed-linux.py")], check=True, capture_output=True, text=True)
        baseline = subprocess.check_output(["nft", "-j", "list", "table", "inet", f"mcpgw_uid_{person.pw_uid}"], text=True)
        private_write(Path(config["nft_baseline"]), baseline)
    unit = f"mcpgw-managed-{args.user}.service"
    Path("/etc/systemd/system", unit).write_text(
        "[Unit]\nDescription=MCP Gateway managed endpoint\nAfter=network-online.target apparmor.service\n"
        + ("" if simple else f"Requires=mcpgw-egress-{args.user}.service\n") + "\n[Service]\nType=simple\n"
        f"ExecStart={python} -I -S {PROGRAMS}/managed-linux.py serve --config {config_path}\n"
        "Restart=always\nRestartSec=10\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n")
    if config["kernel_watch"]:
        Path("/etc/systemd/system", kwatch_unit(args.user)).write_text(
            kwatch_unit_text(args.user, person.pw_uid, folder / "observer.json", python))
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    started = time.time()
    subprocess.run(["systemctl", "enable", "--now", unit], check=True, capture_output=True, text=True)
    if config["kernel_watch"]:
        subprocess.run(["systemctl", "enable", "--now", kwatch_unit(args.user)], check=True, capture_output=True, text=True)
    try:
        config["home_launchers"] = [] if simple else home_launchers(config)
    except OSError:
        config["home_launchers"] = []  # a new terminal still gets the launcher function
    if bundle.get("enrollment_token"):
        args.enrollment.unlink()
    command = write_status_shim(python)
    summary = kit_screen.wait_summary(status_path(args.user, "json"), since=started)
    print(json.dumps({"endpoint_id": config["endpoint_id"], "user": args.user, "mode": args.mode,
                      "state": summary.get("state", "unknown"),
                      "service": unit, "status_command": str(command), "home_launchers": config["home_launchers"],
                      "kernel_watch_preflight": watch}))


STATE_LABEL = {"active": "활성", "pending": "활성화 대기", "quarantined": "중지 (점검에서 격리됨)",
               "revoked": "중지 (등록 해제됨)", "unknown": "확인 안 됨"}


def status_path(user, suffix):
    return PROGRAMS / f"status-{user}.{suffix}"


def next_step(summary, now, environment=None):
    """One line: what the employee does next, from the state the service last wrote."""
    environment = os.environ if environment is None else environment
    if now - (summary.get("updated") or 0) > STATUS_STALE_SECONDS:
        return f"서비스 다시 시작: sudo systemctl restart mcpgw-managed-{summary.get('user', '<계정>')}"
    state = summary.get("state", "unknown")
    if state == "pending":
        return "관리자 활성화 대기 — 관리자가 활성화하면 자동으로 연결됩니다"
    if state == "quarantined":
        return "관리자에게 격리 해제를 요청하세요"
    if state == "revoked":
        return "콘솔 내 PC 연결에서 새 설치 파일을 받아 다시 설치하세요"
    if not summary.get("connected"):
        return "게이트웨이 연결을 확인하세요 (네트워크·VPN)"
    signed = summary.get("model_signed_in") or {}
    commands = [command for name, command in (("claude", "claude auth login"), ("codex", "codex login --device-auth"))
                if signed.get(name) is False]
    if commands:
        if summary.get("mode") != "simple":
            user = summary["user"]
            commands = [f"sudo -u {user} /usr/local/lib/mcpgw-enforcement/mcpgw-{user}/login-shell -c '{command}'"
                        for command in commands]
        return "모델 로그인: " + " · ".join(commands)
    # A terminal opened before the install lacks the CA variable: the harness cannot reach the Gateway from it.
    ca = summary.get("ca")
    if summary.get("mode") == "simple" and ca and not summary.get("system_trust") and environment.get("NODE_EXTRA_CA_CERTS") != ca:
        # The managed settings carry the CA for Claude when the Gateway renders it; Codex reads only the session.
        return ("claude는 지금 실행해도 됩니다 · codex는 새 터미널(또는 다시 로그인)에서 실행하세요" if summary.get("claude_ca")
                else "새 터미널(또는 다시 로그인)에서 claude·codex를 실행하세요")
    return "claude 또는 codex를 실행하세요"


def render_status(summary, now, environment=None):
    """What the employee reads: the state, the Gateway, the last report, the kit and the approved servers.
    Only these fields leave the root-owned service; no key, token or policy text."""
    def clock(moment):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(moment))
    updated = summary.get("updated") or 0
    silent = now - updated > STATUS_STALE_SECONDS
    state = "unknown" if silent else summary.get("state", "unknown")
    last, servers = summary.get("last_report"), summary.get("servers")
    local = summary.get("local") or {}
    prepared = f"{local['ready']}/{local['total']}" if local.get("total") else "—"
    lines = [f"장치 상태: {STATE_LABEL.get(state, STATE_LABEL['unknown'])}",
             "보호 점검: " + kit_screen.protection(summary),
             f"게이트웨이: {'연결됨' if summary.get('connected') and not silent else '연결 안 됨'}",
             "마지막 보고: " + (f"{clock(last)} ({max(0, int(now - last))}초 전)" if last else "—"),
             "승인 서버: " + (f"{servers}개" if servers is not None else "—"),
             # The names the harness shows (mcp__<name>__tool): an employee cannot otherwise tell which servers this PC has.
             *(["서버 이름: " + ", ".join(summary["names"])] if summary.get("names") else []),
             # Only servers still approved: one revoked within the hour is not "newly reflected".
             *([f"새로 반영된 서버: {', '.join(fresh)} ({clock(added['at'])}) "
                "— 이미 열려 있는 하네스에 보이지 않으면 다시 시작하세요."]
               if (added := summary.get("added")) and not silent and now - added["at"] < ADDED_SHOWN_SECONDS
               and (fresh := [s for s in added["servers"] if s in (summary.get("names") or [])]) else []),
             "로컬 MCP 준비: " + prepared + (f" ({local['note']})" if local.get("note") and local.get("total") else ""),
             "직원 문서 폴더: " + (", ".join(local["documents"]) if local.get("documents") else "—"),
             "키트 판본: " + (summary.get("kit") or "—")[:12]]
    if silent:
        lines.append("관리형 서비스가 응답하지 않습니다 (마지막 갱신 " + (clock(updated) if updated else "—") + ")")
    lines.append("다음 할 일: " + next_step(summary, now, environment))  # always last: the live view lifts it out
    return "\n".join(lines) + "\n"


# Installed commands run with Python isolated mode.
kit_screen = load_module("kit_screen", Path(__file__).with_name("kit_screen.py"))
Screen = kit_screen.Screen


def model_status(summary):
    """Installer observations survive heartbeats; no provider credentials enter the public summary."""
    try:
        signed = json.loads((PROGRAMS / f"model-{summary['user']}.json").read_text())
    except (OSError, ValueError, KeyError):
        signed = {}
    signed = {name: signed[name] for name in ("claude", "codex")
              if isinstance(signed, dict) and type(signed.get(name)) is bool}
    return {**summary, **({"model_signed_in": signed} if signed else {})}


def publish_status(summary):
    """Root writes, anyone reads: the summary the status command prints, and the same text for an account whose
    profile cannot run Python (`cat` is allowed there)."""
    summary = {**model_status(summary), "updated": time.time()}
    for suffix, text in (("json", json.dumps(summary)), ("txt", render_status(summary, summary["updated"], {}))):
        path = status_path(summary["user"], suffix)
        private_write(path, text)
        path.chmod(0o644)


def ours_shim(path):
    try:
        return SHIM_MARK in path.read_text(errors="replace")[:200]
    except OSError:
        return False


def write_status_shim(python):
    """`mint` 한 단어로 상태 화면을 연다. 다른 프로그램의 `mint`가 이미 있으면 덮지 않고 옛 이름을 쓴다."""
    target = STATUS_SHIM if not STATUS_SHIM.exists() or ours_shim(STATUS_SHIM) else OLD_STATUS_SHIM
    private_write(target, "#!/bin/sh\n" + SHIM_MARK + "\n"
                  f'exec {python} -I -S {PROGRAMS}/managed-linux.py status "$@"\n')
    target.chmod(0o755)
    if target == STATUS_SHIM and ours_shim(OLD_STATUS_SHIM):
        OLD_STATUS_SHIM.unlink(missing_ok=True)
    return target


def account_header(summary):
    """The Authorization the account's harness gets, from its own header helper run as that account."""
    user = summary["user"]
    helper = ENFORCEMENT / ("mcpgw-" + user) / "header-helper"
    command = [str(helper)]
    if os.geteuid() == 0:
        account = pwd.getpwnam(user)
        command = ["setpriv", "--reuid", str(account.pw_uid), "--regid", str(account.pw_gid), "--clear-groups", "--", *command]
    elif summary.get("mode") != "simple" and os.geteuid() != pwd.getpwnam(user).pw_uid:
        # The existing sudo login-shell cannot execute the header helper under AppArmor.
        raise KitRefusal("격리 계정 연결 확인은 관리자 권한으로 실행하세요 (sudo mint --check)")
    done = subprocess.run(command, capture_output=True, text=True, timeout=20, cwd="/", env={"PATH": "/usr/bin:/bin"})
    value = json.loads(done.stdout.strip().splitlines()[-1])["Authorization"]
    if value.startswith("Bearer endpoint-not-active"):
        raise KitRefusal("활성화 전이라 토큰이 없습니다")
    return value


def check_connection(summary):
    """tools/list and initialize over the Gateway with the account's own header (installer and mint --check)."""
    observer = load_module("check_observer", Path(__file__).with_name("agent.py"))
    ca = summary.get("ca")
    certificate = Path(ca).read_text() if ca else ""
    fingerprint = hashlib.sha256(ssl_der(certificate)).hexdigest() if certificate else ""
    return observer.connection_check(summary["gateway"], observer.tls_context(certificate, fingerprint),
                                     account_header(summary), summary.get("names") or [])


def ssl_der(certificate):
    import ssl
    return ssl.PEM_cert_to_DER_cert(certificate.strip())


def connection_cells(found, servers):
    """② tool count and ③ one approved server's initialize, as the two cells beside the model answer."""
    failed = found.get("failed") or {}
    tools = f"{found['tools']}개 (서버 {len(found['initialized'])}/{servers})" if found.get("initialized") else "—"
    first = (f"{len(found['initialized'])}/{servers} 연결 정상" if found.get("initialized")
             else ("실패 · " + ", ".join(f"{k} {v}" for k, v in list(failed.items())[:2])) if failed else "승인 서버 없음")
    return [("도구", tools), ("서버 연결", first)]


def mint_subcommand(access, argv):
    user = pwd.getpwuid(os.getuid()).pw_name
    path = status_path(user, "json")
    if not path.exists():
        found = sorted(PROGRAMS.glob("status-*.json"))
        path = found[0] if len(found) == 1 else path
    try:
        summary = json.loads(path.read_text())
    except (OSError, ValueError):
        print("이 PC에는 관리형 연결의 상태가 없습니다")
        return 1

    def lines():
        current = model_status(json.loads(path.read_text()))
        names = current.get("names") or []
        return [f"연결 상태: {'연결됨' if current.get('connected') else '연결 끊김'}",
                f"관리 상태: {kit_screen.STATES.get(current.get('state'), current.get('state') or '—')}",
                f"승인 서버: {len(names)}개" + (" · " + ", ".join(names) if names else ""),
                f"게이트웨이: {current.get('gateway') or '—'}"]

    def check():
        try:
            current = model_status(json.loads(path.read_text()))
            return connection_cells(check_connection(current), len(current.get("names") or []))
        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
            return [("하네스 응답", "실패"), ("게이트웨이 MCP 목록", "실패")]
    return access.mint_command(argv, summary.get("source_socket") or f"/run/mcpgw-{summary['user']}.source", lines, check)


def status(args):
    user = args.user or pwd.getpwuid(os.getuid()).pw_name
    path = status_path(user, "json")
    if not args.user and not path.exists():
        # An administrator's own account differs from the managed account the harnesses run in.
        found = sorted(PROGRAMS.glob("status-*.json"))
        path = found[0] if len(found) == 1 else path
    try:
        summary = model_status(json.loads(path.read_text()))
    except (OSError, ValueError):
        # The service may not have written its first summary yet; this is not a failure.
        if list(Path("/etc/systemd/system").glob("mcpgw-managed-*.service")):
            print("장치 상태: 연결 준비 중")
            print("잠시 뒤 다시 확인하세요.")
            return
        raise KitRefusal("이 PC에는 관리형 연결의 상태가 없습니다. 설치되지 않았거나 서비스가 아직 시작되지 않았습니다") from None
    cells = []
    if args.check:
        try:
            cells = connection_cells(check_connection(summary), len(summary.get("names") or []))
        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
            # 점검 실패의 원문(헤더 도우미·서버 응답)은 화면에 내지 않는다. 결과만 보인다.
            cells = [("하네스 응답", "실패"), ("게이트웨이 MCP 목록", "실패")]
    screen = Screen()
    if args.check:
        # A check prints the whole screen once and ends (as `tailscale status` does), next step included;
        # the live screen is `mint` alone.
        screen.stop()
        screen.summary, screen.cells, screen.next, screen.keys = summary, cells, next_step(summary, time.time()), ()
        print(screen.text())
        return
    if getattr(args, "sources", False):
        screen.stop()
        return kit_screen.source_menu(summary.get("source_socket") or f"/run/mcpgw-{summary['user']}.source")
    if screen.window is None:
        # 파이프·로그로 나갈 때도 실제 화면과 같은 배치를 색 없이 남긴다.
        screen.summary, screen.cells, screen.next, screen.keys = summary, cells, next_step(summary, time.time()), ()
        print(screen.text())
        return
    screen.cells = cells

    def read():
        current = model_status(json.loads(path.read_text()))
        screen.next = next_step(current, time.time())
        return current

    def check(current):
        return connection_cells(check_connection(current), len(current.get("names") or []))

    # 닫으면 화면을 지운 채 끝난다(대체 화면). 상태를 남기려면 `mint | cat`.
    broker = summary.get("source_socket") or f"/run/mcpgw-{summary['user']}.source"
    kit_screen.live(read, check, screen, sources=lambda: kit_screen.source_menu(broker), address=broker)


# -- Connectors and built-in features the managed account's harnesses carry. The kit sends the same report
# from an unmanaged PC with an employee token; here it goes under the device credential, so nothing in
# this service ever holds an employee token. --
INVENTORY_EVERY = 6 * 3600
# 정책이 바뀌면(관리자가 기본 커넥터·기능을 열거나 막으면) 6시간을 기다리지 않고 다시 보고한다.
INVENTORY_NOW = threading.Event()
def run_as_managed(config, tool, arguments, stdin=None):
    """Start the managed account's own launcher as that account: the environment, proxy and profile are the ones
    the employee's harness gets. setpriv, not subprocess(user=): supported distributions include Python 3.8."""
    account = pwd.getpwnam(config["username"])
    environment = {"PATH": "/usr/bin:/bin"}
    if config.get("mode") == "simple":
        # The employee's own harness, found the way their terminal finds it (the login shell's PATH, ~/.local/bin).
        program = ["/bin/bash", "-lc", 'exec "$0" "$@"', tool]
        environment.update(HOME=account.pw_dir, USER=account.pw_name, LOGNAME=account.pw_name, **ca_environment(config))
    else:
        program = [str(ENFORCEMENT / ("mcpgw-" + config["username"]) / tool)]
    command = ["setpriv", "--reuid", str(account.pw_uid), "--regid", str(account.pw_gid), "--clear-groups", "--",
               *program, *arguments]
    return subprocess.Popen(command, stdin=stdin or subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            cwd=account.pw_dir, env=environment, text=True, encoding="utf-8", errors="replace")


def run_text(config, tool, arguments, timeout=120):
    return load_module("kit_access", Path(__file__).with_name("kit_access.py")).run_text(
        lambda name, argv, stdin=None: run_as_managed(config, name, argv, stdin), tool, arguments, timeout)


def read_versions(config):
    for tool in config.get("harnesses", ()):
        try:
            version = re.search(r"\d+\.\d+[0-9A-Za-z.+_-]*", run_text(config, tool, ["--version"], timeout=30))
            if version:
                HARNESS_VERSIONS[tool] = version.group(0)[:40]
        except (ValueError, OSError, subprocess.TimeoutExpired):
            pass  # the version is shown when known, never required


LOGIN_EVERY = 30


def read_logins(config):
    """Whether each harness is signed in, by its own status command (no model call, no tokens spent):
    `claude auth status` (JSON loggedIn) and `codex login status` (exit 0). Unknown results keep the last value."""
    found = {}
    for tool, arguments in (("claude", ["auth", "status"]), ("codex", ["login", "status"])):
        if tool not in config.get("harnesses", ()):
            continue
        process = run_as_managed(config, tool, arguments)
        try:
            output, _ = process.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            continue
        if tool == "codex":
            found[tool] = process.returncode == 0
            continue
        try:
            state = json.loads(output[output.index("{"):]).get("loggedIn")
        except ValueError:
            continue
        if type(state) is bool:
            found[tool] = state
    if not found:
        return
    path = PROGRAMS / f"model-{config['username']}.json"
    try:
        signed = json.loads(path.read_text())
    except (OSError, ValueError):
        signed = {}
    signed = {**(signed if isinstance(signed, dict) else {}), **found}
    private_write(path, json.dumps(signed))
    path.chmod(0o644)


def collect_inventory(config):
    read_versions(config)
    return load_module("kit_access", Path(__file__).with_name("kit_access.py")).collect_inventory(
        lambda name, argv, stdin=None: run_as_managed(config, name, argv, stdin), config.get("harnesses", ()),
        config["gateway_url"])


def report_inventory(config):
    found = collect_inventory(config)
    if not found:
        raise KitRefusal("보고할 하네스 목록을 읽지 못했습니다")
    answer = request(config, "/api/endpoint/harness-inventory", {
        "harnesses": sorted(found), "items": [item for items in found.values() for item in items]})
    print(json.dumps({"harness_inventory": "reported", "accepted": answer.get("accepted"), "harnesses": sorted(found)}), flush=True)


def serve(args):
    if os.geteuid() != 0 or not protected(args.config):
        raise KitRefusal("root 관리 서비스와 비밀 설정이 필요합니다")
    config = json.loads(args.config.read_text())
    verify_transport(config)
    binding = load_module("broker_binding", Path(__file__).with_name(
        "managed-macos.py" if sys.platform == "darwin" else "broker_binding.py"))
    if sys.platform == "darwin":
        binding.configure_runtime(sys.modules[__name__])
        binding.start_runtime(config, sys.modules[__name__])
    cache, lock = {}, threading.Lock()
    access = load_module("kit_access", Path(__file__).with_name("kit_access.py"))

    class Source(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            if hasattr(self.request, "getpeereid"):
                peer = self.request.getpeereid()[0]
            else:
                import struct
                peer = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
            if peer != (config.get("owner_uid") or config["uid"]):
                return
            try:
                command = json.loads(self.rfile.readline(4096))
                access.serve_source(config, command, verify_transport, self.request.sendall)
            except (OSError, ValueError, TypeError):
                return
    source_sock = Path(config["socket"]).with_suffix(".source")
    source_sock.unlink(missing_ok=True)
    source_server = socketserver.ThreadingUnixStreamServer(str(source_sock), Source)
    source_server.daemon_threads = True
    os.chown(source_sock, config.get("owner_uid") or config["uid"], -1)
    source_sock.chmod(0o600)
    threading.Thread(target=source_server.serve_forever, daemon=True).start()
    class Header(socketserver.BaseRequestHandler):
        def handle(self):
            permitted = binding.authorize_peer(self.request, config)
            with lock:
                if not permitted or time.monotonic() >= cache.get("until", 0):
                    # The state lets the helper tell the harness why there is no token (pending, quarantined).
                    answer = {"error": "엔드포인트 활성화·정책 연결이 필요합니다", "state": cache.get("state", "")}
                else:
                    answer = {"Authorization": "Bearer " + cache["token"]}
            self.request.sendall(json.dumps(answer).encode())
    sock = Path(config["socket"])
    if sock.exists():
        sock.unlink()
    server = socketserver.ThreadingUnixStreamServer(str(sock), Header)
    os.chown(sock, config["uid"], pwd.getpwnam(config["username"]).pw_gid)
    sock.chmod(0o600)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    observer_config = args.config.with_name("observer.json")
    private_write(observer_config, json.dumps({"ENDPOINT_GATEWAY_URL": config["gateway_url"], "ENDPOINT_DEVICE_KEY": config["device_key"],
                 "ENDPOINT_CA_CERTIFICATE": config.get("ca_certificate", ""), "ENDPOINT_CA_SHA256": config.get("ca_sha256", ""),
                 "ENDPOINT_ID": config["endpoint_id"], "ENDPOINT_CONFIG_PATHS": os.pathsep.join([pwd.getpwnam(config["username"]).pw_dir,
                 *sorted({str(path.parent) for path in FILES.values()})]), "ENDPOINT_TAILSCALE_NODE_ID": config["tailscale_node_id"], "ENDPOINT_NETSCAN": "0",
                 "ENDPOINT_PROCESS_SCAN": "1", "ENDPOINT_PROCESS_UID": str(config["uid"]), "ENDPOINT_ORIGIN": "automatic",
                 "ENDPOINT_HARNESS_PATHS": config.get("harness_paths", []),
                 "ENDPOINT_TOOL_EVENT_FILES": str(Path(pwd.getpwnam(config["username"]).pw_dir) / ".mcpgw" / "tool-events.jsonl")}))
    previous = config["policy_hash"]
    runner = PROGRAMS / "local-runner.py"
    local = None
    if runner.exists():
        log = lambda item: print(json.dumps(item, ensure_ascii=False), flush=True)
        source_root = Path('/var/lib/mcpgw-sources')
        source_root.mkdir(mode=0o755, exist_ok=True)
        # 승인 MCP는 직원 계정으로 돈다: 지나가기만 허용(목록은 숨김). 서비스 umask로 700이 되면 ImportError.
        source_root.chmod(0o711)
        def source_protected(path):
            return all(not p.is_symlink() and p.stat().st_uid == 0 and not p.stat().st_mode & 0o022
                       for p in [path, *path.parents])
        runner_config={**config, "source_root":str(source_root), "source_protected":source_protected}
        local = load_module("local_runner", runner)
        # Separate threads: an image pull that takes minutes must not hold the job loop, and the reverse.
        runner_config["verify_transport"] = verify_transport
        for target in (local.run, local.prepare):
            threading.Thread(target=target, daemon=True, args=(runner_config, request, log)).start()

    recent_blocks = []

    def observe():
        # Beside the heartbeat, not inside it: a round that spends up to 80 seconds here is 80 seconds
        # in which an activation by the organization goes unnoticed and the employee's harness gets
        # the not-active placeholder instead of a token.
        while True:
            observers = {}
            for name, extra in (("agent.py", ["--once"]), ("os-observer.py", ["--uid", str(config["uid"]), "--profile", "mcpgw-" + config["username"]])):
                if name == "os-observer.py" and (sys.platform == "darwin" or config.get("mode") == "simple"):
                    continue  # 커널 이벤트 관측기는 격리 계정의 Linux(AppArmor·audit) 전용이다.
                # Inventory and kernel-event reports are observations; one failing must not cut the
                # enforced account off from the Gateway.
                try:
                    result = subprocess.run([sys.executable, "-I", "-S", str(PROGRAMS / name), "--config", str(observer_config), *extra],
                                            timeout=40, capture_output=True, text=True)
                    output = json.loads(result.stdout.splitlines()[-1])
                    observers[name] = output.get("observation", {"state": "failed"})
                    if name == "os-observer.py":
                        with lock:
                            rows = {row["id"]: row for row in recent_blocks}
                            rows.update({row["id"]: {"id": row["id"], "at": row["at"]}
                                         for row in output.get("recent_blocks", [])})
                            recent_blocks[:] = sorted(rows.values(), key=lambda row: row["at"])[-5:]
                except (OSError, ValueError, IndexError, subprocess.SubprocessError) as exc:
                    observers[name] = {"state": "failed", "error_code": type(exc).__name__}
            print(json.dumps({"endpoint_id": config["endpoint_id"], "observers": observers}), flush=True)
            time.sleep(55)
    threading.Thread(target=observe, daemon=True).start()
    try:
        kit = kit_version(PROGRAMS)
    except OSError:
        kit = None
    def harness_inventory():
        # 판본은 `--version` 하나라 바로 읽는다: 설치 끝 화면과 첫 `mint`에서 하네스가 「—」로 보이지 않게.
        read_versions(config)
        time.sleep(60)  # after the first heartbeat: the employee's harness gets its token first
        while True:
            try:
                report_inventory(config)
                wait = INVENTORY_EVERY
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                # A pending or revoked device is refused (401/403); retry soon. This never touches the heartbeat.
                print(json.dumps({"harness_inventory": "failed", "error": type(exc).__name__,
                                  "status": getattr(exc, "code", None)}), flush=True)
                wait = 900
            INVENTORY_NOW.wait(wait)
            INVENTORY_NOW.clear()
    def logins():
        # 설치 때 한 번 본 로그인 상태가 계속 보이면 직원이 로그인한 뒤에도 「로그인 필요」가 남는다.
        while True:
            try:
                read_logins(config)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                pass
            time.sleep(LOGIN_EVERY)
    if sys.platform.startswith("linux") and config.get("harnesses"):
        threading.Thread(target=harness_inventory, daemon=True).start()
        threading.Thread(target=logins, daemon=True).start()

    def keep_home_launchers():
        while True:
            try:
                again = home_launchers(config)
                if again:
                    print(json.dumps({"home_launcher": "restored", "paths": again}, ensure_ascii=False), flush=True)
            except OSError as exc:
                print(json.dumps({"home_launcher": "failed", "error": type(exc).__name__}), flush=True)
            time.sleep(HOME_LAUNCHER_EVERY)
    if sys.platform.startswith("linux") and config.get("owner_uid") is not None:
        threading.Thread(target=keep_home_launchers, daemon=True).start()
    # gateway and ca let the employee's own `mint --check` reach the Gateway as their harness does.
    summary = {"user": config["username"], "state": "unknown", "connected": False, "last_report": None,
               "servers": None, "kit": kit, "mode": config.get("mode", "isolated"), "gateway": config["gateway_url"],
               "source_socket": str(source_sock),
               "ca": str(PROGRAMS / f"ca-{config['uid']}.crt") if config.get("ca_certificate") else None,
               "system_trust": bool(config.get("system_trust"))}
    known = None  # server names of the policy applied before this one: what a new policy adds is shown to the employee
    while True:
        # Until the organization activates the device the loop runs fast, so the first token follows
        # the activation within seconds instead of a minute; an active device keeps the slow cadence.
        pause = 10
        try:
            verify_transport(config)
            policy = request(config, "/api/endpoint/managed-policy")
            if (policy["gateway_ips"] != config["gateway_ips"] or policy["gateway_port"] != config["gateway_port"]
                    or policy["tailscale_node_id"] != config["tailscale_node_id"] or policy["gateway_url"] != config["gateway_url"]
                    # Installs older than the model proxy carry no proxy_port; they keep working without it.
                    or ("proxy_port" in config and policy.get("proxy_port") != config["proxy_port"])):
                raise KitRefusal("Gateway 네트워크 변경은 조직 관리자의 재설치가 필요합니다")
            if previous != policy["policy_hash"]:
                apply_policy(policy)
                INVENTORY_NOW.set()
                config["policy_hash"] = policy["policy_hash"]
                private_write(args.config, json.dumps(config))
            previous = policy["policy_hash"]
            if config.get("mode") == "simple":
                try:
                    written = apply_client_files(config, policy)
                    if written:
                        print(json.dumps({"client_settings": written}), flush=True)
                except (OSError, ValueError) as exc:
                    print(json.dumps({"client_settings": "failed", "error": type(exc).__name__}), flush=True)
            if known is not None and set(policy["servers"]) - known:
                summary["added"] = {"servers": sorted(set(policy["servers"]) - known), "at": time.time()}
            known = set(policy["servers"])
            findings = []
            hashes, health = checks(config, policy, findings=findings)
            beat = {"policy_hash": policy["policy_hash"], "configuration_hashes": hashes, "checks": health,
                    "user_command_settings": findings}
            try:
                beat["host"] = host_report(config)
            except (OSError, KeyError, ValueError):
                pass  # the account report is informational; it never holds back the heartbeat
            try:
                beat["network_quality"] = load_module("probe", Path(__file__).with_name("agent.py")).measure_gateway(
                    config["gateway_url"], context=verify_transport(config))
            except (OSError, KeyError, ValueError):
                pass  # a failed measurement is simply absent
            try:
                report = request(config, "/api/endpoint/heartbeat", beat)
            except urllib.error.HTTPError as exc:
                if exc.code != 422 or not {"host", "network_quality"} & beat.keys():
                    raise
                beat.pop("host", None)  # a Gateway can reject optional fields; retry without them
                beat.pop("network_quality", None)
                report = request(config, "/api/endpoint/heartbeat", beat)
            if report["state"] == "active" and report["compliant"]:
                with lock:
                    token = request(config, "/oauth/device-token", {})
                    cache.update(token=token["access_token"], until=time.monotonic() + TOKEN_CACHE_SECONDS)
                    # One fast round after the activation: the guidance of the new state arrives with the next policy
                    # fetch, and until then the harness is told activation is pending.
                    pause = 60 if cache.get("state") == "active" else 10
            else:
                with lock:
                    cache.clear()
            with lock:
                cache["state"] = report["state"]
            summary.update(state=report["state"], connected=True, last_report=time.time(), servers=len(policy["servers"]),
                           names=sorted(policy["servers"]), harnesses=dict(HARNESS_VERSIONS),
                           # What the employee reads (Hugging Face), as Windows shows it; the ids stay for the checks.
                           server_names=[policy.get("server_names", {}).get(s) or s for s in sorted(policy["servers"])],
                           protected_configs=health.get("protected_configs"), checks=health, platform="linux",
                           claude_ca="NODE_EXTRA_CA_CERTS" in policy["files"]["managed-settings.json"])
            print(json.dumps({"endpoint_id": config["endpoint_id"], "state": report["state"], "checks": health}), flush=True)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            with lock:
                cache.clear()
            # 401 on a device-key route: the Gateway no longer knows this credential (the administrator revoked it).
            summary.update(connected=False, **({"state": "revoked"} if getattr(exc, "code", None) == 401 else {}))
            print(json.dumps({"state": "connection-stopped", "error": type(exc).__name__,
                              "status": getattr(exc, "code", None), "reason": str(exc)[:200]}), flush=True)
        if local:
            summary["local"] = dict(local.preparation)
        with lock:
            summary["blocks"] = list(recent_blocks)
        try:
            publish_status(summary)
        except OSError:
            pass  # the employee's view is a convenience; it never stops the connection
        time.sleep(pause)


def rollback(args):
    """Run after the device credential is revoked in the Console and the account is signed out.
    enforce-linux.py --rollback alone leaves the service, the /etc files and the device secret behind,
    and a reinstall then refuses the device as already installed."""
    if os.geteuid() != 0:
        raise KitRefusal("root로 실행하세요")
    person = pwd.getpwnam(args.user)
    folder = STATE / args.user
    unit = f"mcpgw-managed-{args.user}.service"
    try:
        config = json.loads((folder / "config.json").read_text())
        restore_home_launchers(config)
    except (OSError, ValueError):
        config = {}
    if not config and (folder / "home-launchers").is_dir() and any((folder / "home-launchers").iterdir()):
        raise KitRefusal("직원 런처 백업의 소유 정보를 확인할 수 없어 보존합니다")
    enforcement = ENFORCEMENT / f"mcpgw-{args.user}"
    if not (enforcement / "state.json").exists() and person.pw_shell == str(enforcement / "login-shell"):
        raise KitRefusal("로그인 셸의 원복 정보가 없어 집행 파일을 보존합니다")
    watch = Path("/etc/systemd/system", kwatch_unit(args.user))
    if watch.exists():
        # The unit refuses a manual stop; take the refusal out first, then stop it as any other.
        watch.write_text(watch.read_text().replace("RefuseManualStop=yes\n", ""))
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "disable", "--now", watch.name], check=True, capture_output=True, text=True)
        watch.unlink(missing_ok=True)
    if Path("/etc/systemd/system", unit).exists():
        subprocess.run(["systemctl", "disable", "--now", unit], check=True, capture_output=True, text=True)
    Path("/etc/systemd/system", unit).unlink(missing_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    if (Path("/usr/local/lib/mcpgw-enforcement") / f"mcpgw-{args.user}" / "state.json").exists():
        # Use this kit's enforcer for rollback rather than a stale installed copy.
        subprocess.run([sys.executable, str(Path(__file__).with_name("enforce-linux.py")), "--user", args.user, "--rollback"],
                       check=True, capture_output=True, text=True)
    elif (ENFORCEMENT / f"mcpgw-{args.user}" / "header-helper").exists():
        shutil.rmtree(ENFORCEMENT / f"mcpgw-{args.user}", ignore_errors=True)  # simple mode: only the helper script
    for name, target in FILES.items():
        backup = folder / (target.name + ".backup")
        if backup.exists():
            private_write(target, backup.read_text())
            target.chmod(0o644)
        else:
            if config or (target.is_file() and ours(target.read_text(), "")):
                target.unlink(missing_ok=True)
    # AI client settings: the kit's relay entries leave the employee's files; system files go if they hold only the kit's.
    with contextlib.suppress(OSError, ValueError, KeyError):
        apply_client_files({"username": args.user}, {}, {name: '{"mcpServers": {}}\n' for name in ("cursor-mcp.json", "copilot-mcp-config.json")})
    for target in CLIENT_SYSTEM.values():
        if target.is_file() and not target.is_symlink() and "mcp-bridge" in target.read_text(encoding="utf-8", errors="replace"):
            target.unlink(missing_ok=True)
    Path(f"/run/mcpgw-{args.user}.sock").unlink(missing_ok=True)
    for suffix in ("json", "txt"):
        status_path(args.user, suffix).unlink(missing_ok=True)
    (PROGRAMS / f"model-{args.user}.json").unlink(missing_ok=True)
    Path(f"/run/mcpgw-{args.user}.source").unlink(missing_ok=True)
    if not list(PROGRAMS.glob("status-*.json")):
        for shim in (STATUS_SHIM, OLD_STATUS_SHIM):
            if ours_shim(shim):
                shim.unlink(missing_ok=True)
    shutil.rmtree(folder, ignore_errors=True)
    (PROGRAMS / f"ca-{person.pw_uid}.crt").unlink(missing_ok=True)
    system_trust(person.pw_uid, None)
    # The CA lines serve every simple install on this PC; the last one removed takes them out.
    remaining = [json.loads(path.read_text()) for path in STATE.glob("*/config.json")]
    others = [c for c in remaining if c.get("mode") == "simple" and c.get("ca_certificate")]
    if config.get("mode") == "simple" or not others:
        edit_environment(ca_environment(others[0]) if others else {})
    if not remaining:
        # 마지막 설치를 지우면 키트 사본도 남기지 않는다(bootstrap은 키트 폴더의 파일로 돌므로 재설치에 영향 없다).
        for name in (*PROGRAM_FILES, "pip.zip"):
            (PROGRAMS / name).unlink(missing_ok=True)
        shutil.rmtree(PROGRAMS / "__pycache__", ignore_errors=True)
        for folder_ in (PROGRAMS, ENFORCEMENT):
            with contextlib.suppress(OSError):
                folder_.rmdir()
    print("해당 계정의 관리형 서비스·설정·방화벽·프로필을 제거했습니다")


UNAVAILABLE = {"Authorization": "Bearer endpoint-not-active"}


def broker_header(path):
    reason = ""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(8)
            connection.connect(path)
            response = json.loads(connection.recv(8192))
        if set(response) != {"Authorization"}:
            # The service says why it has no token; the Gateway turns the suffix into the 401 line the employee sees .
            state = response.get("state") if isinstance(response, dict) else ""
            reason = state if state in ("pending", "quarantined") else ""
            raise KitRefusal("엔드포인트 활성화·정책 연결이 필요합니다")
    except (OSError, ValueError) as exc:
        # 헤더가 없으면 하네스가 OAuth 인증 대기로 표시·캐시해 복구 뒤에도 연결하지 않는다.
        # 게이트웨이가 거부하는 고정 값이면 연결 실패로만 남아 다음 연결에서 다시 시도된다.
        print("관리형 연결 불가: " + str(exc), file=sys.stderr)
        response = {"Authorization": UNAVAILABLE["Authorization"] + ("." + reason if reason else "")}
    return response


def header(args):
    print(json.dumps(broker_header(args.socket)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("install")
    setup.add_argument("--user", required=True)
    setup.add_argument("--owner-uid", type=int, help="연결을 시작할 수 있는 직원 계정 UID")
    setup.add_argument("--enrollment", type=Path, default=Path(__file__).with_name("enrollment.json"))
    setup.add_argument("--client", action="append", default=[])
    setup.add_argument("--broker-binding", choices=("warn", "enforce"), default="warn")
    setup.set_defaults(run=install)
    service = commands.add_parser("serve")
    service.add_argument("--config", type=Path, required=True)
    service.set_defaults(run=serve)
    helper = commands.add_parser("header")
    helper.add_argument("--socket", required=True)
    helper.set_defaults(run=header)
    relay = commands.add_parser("bridge")
    relay.add_argument("--socket", required=True)
    relay.add_argument("--url", required=True)
    relay.add_argument("--ca")
    relay.set_defaults(run=bridge)
    # 직원이 치는 `mint`는 이 하위 명령이다. 도움말은 직원이 쓰는 옵션만 직원의 말로 보인다.
    access = load_module("kit_access", Path(__file__).with_name("kit_access.py"))
    access.korean_argparse()
    show = commands.add_parser("status", prog="mint", description="MINT 엔드포인트 상태 화면", add_help=False, epilog=access.HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    show.add_argument("-h", "--help", action="help", help="도움말")
    show.add_argument("--user", help=argparse.SUPPRESS)
    show.add_argument("--check", action="store_true", help="게이트웨이 연결을 지금 점검")
    show.add_argument("--sources", action="store_true", help="승인된 MCP 소스 받기")
    show.set_defaults(run=status)
    remove = commands.add_parser("rollback")
    remove.add_argument("--user", required=True)
    remove.set_defaults(run=rollback)
    if len(sys.argv) > 2 and sys.argv[1] == "status" and sys.argv[2] in access.SUBCOMMANDS:
        sys.exit(mint_subcommand(access, sys.argv[2:]))
    args, extra = parser.parse_known_args()
    if extra:
        # `mint <틀린 인자>`의 오류도 `mint` 사용법으로 보인다(내부 파일·명령 이름을 내보이지 않는다).
        (show if args.command == "status" else parser).error("알 수 없는 인자: " + " ".join(extra))
    try:
        args.run(args)
    except (KeyboardInterrupt, EOFError):
        parser.exit(130, "\n")
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        # Never echo requests, credentials, response bodies or header dictionaries.
        if args.command in {"install", "rollback"} and os.geteuid() == 0:
            diagnostic(args.command, exc)
        parser.exit(1, "관리형 설치/연결 실패: " + (getattr(exc, "kit_reason", None) or type(exc).__name__) + "\n")


if __name__ == "__main__":
    main()
