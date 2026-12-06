"""A source MCP's new revision (same server ID, new commit) is prepared beside the running one and never replaces it first.

Real stdio_source.prepare and local-runner.prepare_once against a fake Gateway that serves tarballs: a failed or
mismatching download of the new revision leaves the prepared old revision untouched and usable, a good one lands in
its own folder, and `mint request` prints the Gateway's revision-request sentence instead of the duplicate notice.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2] / "endpoint-agent"
sys.path.insert(0, str(KIT))
import stdio_source  # noqa: E402


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, KIT / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load("local_runner_under_test", "local-runner.py")
access = load("kit_access_under_test", "kit_access.py")

SERVER = "time-a23f680f"
LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {}}})
FAILED = []
TOTAL = []


def check(name, ok):
    TOTAL.append(name)
    print(json.dumps({"check": name, "ok": bool(ok)}, ensure_ascii=False))
    if not ok:
        FAILED.append(name)


def archive(version):
    files = {"index.js": f"console.log('{version}')\n", "package-lock.json": LOCK}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo("root/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    entries = sorted((name, hashlib.sha256(text.encode()).hexdigest()) for name, text in files.items())
    tree = hashlib.sha256("".join(f"{digest}  {name}\n" for name, digest in entries).encode()).hexdigest()
    return raw.getvalue(), tree


def manifest(version, generation):
    data, tree = archive(version)
    commit = hashlib.sha1(version.encode()).hexdigest()
    return {"server_id": SERVER, "image": "", "mounts": [], "env": {}, "command": [],
            "approval": {"generation": generation, "expires_at": "2099-01-01T00:00:00+00:00"},
            "source": {"runtime": "node", "commit": commit, "sha256": tree, "lock_sha256": hashlib.sha256(LOCK.encode()).hexdigest(),
                       "entrypoint": "index.js", "lock": "package-lock.json"}}, data


with tempfile.TemporaryDirectory() as home:
    base = Path(home) / "sources"
    base.mkdir()
    npm = Path(home) / "npm.py"
    npm.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    config = {"source_root": str(base), "source_protected": lambda path: True, "source_seal": lambda path: True,
              "node_executable": sys.executable, "npm_cli": str(npm)}
    old, old_data = manifest("v1", 1)
    new, new_data = manifest("v2", 2)
    served = {}
    calls = []

    reports = []

    def request(cfg, path, body=None, download=None, deadline=None):
        if path == "/api/endpoint/local-manifests":
            return {"servers": served["list"]}
        if path == "/api/endpoint/local-manifests/prepared":
            reports.append(body)
            return {"recorded": True}
        calls.append(path)
        mode = served["mode"]
        if mode == "down":
            raise OSError("연결 실패")
        digest = path.split("manifest=")[1]
        data = served["data"][digest]
        download.write(data)
        return {"X-Content-SHA256": "0" * 64 if mode == "tampered" else served["tree"][digest]}

    def digest_of(item):
        return hashlib.sha256(json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    served["data"] = {digest_of(old): old_data, digest_of(new): new_data}
    served["tree"] = {digest_of(old): old["source"]["sha256"], digest_of(new): new["source"]["sha256"]}
    served["mode"] = "ok"
    _, old_folder, _ = stdio_source.prepare(config, old, request)
    check("the old revision is prepared", (old_folder / ".ready.json").is_file())
    before = (old_folder / "source" / "index.js").read_text()

    for mode, label in (("down", "download fails"), ("tampered", "download hash differs")):
        served["mode"] = mode
        try:
            stdio_source.prepare(config, new, request)
            raised = False
        except (OSError, ValueError):
            raised = True
        check(f"new revision is refused when the {label}", raised)
        check(f"old revision folder is untouched when the {label}",
              (old_folder / ".ready.json").is_file() and (old_folder / "source" / "index.js").read_text() == before)
        check(f"no half-prepared folder is left when the {label}", [p.name for p in base.iterdir() if p.name.startswith("prepare-")] == [])
    served["mode"] = "ok"
    seen = len(calls)
    stdio_source.prepare(config, old, request)
    check("the old revision still starts without any download", len(calls) == seen)

    # prepare_once: the Gateway lists the new manifest; a failing new revision is retried later, a good one is prepared.
    runner.verify_manifest = lambda *args: None
    account = type("Account", (), {"pw_uid": 1, "pw_dir": home, "pw_gid": 1})()
    done, folders, failed, log = set(), {}, {}, []
    listing = lambda item: [{"server_id": SERVER, "manifest": item, "signature": "", "manifest_sha256": digest_of(item)}]
    served["list"] = listing(old)
    runner.prepare_once(config, request, log.append, account, done, folders, failed)
    check("prepare_once prepares the listed revision", (SERVER, digest_of(old)) in done)
    served["list"] = listing(new)
    served["mode"] = "tampered"
    runner.prepare_once(config, request, log.append, account, done, folders, failed)
    check("a failing new revision is not marked ready and says why", not done and runner.preparation["note"]
          and any(entry.get("local_runner") == "prepare_failed" for entry in log))
    check("the prepared old revision folder survives that round", (old_folder / ".ready.json").is_file())
    served["mode"] = "ok"
    failed.clear()
    runner.prepare_once(config, request, log.append, account, done, folders, failed)
    new_folder = base / digest_of(new["source"])[:16]
    check("the new revision is prepared in its own folder", done == {(SERVER, digest_of(new))} and (new_folder / ".ready.json").is_file())
    check("the old revision folder is still there", (old_folder / ".ready.json").is_file() and new_folder != old_folder)
    check("the PC reports each prepared manifest to the Gateway (handover ends for it)",
          {"server_id": SERVER, "manifest_sha256": digest_of(new)} in reports)
    resigned = {**old, "approval": {**old.get("approval", {}), "generation": 99}}
    calls.clear()
    _, again, _ = stdio_source.prepare(config, resigned, request)
    check("the same source signed again (rollback, observation, renewal) reuses its folder without a download",
          again == old_folder and not calls)

    # mint request: a revision request is an answer, not a duplicate notice.
    sent = {"kind": "revision-request", "server_id": SERVER, "rev": 4, "message": "이미 승인된 서버입니다. 새 판 검토를 관리자에게 요청했습니다."}
    access.receive = lambda address, command, folder=None: sent
    check("mint request prints the revision-request message", access.mint_request("x", "Time", "", "새 판이 필요합니다 확인") == sent["message"])
    sent = {"kind": "revision-request", "rev": None, "message": "이미 최신 승인 판을 쓰고 있습니다."}
    check("mint request prints the already-latest message", access.mint_request("x", "Time", "", "새 판이 필요합니다 확인") == sent["message"])
    sent = {"duplicate": True}
    check("a duplicate request keeps its own notice", access.mint_request("x", "Time", "", "새 판이 필요합니다 확인").startswith("이미 요청함"))
    sent = {}
    check("a new request keeps its own notice", access.mint_request("x", "Time", "", "새 판이 필요합니다 확인").startswith("요청함"))

print(json.dumps({"title": "source revision prepare", "checks": len(TOTAL), "failed": len(FAILED)}))
raise SystemExit(1 if FAILED else 0)
