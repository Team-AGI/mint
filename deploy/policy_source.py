"""Prepare the OPA policy snapshot and switch the two production consumers together."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEPLOY = Path(__file__).resolve().parent
REPO = DEPLOY.parent
DEFAULT = REPO / "full_stack_lab" / "opa"
GATEWAY = REPO / "full_stack_lab" / "gateway" / "app"
RUNTIME = DEPLOY / "policy-runtime"
DATA_FILES = {"data.json", "policy_ledger.json", "residency.json"}
EXTERNAL_BUILTINS = {
    "http.send", "net.lookup_ip_addr", "opa.runtime", "json.match_schema", "json.verify_schema",
}


def policy_files(source: Path) -> dict[str, bytes]:
    files = {}
    for path in sorted(source.iterdir()):
        if path.name in DATA_FILES or path.suffix == ".rego":
            if not path.is_file() or path.is_symlink() or (
                path.name == "opa-log-mask.rego" or path.name.endswith("_test.rego")
            ):
                raise ValueError(f"invalid policy file: {path.name}")
            files[path.name] = path.read_bytes()
        elif path.suffix in (".json", ".yaml", ".yml"):
            raise ValueError(f"unsupported policy data file: {path.name}")
        elif path.is_dir() and path.name != "tests" and not path.name.startswith("."):
            raise ValueError(f"unsupported policy directory: {path.name}")
    return files


def source_files(source: Path) -> dict[str, bytes]:
    files = policy_files(source)
    tests = source / "tests"
    if tests.is_symlink() or (tests.exists() and not tests.is_dir()):
        raise ValueError("policy tests must be a directory")
    if tests.is_dir():
        for test in sorted(tests.iterdir()):
            if test.is_dir() or test.is_symlink():
                raise ValueError(f"invalid policy test path: {test.name}")
            if test.suffix == ".rego":
                if not test.is_file() or not test.name.endswith("_test.rego"):
                    raise ValueError(f"invalid policy test: {test.name}")
                files[f"tests/{test.name}"] = test.read_bytes()
    return files


def write_files(directory: Path, files: dict[str, bytes]) -> None:
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    for name, body in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(0o644)


def merge(base: dict, patch: dict) -> dict:
    result = base.copy()
    for key, value in patch.items():
        before = result.get(key)
        result[key] = merge(before, value) if isinstance(before, dict) and isinstance(value, dict) else value
    return result


def _document(raw: bytes) -> dict:
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("each policy data file must be a JSON object")
    return obj


def prepare(mode: str, path: Path | None) -> dict[str, bytes]:
    base = policy_files(DEFAULT) if mode != "replace" else {}
    if mode != "default":
        override = policy_files(path)
        if not override:
            raise ValueError("no organization policy files")
        for name in override.keys() & base.keys() & DATA_FILES:
            override[name] = json.dumps(
                merge(_document(base[name]), _document(override[name])),
                ensure_ascii=False, allow_nan=False, indent=2,
            ).encode()
        base.update(override)
    if not {"policy.rego", "policy_ledger.json"} <= base.keys():
        raise ValueError("policy.rego and policy_ledger.json are required")
    keys = set()
    for name in base.keys() & DATA_FILES:
        document = _document(base[name])
        if keys.intersection(document):
            raise ValueError("top-level policy data keys must be unique")
        keys.update(document)
        if name == "policy_ledger.json" and any(
            not isinstance(document.get(key), dict) for key in ("policy_set", "policy_ledger")
        ):
            raise ValueError("policy_ledger.json requires policy_set and policy_ledger objects")
    return base


def opa_image() -> str:
    compose_yaml = (DEPLOY / "compose.yaml").read_text(encoding="utf-8")
    pinned = re.search(r"^    image: (openpolicyagent/opa:[^\s@]+@sha256:[a-f0-9]{64})$",
                       compose_yaml, re.MULTILINE)
    if not pinned:
        raise ValueError("pinned OPA image missing from compose.yaml")
    return pinned.group(1)


def prepare_opa_image() -> None:
    if shutil.which("opa"):
        return
    image = opa_image()
    inspected = subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=20)
    if inspected.returncode:
        subprocess.run(["docker", "pull", image], check=True, timeout=300)


def validate(stage: Path) -> None:
    shutil.copyfile(DEPLOY / "opa-log-mask.rego", stage / "opa-log-mask.rego")
    binary = shutil.which("opa")
    if binary:
        command = [binary]
    else:
        command = ["docker", "run", "--rm", "-i", "--pull=never", "--network", "none"]
        if hasattr(os, "getuid"):
            command += ["--user", f"{os.getuid()}:{os.getgid()}"]
        command += ["-v", f"{stage}:/candidate:ro", "-w", "/candidate", opa_image()]
    capabilities = json.loads(subprocess.check_output(
        command + ["capabilities", "--current"], cwd=stage, timeout=30,
    ))
    builtins = capabilities["builtins"]
    capabilities["allow_net"] = []
    capabilities["builtins"] = [entry for entry in builtins if entry["name"] not in EXTERNAL_BUILTINS]
    # Keep this out of OPA's data-directory loading.
    (stage / "capabilities.json").write_text(json.dumps(capabilities), encoding="utf-8")
    paths = ["policy", "opa-log-mask.rego"]
    if (stage / "source" / "tests").is_dir():
        paths.append("source/tests")
    subprocess.run(command + ["test", "--capabilities", "capabilities.json", *paths],
                   cwd=stage, check=True, timeout=60)
    # The probe uses the repository's local schema after checking the policy modules.
    capabilities["builtins"] += [entry for entry in builtins if entry["name"] == "json.match_schema"]
    (stage / "capabilities.json").write_text(json.dumps(capabilities), encoding="utf-8")
    schema = json.loads((GATEWAY / "policy_result_schema.json").read_text(encoding="utf-8"))
    probes = runpy.run_path(str(GATEWAY / "policy_probes.py"))["self_test_cases"]
    baseline = json.loads((GATEWAY / "self_test_baseline.json").read_text(encoding="utf-8"))
    samples = [("empty", {}), *((item["name"], item["input"]) for item in probes(baseline))]
    for name, sample in samples:
        checked = subprocess.check_output(
            command + ["eval", "--stdin-input", "--fail", "--strict-builtin-errors",
                       "--capabilities", "capabilities.json", "-d", "policy", "-d", "opa-log-mask.rego",
                       'd := data.mcp.authz.decision with input as input.sample; [d, json.match_schema(d, input.schema)[0]]'],
            cwd=stage, input=json.dumps({"schema": schema, "sample": sample}).encode(), timeout=30,
        )
        decision, valid = json.loads(checked)["result"][0]["expressions"][-1]["value"]
        if (not valid or (decision["decision"] == "Restrict" and not decision["restrictions"])
                or set(decision["restrictions"]) - set(sample.get("tool", {}).get("restrictable", []))):
            raise ValueError(f"mcp.authz.decision does not satisfy the gateway contract: {name}")


def compose(policy: str, mode: str, *args: str, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(DEPLOY / "mint.sh"), "compose", *args],
        env={**os.environ, "MINT_POLICY_DIR": policy, "MINT_POLICY_MODE": mode},
        check=True, capture_output=capture, text=True, timeout=90,
    )


def rollout(policy: str, mode: str) -> None:
    compose(policy, mode, "up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "45", "opa")
    compose(policy, mode, "up", "-d", "--no-deps", "--force-recreate", "gateway")
    probe = ("import json,sys,urllib.request; "
             "d=json.load(urllib.request.urlopen('http://127.0.0.1:8080/api/health',timeout=5)); "
             "sys.exit(not (d['policy']['matches'] and d['components']['opa']))")
    for _ in range(25):
        try:
            compose(policy, mode, "exec", "-T", "gateway", "python", "-c", probe, capture=True)
            return
        except subprocess.CalledProcessError:
            time.sleep(2)
    raise RuntimeError("OPA and gateway could not confirm the loaded policy")


def content_digest(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for name, body in sorted(files.items()):
        digest.update(name.encode() + b"\0" + body + b"\0")
    return digest.hexdigest()


def read_active() -> tuple[str, str, str]:
    active = RUNTIME / "active"
    try:
        lines = active.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return "", "default", ""
    if not lines or not re.fullmatch(r"[a-f0-9]{64}", lines[0]) or not (RUNTIME / lines[0]).is_dir():
        raise ValueError("active organization policy snapshot is missing")
    if len(lines) == 1:
        return lines[0], "replace", ""
    if (len(lines) != 3 or lines[1] not in {"overlay", "replace"}
            or not re.fullmatch(r"[a-f0-9]{64}", lines[2])
            or not (RUNTIME / f"source-{lines[2]}").is_dir()):
        raise ValueError("active organization policy source is missing")
    return lines[0], lines[1], lines[2]


def select(
    stage: Path, files: dict[str, bytes], action: str, mode: str,
    expected: tuple[str, str, str] | None = None,
) -> None:
    import fcntl

    active = RUNTIME / "active"
    with (RUNTIME / "apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old, old_mode, old_source = read_active()
        if expected is not None and (old, old_mode, old_source) != expected:
            raise ValueError("active organization policy changed during validation")
        previous = os.environ.get("MINT_POLICY_DIR", str(RUNTIME / old) if old else "")
        previous_mode = os.environ.get("MINT_POLICY_MODE", old_mode if old else "replace") if previous else "default"
        selected = content_digest(files) if mode != "default" else ""
        source_id = ""
        if selected:
            source = stage / "source"
            original = source_files(source)
            source_id = content_digest(original)
            stored = RUNTIME / f"source-{source_id}"
            if not stored.exists():
                source.rename(stored)
            if source_files(stored) != original:
                raise ValueError("policy source snapshot contents differ from the checked files")
            snapshot = RUNTIME / selected
            if not snapshot.exists():
                (stage / "policy").rename(snapshot)
            if policy_files(snapshot) != files:
                raise ValueError("policy snapshot contents differ from the checked files")
        if action == "apply":
            running = compose(previous, previous_mode, "ps", "--status", "running", "--services", capture=True)
            if not {"opa", "gateway"} <= set(running.stdout.split()):
                raise ValueError("apply requires a running OPA and gateway")
            if not selected and policy_files(DEFAULT) != files:
                raise ValueError("default policy changed during validation")
            try:
                rollout(str(RUNTIME / selected) if selected else "", mode)
                write_active(active, selected, mode, source_id)
            except (Exception, KeyboardInterrupt):
                try:
                    rollout(previous, previous_mode)
                except Exception as error:
                    print(f"직전 정책 복원 실패: {error}", file=sys.stderr)
                raise
        else:
            write_active(active, selected, mode, source_id)


def write_active(active: Path, selected: str, mode: str, source: str) -> None:
    if selected:
        pending = active.with_suffix(".next")
        pending.write_text(f"{selected}\n{mode}\n{source}\n", encoding="utf-8")
        os.replace(pending, active)
    else:
        active.unlink(missing_ok=True)


def prepare_selection(action: str, mode: str, source: Path | None) -> str:
    expected = None
    old_source = ""
    if action == "refresh":
        expected = read_active()
        old, mode, old_source = expected
        if old_source:
            source = RUNTIME / f"source-{old_source}"
        elif old:
            source = RUNTIME / old
            print("예전 적용본의 원본이 없어 교체본으로 유지합니다. 오버레이면 원본을 다시 적용하십시오.")
    if action in {"restore", "refresh"}:
        prepare_opa_image()
    if action != "check":
        RUNTIME.mkdir(mode=0o755, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RUNTIME if action != "check" else None) as folder:
        stage = Path(folder)
        staged_source = None
        if source is not None:
            original = source_files(source)
            if action == "refresh" and old_source and content_digest(original) != old_source:
                raise ValueError("active organization policy source changed after application")
            staged_source = stage / "source"
            write_files(staged_source, original)
        files = prepare(mode, staged_source)
        write_files(stage / "policy", files)
        validate(stage)
        if action != "check":
            select(stage, files, action, mode, expected)
    return mode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("check", "apply", "restore", "refresh"))
    parser.add_argument("--mode", choices=("default", "overlay", "replace"), default="default")
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    if (args.mode == "default") != (args.source is None) or (args.action == "refresh" and args.source):
        parser.error("overlay and replace require --source")
    try:
        mode = prepare_selection(args.action, args.mode, args.source)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, RuntimeError) as error:
        print(f"정책 {args.action} 실패: {error}", file=sys.stderr)
        return 1
    print(f"정책 {args.action} 완료 ({mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
