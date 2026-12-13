"""Prepare the OPA policy snapshot and switch the two production consumers together."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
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
    return files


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


def validate(stage: Path, tests: Path | None) -> None:
    if tests is not None and tests.is_dir():
        target = stage / "tests"
        target.mkdir()
        for test in sorted(tests.glob("*.rego")):
            if not test.is_file() or test.is_symlink() or not test.name.endswith("_test.rego"):
                raise ValueError(f"invalid policy test: {test.name}")
            shutil.copyfile(test, target / test.name)
    shutil.copyfile(DEPLOY / "opa-log-mask.rego", stage / "opa-log-mask.rego")
    binary = shutil.which("opa")
    if binary:
        command = [binary]
    else:
        image = re.search(r"^    image: (openpolicyagent/opa:\S+)", (DEPLOY / "compose.yaml").read_text(),
                          re.MULTILINE).group(1)
        command = ["docker", "run", "--rm", "-i", "--pull=never", "--network", "none", "-v",
                   f"{stage}:/candidate:ro", "-w", "/candidate", image]
    capabilities = json.loads(subprocess.check_output(
        command + ["capabilities", "--current"], cwd=stage, timeout=30,
    ))
    builtins = capabilities["builtins"]
    capabilities["allow_net"] = []
    capabilities["builtins"] = [entry for entry in builtins if entry["name"] not in EXTERNAL_BUILTINS]
    # Keep this out of OPA's data-directory loading.
    (stage / "capabilities.json").write_text(json.dumps(capabilities), encoding="utf-8")
    paths = ["policy", "opa-log-mask.rego"]
    if (stage / "tests").is_dir():
        paths.append("tests")
    subprocess.run(command + ["test", "--capabilities", "capabilities.json", *paths],
                   cwd=stage, check=True, timeout=60)
    # The probe uses the repository's local schema after checking the policy modules.
    capabilities["builtins"] += [entry for entry in builtins if entry["name"] == "json.match_schema"]
    (stage / "capabilities.json").write_text(json.dumps(capabilities), encoding="utf-8")
    schema = json.loads((GATEWAY / "policy_result_schema.json").read_text(encoding="utf-8"))
    samples = ({}, json.loads((GATEWAY / "self_test_baseline.json").read_text(encoding="utf-8")))
    for sample in samples:
        checked = subprocess.check_output(
            command + ["eval", "--stdin-input", "--fail", "--strict-builtin-errors",
                       "--capabilities", "capabilities.json", "-d", "policy", "-d", "opa-log-mask.rego",
                       'd := data.mcp.authz.decision with input as input.sample; [d, json.match_schema(d, input.schema)[0]]'],
            cwd=stage, input=json.dumps({"schema": schema, "sample": sample}).encode(), timeout=30,
        )
        decision, valid = json.loads(checked)["result"][0]["expressions"][-1]["value"]
        if not valid or (decision["decision"] == "Restrict" and not decision["restrictions"]):
            raise ValueError("mcp.authz.decision does not satisfy the gateway contract")


def compose(policy: str, *args: str, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(DEPLOY / "mint.sh"), "compose", *args], env={**os.environ, "MINT_POLICY_DIR": policy},
        check=True, capture_output=capture, text=True, timeout=90,
    )


def rollout(policy: str) -> None:
    compose(policy, "up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "45", "opa")
    compose(policy, "up", "-d", "--no-deps", "--force-recreate", "gateway")
    probe = ("import json,sys,urllib.request; "
             "d=json.load(urllib.request.urlopen('http://127.0.0.1:8080/api/health',timeout=5)); "
             "sys.exit(not (d['policy']['matches'] and d['components']['opa']))")
    for _ in range(25):
        try:
            compose(policy, "exec", "-T", "gateway", "python", "-c", probe, capture=True)
            return
        except subprocess.CalledProcessError:
            time.sleep(2)
    raise RuntimeError("OPA and gateway could not confirm the loaded policy")


def select(stage: Path, files: dict[str, bytes], action: str, mode: str) -> None:
    import fcntl

    active = RUNTIME / "active"
    with (RUNTIME / "apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = active.read_text().strip() if active.exists() else ""
        if old and (not re.fullmatch(r"[a-f0-9]{64}", old) or not (RUNTIME / old).is_dir()):
            raise ValueError("active organization policy snapshot is missing")
        previous = os.environ.get("MINT_POLICY_DIR", str(RUNTIME / old) if old else "")
        digest = hashlib.sha256()
        for name, body in sorted(files.items()):
            digest.update(name.encode() + b"\0" + body + b"\0")
        selected = digest.hexdigest() if mode != "default" else ""
        if selected:
            snapshot = RUNTIME / selected
            if not snapshot.exists():
                (stage / "policy").rename(snapshot)
            if policy_files(snapshot) != files:
                raise ValueError("policy snapshot contents differ from the checked files")
        if action == "apply":
            running = compose(previous, "ps", "--status", "running", "--services", capture=True)
            if not {"opa", "gateway"} <= set(running.stdout.split()):
                raise ValueError("apply requires a running OPA and gateway")
            if not selected and policy_files(DEFAULT) != files:
                raise ValueError("default policy changed during validation")
            try:
                rollout(str(RUNTIME / selected) if selected else "")
                write_active(active, selected)
            except (Exception, KeyboardInterrupt):
                try:
                    rollout(previous)
                except Exception as error:
                    print(f"직전 정책 복원 실패: {error}", file=sys.stderr)
                raise
        else:
            write_active(active, selected)


def write_active(active: Path, selected: str) -> None:
    if selected:
        pending = active.with_suffix(".next")
        pending.write_text(selected + "\n", encoding="utf-8")
        os.replace(pending, active)
    else:
        active.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("check", "apply", "restore"))
    parser.add_argument("--mode", choices=("default", "overlay", "replace"), default="default")
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    if (args.mode == "default") != (args.source is None):
        parser.error("overlay and replace require --source")
    try:
        files = prepare(args.mode, args.source)
        if args.action != "check":
            RUNTIME.mkdir(mode=0o755, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=RUNTIME if args.action != "check" else None) as folder:
            stage = Path(folder)
            policy = stage / "policy"
            policy.mkdir()
            policy.chmod(0o755)
            for name, body in files.items():
                path = policy / name
                path.write_bytes(body)
                path.chmod(0o644)
            validate(stage, args.source / "tests" if args.source else None)
            if args.action != "check":
                select(stage, files, args.action, args.mode)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, RuntimeError) as error:
        print(f"정책 {args.action} 실패: {error}", file=sys.stderr)
        return 1
    print(f"정책 {args.action} 완료 ({args.mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
