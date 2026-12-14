"""MCP 도입 요청의 격리 검증 워커.

제출된 저장소 URL은 "가져와서 실행해도 된다"는 뜻이 아니다. 이 워커는 Gateway와
분리된 컨테이너에서 얕은 복제만 수행하고, 저장소의 코드를 한 줄도 실행하지 않은
채로 SBOM·SCA·SAST 증적을 만든다.

Gateway가 이 일을 하지 않는 이유: Gateway는 정책 집행 경로이고 외부 저장소를
내려받는 프로세스가 아니다. 두 역할이 한 프로세스에 있으면 복제 단계의 결함이
곧바로 정책 집행 프로세스의 결함이 된다.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from exit_terms import conclude, investigate, readme
from provenance import tree_digest
from reputation import clean_subpath, deps_dev, governs, in_subpath, osv_malicious, package_spec, scan_scope, summarize
from supplier_metadata import collect as supplier_metadata
from trivy_scan import database_time, trivy_counts
import tool_extract
from dependency_locks import generate as dependency_locks, projects, verify_sbom

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://mcp:demo-only-change-me@db:5432/mcp_governance")
WORK_DIR = Path(os.getenv("INTAKE_WORK_DIR", "/work"))
REPORT_DIR = Path(os.getenv("REPORT_DIR", "/reports"))
RULES = Path(os.getenv("SEMGREP_RULES", "/rules/semgrep-mcp.yml"))
POLL_SECONDS = int(os.getenv("INTAKE_POLL_SECONDS", "5"))
CLONE_TIMEOUT = int(os.getenv("INTAKE_CLONE_TIMEOUT", "120"))
SCAN_TIMEOUT = int(os.getenv("INTAKE_SCAN_TIMEOUT", "600"))
MAX_CHECKOUT_MB = int(os.getenv("INTAKE_MAX_CHECKOUT_MB", "512"))
VALIDATION_LEASE_SECONDS = CLONE_TIMEOUT + SCAN_TIMEOUT * 4 + 2700
VALIDATION_MAX_ATTEMPTS = 3

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

WORKER_ID = os.getenv("INTAKE_WORKER_ID", "intake-worker-1")


def log(message: str) -> None:
    print(f"[intake-worker] {message}", flush=True)


def run(command: list[str], timeout: int, cwd: Path | None = None,
        extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """저장소의 코드가 아니라 스캐너만 실행한다.

    환경을 비워 넘기는 이유: 복제 대상 저장소가 심어둔 git 설정이나 자격증명이
    스캐너 프로세스로 흘러가지 않게 하기 위해서다.
    """
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
        "GIT_CONFIG_NOSYSTEM": "1",
        "SEMGREP_SEND_METRICS": "off",
        "TRIVY_CACHE_DIR": os.environ.get("TRIVY_CACHE_DIR", "/trivy-cache"),
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(command, cwd=cwd, env=env, timeout=timeout,
                          capture_output=True, text=True, check=False)


SAFE_GIT = [
    "git",
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.file.allow=never",
    "-c", "submodule.recurse=false",
    "-c", "core.symlinks=false",
]


def clone(repository_url: str, target: Path, commit: str | None = None) -> str:
    """얕은 복제 + hook·submodule 비활성. 체크아웃 후 .git을 지운다.

    commit을 주면 그 커밋만 가져온다. 재검사가 "그때 검증한 코드"가 아니라
    "지금의 기본 브랜치"를 보면 두 결과를 나란히 둘 수 없다.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    if commit:
        target.mkdir(parents=True, exist_ok=True)
        steps = [
            (SAFE_GIT + ["init", "--quiet"], target),
            (SAFE_GIT + ["remote", "add", "origin", repository_url], target),
            (SAFE_GIT + ["fetch", "--depth", "1", "--no-tags", "origin", commit], target),
            (SAFE_GIT + ["checkout", "--quiet", "FETCH_HEAD"], target),
        ]
        for command, cwd in steps:
            result = run(command, timeout=CLONE_TIMEOUT, cwd=cwd)
            if result.returncode != 0:
                raise RuntimeError(f"git {command[len(SAFE_GIT)]} 실패: {result.stderr.strip()[:300]}")
    else:
        result = run(SAFE_GIT + [
            "clone", "--depth", "1", "--single-branch", "--no-tags",
            repository_url, str(target),
        ], timeout=CLONE_TIMEOUT)
        if result.returncode != 0:
            raise RuntimeError(f"git clone 실패: {result.stderr.strip()[:300]}")
    head = run(["git", "rev-parse", "HEAD"], timeout=30, cwd=target)
    commit = head.stdout.strip() if head.returncode == 0 else (commit or "unknown")
    shutil.rmtree(target / ".git", ignore_errors=True)
    size_mb = sum(f.stat().st_size for f in target.rglob("*") if f.is_file()) / 1_048_576
    if size_mb > MAX_CHECKOUT_MB:
        raise RuntimeError(f"체크아웃이 {size_mb:.0f}MB로 상한({MAX_CHECKOUT_MB}MB)을 넘었습니다.")
    return commit


def relative(path: str, root: Path) -> str:
    """증적에는 저장소 안의 경로만 남긴다. 워커의 임시 체크아웃 경로는
    검토자에게 의미가 없고 요청 ID까지 노출한다."""
    prefix = str(root).rstrip("/") + "/"
    return path[len(prefix):] if path.startswith(prefix) else path


def semgrep_counts(report: Path, root: Path, in_scope=None) -> tuple[dict[str, int], list[dict], int]:
    if not report.exists():
        return {level: 0 for level in SEVERITY_ORDER}, [], 0
    document = json.loads(report.read_text(encoding="utf-8") or "{}")
    mapping = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    counts = {level: 0 for level in SEVERITY_ORDER}
    findings: list[dict] = []
    for item in document.get("results") or []:
        extra = item.get("extra") or {}
        severity = mapping.get(str(extra.get("severity", "INFO")).upper(), "LOW")
        target = relative(item.get("path", ""), root)
        scoped = in_scope is None or in_scope(target)
        counts[severity] += scoped
        findings.append({
            "severity": severity,
            "id": item.get("check_id", "semgrep"),
            "title": (extra.get("message") or "")[:200],
            "target": target,
            **({} if scoped else {"out_of_scope": True}),
        })
    findings.sort(key=lambda f: bool(f.get("out_of_scope")))
    return counts, findings[:200], sum(1 for f in findings if f.get("out_of_scope"))


def gitleaks_counts(report: Path, root: Path, in_scope=None) -> tuple[dict[str, int], list[dict], int]:
    document = json.loads(report.read_text(encoding="utf-8"))
    if not isinstance(document, list) or any(not isinstance(item, dict) or not item.get("RuleID") for item in document):
        raise ValueError("Gitleaks 결과가 올바르지 않습니다.")
    # Strip source snippets even from the downloadable artifact; --redact alone may
    # leave the rest of a sensitive line in Match.
    findings = [{"severity": "HIGH", "id": str(item["RuleID"]), "title": str(item.get("Description") or "Secret 발견")[:200],
                 "target": relative(str(item.get("File") or ""), root), "line": item.get("StartLine")}
                for item in document]
    for finding in findings:
        if in_scope is not None and not in_scope(finding["target"]):
            finding["out_of_scope"] = True
    findings.sort(key=lambda f: bool(f.get("out_of_scope")))
    report.write_text(json.dumps(findings, ensure_ascii=False), encoding="utf-8")
    outside = sum(1 for f in findings if f.get("out_of_scope"))
    return {level: len(findings) - outside if level == "HIGH" else 0 for level in SEVERITY_ORDER}, findings[:200], outside


def sbom_components(report: Path) -> int:
    if not report.exists():
        return 0
    document = json.loads(report.read_text(encoding="utf-8") or "{}")
    return len(document.get("components") or [])


def sbom_inventory(report: Path) -> dict:
    document = json.loads(report.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX" or not isinstance(document.get("components", []), list):
        raise ValueError("Syft가 유효한 CycloneDX SBOM을 생성하지 않았습니다.")
    components = document.get("components") or []
    if not all(isinstance(component, dict) for component in components):
        raise ValueError("SBOM 구성요소 형식이 올바르지 않습니다.")
    return {"components": len(components), "truncated": len(components) > 200,
            "inventory": [{"name": c.get("name"), "version": c.get("version"),
                           "type": c.get("type"), "purl": c.get("purl"),
                           "licenses": c.get("licenses", [])} for c in components[:200]]}


def store_report(connection, scanner: str, version: str, source_ref: str, path: Path,
                 counts: dict[str, int], summary: dict, vuln_db_updated_at: datetime | None = None) -> None:
    connection.execute(
        """INSERT INTO supply_chain_reports(
             scanner, scanner_version, source_ref, report_path, status,
             critical_count, high_count, medium_count, vuln_db_updated_at, summary)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (scanner, version, source_ref, str(path), "IMPORTED",
         counts.get("CRITICAL", 0), counts.get("HIGH", 0), counts.get("MEDIUM", 0), vuln_db_updated_at, Jsonb(summary)),
    )


def trivy_database() -> datetime | None:
    """When the vulnerability database behind this scan was built. Unknown stays unknown: the
    Gateway reads a missing timestamp as a stale scan, never as a fresh one."""
    result = run(["trivy", "version", "--format", "json"], timeout=60)
    try:
        return database_time(json.loads(result.stdout)) if result.returncode == 0 else None
    except ValueError:
        return None


def repository_license(report: Path, prefix: str = "") -> dict | None:
    """The licence files at the repository root, as Trivy's licence classifier names them.

    prefix: the checkout's folder inside the scan root when the scan also holds the locked wheels (source/).
    """
    try:
        results = json.loads(report.read_text(encoding="utf-8")).get("Results") or []
    except (OSError, ValueError, AttributeError):
        return None
    found = {}
    for result in results:
        if result.get("Class") != "license-file":
            continue
        for item in result.get("Licenses") or []:
            path = str(item.get("FilePath") or "")
            if prefix:
                if not path.startswith(prefix):
                    continue
                path = path[len(prefix):]
            if item.get("Name") and not item.get("PkgName") and "/" not in path:
                found.setdefault(str(item["Name"]), path)
    return {"spdx": " AND ".join(sorted(found)), "files": sorted(set(found.values())), "source": "trivy"} if found else None


# Trove classifiers that name one SPDX licence; anything else stays unread rather than guessed.
CLASSIFIER_SPDX = {"MIT License": "MIT", "Apache Software License": "Apache-2.0", "BSD License": "BSD-3-Clause",
                   "ISC License (ISCL)": "ISC", "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
                   "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
                   "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only", "The Unlicense (Unlicense)": "Unlicense"}


def declared_license(checkout: Path) -> dict | None:
    """The licence the package metadata at the repository root declares, when there is no licence file.

    pyproject.toml ([project] license as a string or {text}, or a single License :: classifier) and
    package.json (license). A {file} reference is left to the licence-file scan.
    """
    try:
        import tomllib
        project = tomllib.loads((checkout / "pyproject.toml").read_text(encoding="utf-8")).get("project") or {}
    except (OSError, ValueError):
        project = {}
    value = project.get("license")
    text = value if isinstance(value, str) else value.get("text") if isinstance(value, dict) else None
    if not text:
        named = {CLASSIFIER_SPDX.get(c.rsplit("::", 1)[-1].strip()) for c in project.get("classifiers") or []
                 if isinstance(c, str) and c.startswith("License ::")} - {None}
        text = named.pop() if len(named) == 1 else None
    if isinstance(text, str) and text.strip() and len(text) <= 100:
        return {"spdx": text.strip(), "files": ["pyproject.toml"], "source": "pyproject"}
    try:
        package = json.loads((checkout / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        package = {}
    text = package.get("license") if isinstance(package, dict) else None
    if isinstance(text, str) and text.strip() and len(text) <= 100:
        return {"spdx": text.strip(), "files": ["package.json"], "source": "package.json"}
    return None


GUARDDOG = "/opt/guarddog/bin/guarddog"
GUARDDOG_VERSION = "3.2.0"
GUARDDOG_TIMEOUT = 120
GUARDDOG_CACHE = Path(os.getenv("GUARDDOG_TOP_PACKAGES_CACHE_LOCATION", "/home/worker/.cache/guarddog"))
# Rules that fire only in test or fixture files are shown for reference and not counted as suspicion.
TEST_PATH = re.compile(r"(^|/)(__tests__|tests?|spec|fixtures?)/|\.(test|spec)\.[cm]?[jt]sx?(:|$)"
                       r"|(^|/)test_[^/]*\.py(:|$)|_test\.py(:|$)")


def malware_ecosystems(root: Path) -> list[str]:
    found = []
    if (root / "package.json").is_file():
        found.append("npm")
    if any((root / name).is_file() for name in ("pyproject.toml", "setup.py", "setup.cfg")):
        found.append("pypi")
    return found


def malware_findings(document: dict, root: Path, base: str = "", subpath: str = "") -> list[dict]:
    """Keep rule names and file locations only (no code snippets). Metadata rules are strings and have no location.

    base: the scanned folder inside the checkout, prefixed to locations GuardDog prints relative to it.
    subpath: the requested folder; a rule whose hits are all outside it is marked out_of_scope.
    """
    results = document.get("results") if isinstance(document, dict) else None
    if not isinstance(results, dict):
        raise TypeError("GuardDog output has no results")
    findings = []
    for rule, hit in sorted(results.items()):
        if not hit:
            continue
        places = [place(str(item.get("location", "")), root, base)[:200] for item in hit
                  if isinstance(item, dict) and item.get("location")] if isinstance(hit, list) else []
        # capability-* marks what a package can do (spawn, network); normal MCP servers have it. Kept, not counted.
        finding = {"rule": str(rule)[:80], "locations": places[:5],
                   "test_only": bool(places) and all(TEST_PATH.search(p) for p in places),
                   "capability": str(rule).startswith("capability-")}
        if subpath and places and not any(in_subpath(p.rsplit(":", 1)[0], subpath) for p in places):
            finding["out_of_scope"] = True
        findings.append(finding)
    return findings[:200]


def place(location: str, root: Path, base: str) -> str:
    path = relative(location, root)
    return f"{base}/{path}" if base and not path.startswith("/") and path == location else path


def prepare_guarddog() -> None:
    """GuardDog cannot write its top-packages list into its install folder as a non-root user; seed a writable cache."""
    bundled = next(Path(GUARDDOG).parents[1].glob("lib/python3*/site-packages/guarddog/analyzer/metadata/resources"), None)
    if bundled is None:
        return
    GUARDDOG_CACHE.mkdir(parents=True, exist_ok=True)
    for item in bundled.glob("*.json"):
        if not (GUARDDOG_CACHE / item.name).exists():
            shutil.copyfile(item, GUARDDOG_CACHE / item.name)


def malware_check(root: Path, subpath: str = "") -> dict:
    """GuardDog malware detection. Any failure is recorded as FAILED and never fails the intake or blocks approval.

    The requested subfolder is the scan target; a parent folder is scanned only when the subfolder has no package manifest.
    """
    scope = scan_scope(root, subpath, ("package.json", "pyproject.toml", "setup.py", "setup.cfg")) if clean_subpath(subpath) else None
    target = root / scope["folder"] if scope else root
    ecosystems = malware_ecosystems(target)
    evidence = {"status": "NOT_APPLICABLE", "scanner": "GuardDog", "version": GUARDDOG_VERSION,
                "ecosystems": ecosystems, "findings": []}
    if scope:
        evidence["scope"] = {"path": scope["path"], "scanned_path": scope["folder"], "fallback": scope["fallback"]}
    errors = []
    for ecosystem in ecosystems:
        evidence["status"] = "DONE"
        try:
            prepare_guarddog()
            done = run([GUARDDOG, ecosystem, "scan", str(target), "--output-format", "json"],
                       timeout=GUARDDOG_TIMEOUT,
                       extra_env={"GUARDDOG_TOP_PACKAGES_CACHE_LOCATION": str(GUARDDOG_CACHE),
                                  "GIT_PYTHON_REFRESH": "quiet"})
            out = done.stdout or ""
            if "{" not in out:
                tail = (done.stderr or out).strip().splitlines()
                raise ValueError(f"exit {done.returncode}: " + (tail[-1] if tail else "no output"))
            # GuardDog may print log lines before the JSON.
            evidence["findings"] += malware_findings(json.loads(out[out.index("{"):]), root,
                                                          scope["folder"] if scope else "", scope["path"] if scope else "")
        except Exception as exc:  # noqa: BLE001  undetermined, not a block
            errors.append(f"{ecosystem}: {type(exc).__name__}: {str(exc)[:200]}")
    if errors:
        evidence.update({"status": "FAILED", "error": " | ".join(errors)[:400]})
    return evidence


def request_folders(checkout: Path, repository_url: str, subpath: str) -> list[str] | None:
    """Repository folders a request runs from: the requested folder and the monorepo packages it depends on (None = all)."""
    sub = scan_scope(checkout, subpath, ())["path"]
    if not sub:
        return None
    try:
        found = {p.relative_to(checkout).as_posix() for p in projects(checkout, repository_url, sub)[0]} | {sub}
    except (OSError, ValueError, KeyError, TypeError):
        found = {sub}
    return None if "." in found else sorted(found)


def scope_test(folders: list[str] | None, prefix: str = ""):
    """Finding filter for targets that are checkout paths under `prefix`. Other targets are the resolved install set and count."""
    if folders is None:
        return None
    return lambda target: not target.startswith(prefix) or governs(target[len(prefix):], folders)


def all_components(report: Path) -> list[dict]:
    """Every SBOM component, unlike the 200-item display inventory: OSV must see them all."""
    document = json.loads(report.read_text(encoding="utf-8"))
    return [{**{k: c.get(k) for k in ("name", "version", "type", "purl")},
             "locations": [str(p.get("value")) for p in c.get("properties") or []
                           if isinstance(p, dict) and re.fullmatch(r"syft:location:\d+:path", str(p.get("name")))]}
            for c in document.get("components") or []]


def job_result(job) -> dict:
    try:
        return job.result()
    except Exception as exc:  # noqa: BLE001  an unexpected failure is undetermined, not an intake failure
        return {"status": "FAILED", "error": f"{type(exc).__name__}: {str(exc)[:200]}", "findings": [], "signals": []}


def validate(connection, request: dict) -> None:
    request_id = str(request["id"])
    url = request["repository_url"]
    owner_repo = url.removeprefix("https://github.com/")
    checkout = WORK_DIR / request_id
    shutil.rmtree(checkout, ignore_errors=True)
    log(f"{request_id} 검증 시작: {url}")
    pinned = (request.get('evidence') or {}).get('revalidation_commit')
    commit = clone(url, checkout, pinned)
    source_ref = f"intake:{owner_repo}@{commit[:12]}"
    artifact = {"applicable": True, "kind": "source-tree", **tree_digest(checkout)}
    endpoint_source, scan_root = dependency_locks(checkout, request, commit, REPORT_DIR, run)
    if endpoint_source:
        endpoint_source['sha256'] = artifact['sha256']
    sbom = REPORT_DIR / f"intake-{request_id}-sbom.cdx.json"
    trivy = REPORT_DIR / f"intake-{request_id}-trivy.json"
    semgrep = REPORT_DIR / f"intake-{request_id}-semgrep.json"
    gitleaks = REPORT_DIR / f"intake-{request_id}-gitleaks.json"
    terms_report = REPORT_DIR / f"intake-{request_id}-exit-terms.json"
    discovery = investigate(checkout, url, commit)
    # The platform concludes (Jev when TYPESAFE_API_KEY is set, strict rules otherwise);
    # the admin approves on that conclusion or accepts the risk, instead of re-reading the docs.
    conclusion = conclude(discovery, readme(checkout), request.get("requested_transport") or "streamable-http",
                          os.getenv("TYPESAFE_API_KEY", ""))
    discovery["conclusion"] = conclusion
    terms_report.write_text(json.dumps(discovery, ensure_ascii=False, indent=2), encoding="utf-8")
    evidence = {"exit_terms_discovery": discovery, "exit_terms_conclusion": conclusion,
                "reports": [terms_report.name], "scanners": {}}
    if pinned:
        evidence['revalidation_commit'] = pinned
    # The supplier lookup ran at submission; the scan result is built anew, so it is carried over.
    if (request.get("evidence") or {}).get("supplier_reputation"):
        evidence["supplier_reputation"] = request["evidence"]["supplier_reputation"]
    if endpoint_source:
        evidence['endpoint_source'] = endpoint_source
    # The tools the source declares, read without running it, so the reviewer sees them from the first look.
    try:
        evidence["source_tools"] = tool_extract.extract(checkout, request.get("repository_path") or "")
    except Exception as exc:  # never fails the scan; the PC run still observes the real contract
        log(f"{request_id} 도구 정의 읽기 실패: {type(exc).__name__}")
    # Persist source and investigation before long scanner runs. Failures must
    # not discard evidence already collected by successful stages.
    connection.execute(
        """UPDATE mcp_intake_requests SET commit_sha=%s, source_ref=%s,
                  evidence=%s, updated_at=now() WHERE id=%s AND status='VALIDATING'""",
        (commit, source_ref, Jsonb(evidence), request["id"]))
    connection.commit()
    scans = {
        "syft": (sbom, ["syft", f"dir:{scan_root}", "--source-name", owner_repo,
                        "--source-version", commit[:12], "-o", f"cyclonedx-json={sbom}"]),
        "trivy": (trivy, ["trivy", "fs", "--scanners", "vuln,misconfig,secret,license",
                          "--license-full", "--format", "json", "--output", str(trivy), "--exit-code", "0", str(scan_root)]),
        "semgrep": (semgrep, ["semgrep", "scan", "--config", str(RULES), "--json",
                              "--output", str(semgrep), "--metrics", "off", "--quiet", str(checkout)]),
        "gitleaks": (gitleaks, ["gitleaks", "dir", str(checkout), "--no-banner", "--redact=100", "--exit-code=0",
                                "--report-format=json", f"--report-path={gitleaks}", "--ignore-gitleaks-allow",
                                "--config=/rules/gitleaks.toml", "--gitleaks-ignore-path=/dev/null"]),
    }
    failures = []
    counts = {level: 0 for level in SEVERITY_ORDER}
    components = 0
    database = None
    inventory: list[dict] = []
    # Reputation lookups run beside the scanners so a slow GuardDog scan does not double the intake time.
    pool = ThreadPoolExecutor(max_workers=2)
    subpath = clean_subpath(request.get("repository_path"))
    # Findings in sibling folders of a monorepo are kept in the reports but do not hold the request.
    folders = request_folders(checkout, url, subpath)
    source_prefix = "" if scan_root == checkout else "source/"
    excluded = 0
    malware_job = pool.submit(malware_check, checkout, subpath)
    deps_job = pool.submit(deps_dev, package_spec(checkout, url, subpath))
    for name, (path, command) in scans.items():
        # An old output must not make a retried failed scanner look successful.
        path.unlink(missing_ok=True)
        try:
            result = run(command, timeout=SCAN_TIMEOUT)
            if result.returncode != 0 or not path.exists():
                output = (result.stderr or result.stdout).strip().splitlines()
                raise RuntimeError(f"exit {result.returncode}: " + " | ".join(output[-3:])[:300])
            levels = {level: 0 for level in SEVERITY_ORDER}
            if name == "syft":
                summary = sbom_inventory(path)
                if endpoint_source:
                    verify_sbom(path, endpoint_source, REPORT_DIR)
                components = summary["components"]
                inventory = all_components(path)
            else:
                document = json.loads(path.read_text(encoding="utf-8"))
                if name == "semgrep" and (not isinstance(document.get("results"), list) or document.get("errors")):
                    raise ValueError("Semgrep의 검사 결과가 불완전합니다.")
                if name == "trivy" and not document.get("SchemaVersion"):
                    raise ValueError("Trivy 결과의 SchemaVersion이 없습니다.")
                counter = {"trivy": trivy_counts, "semgrep": semgrep_counts, "gitleaks": gitleaks_counts}[name]
                levels, findings, outside = counter(path, checkout,
                                                    in_scope=scope_test(folders, source_prefix if name == "trivy" else ""))
                excluded += outside
                summary = {"findings": findings, "total": sum(levels.values()), "out_of_scope": outside,
                           "truncated": sum(levels.values()) + outside > len(findings)}
            summary.update({"repository": owner_repo, "commit": commit})
            scanner, version = {"syft": ("Syft", "v1.51.1"), "trivy": ("Trivy", "0.74.0"),
                                "semgrep": ("Semgrep", "1.172.0"), "gitleaks": ("Gitleaks", "8.30.1")}[name]
            connection.execute("DELETE FROM supply_chain_reports WHERE source_ref=%s AND report_path=%s",
                               (source_ref, str(path)))
            if name == "trivy":
                database = trivy_database()
            store_report(connection, scanner, version, source_ref, path, levels, summary,
                         database if name == "trivy" else None)
            for level in counts:
                counts[level] += levels[level]
            evidence["reports"].append(path.name)
            evidence["scanners"][name] = {"status": "DONE"}
        except (RuntimeError, ValueError, TypeError, AttributeError, OSError, subprocess.TimeoutExpired) as exc:
            error = str(exc)[:400]
            failures.append(f"{name}: {error}")
            evidence["scanners"][name] = {"status": "FAILED", "error": error}
        evidence.update({"sbom_components": components, **{k.lower(): v for k, v in counts.items()}})
        connection.execute(
            """UPDATE mcp_intake_requests SET evidence=%s, updated_at=now()
               WHERE id=%s AND status='VALIDATING'""", (Jsonb(evidence), request["id"]))
        connection.commit()
    # None of these checks is in `failures`: a tool or lookup failure leaves the result undetermined and the intake goes on.
    osv = osv_malicious(inventory, subpath=subpath, prefix="" if scan_root == checkout else "source/")
    evidence["malware"] = {**job_result(malware_job), "osv": osv}
    evidence["reputation"] = job_result(deps_job)
    evidence["reputation_summary"] = summarize(evidence["malware"], osv, evidence["reputation"])
    pool.shutdown()
    connection.execute(
        """UPDATE mcp_intake_requests SET evidence=%s, updated_at=now()
           WHERE id=%s AND status='VALIDATING'""", (Jsonb(evidence), request["id"]))
    connection.commit()
    known_malicious = evidence["reputation_summary"]["grade"] == "failed"
    critical, high, medium = counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"]
    risk = ("UNASSESSED" if failures else "CRITICAL" if critical or known_malicious else "HIGH" if high
            else "MEDIUM" if medium else "LOW")
    # A critical finding or a known malicious package holds the request: an operator rejects it or accepts the risk.
    status = "FAILED" if failures else "HOLD" if critical or known_malicious else "VALIDATED"
    connection.execute(
        "UPDATE mcp_intake_requests SET provenance=%s WHERE id=%s AND status='VALIDATING'",
        (Jsonb({"kind": "source", "source_url": url, "version": commit, "version_immutable": True,
                "license": (repository_license(trivy, "" if scan_root == checkout else "source/")
                            or declared_license(checkout)), "artifact": artifact,
                "supplier_metadata": supplier_metadata(checkout, url, commit),
                "recorded_at": datetime.now(UTC).isoformat(timespec="seconds")}), request["id"]))
    note = (f"격리 검증 완료 · SBOM 구성요소 {components}개 · "
            f"Critical {critical} / High {high} / Medium {medium} · commit {commit[:12]}")
    if critical and not failures:
        note += " · 치명적 발견이 있어 보류했습니다. 위험 수용 또는 거부가 필요합니다."
    if known_malicious and not failures:
        note += " · 악성 패키지로 등록된 구성요소가 있어 보류했습니다."
    elif evidence["reputation_summary"]["grade"] == "review" and not failures:
        note += " · 패키지 평판 검토가 필요합니다."
    if osv.get("other_hits") and not failures:
        note += f" · 저장소의 다른 경로에서 악성 패키지 기록 {len(osv['other_hits'])}건이 있으나 신청 경로 밖이라 판정에서 제외했습니다."
    if excluded and not failures:
        note += f" · 신청 경로 밖에서 나온 검사 결과 {excluded}건은 판정에서 제외했습니다."
    if failures:
        note = "격리 검증 미완료 · " + " · ".join(failures)
    connection.execute(
        """UPDATE mcp_intake_requests
           SET status=%s, risk_level=%s, review_note=%s, commit_sha=%s, source_ref=%s,
               evidence=%s, validated_at=CASE WHEN %s THEN NULL ELSE now() END,
               validation_lease_expires_at=NULL, updated_at=now()
           WHERE id=%s AND status='VALIDATING'""",
        (status, risk, note, commit, source_ref, Jsonb(evidence), bool(failures), request["id"]))
    shutil.rmtree(checkout, ignore_errors=True)
    shutil.rmtree(checkout.parent / (checkout.name + '-dependencies'), ignore_errors=True)
    log(f"{request_id} -> {status} ({risk})")


def heartbeat(connection) -> None:
    """A queue nobody serves must not read as work in progress."""
    connection.execute(
        """INSERT INTO worker_heartbeats(worker, role, seen_at, detail)
           VALUES (%s, 'intake', now(), %s)
           ON CONFLICT (worker) DO UPDATE SET seen_at=now(), detail=EXCLUDED.detail""",
        (WORKER_ID, Jsonb({"poll_seconds": POLL_SECONDS})),
    )


def claim(connection) -> dict | None:
    cursor = connection.execute(
        """UPDATE mcp_intake_requests SET status='VALIDATING', updated_at=now(),
                  validation_attempts=validation_attempts+1,
                  validation_lease_expires_at=now() + make_interval(secs => %s)
           WHERE id = (SELECT id FROM mcp_intake_requests WHERE status='VALIDATION_QUEUED'
                       ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
           RETURNING id, repository_url, repository_path, display_name, requested_transport, evidence""", (VALIDATION_LEASE_SECONDS,))
    return cursor.fetchone()


def reclaim_intake(connection) -> None:
    """A stopped worker must not leave an automatically queued request stuck forever."""
    connection.execute(
        """UPDATE mcp_intake_requests
           SET status=CASE WHEN validation_attempts >= %s THEN 'FAILED' ELSE 'VALIDATION_QUEUED' END,
               validation_lease_expires_at=NULL, updated_at=now(),
               commit_sha=NULL, source_ref=NULL,
               evidence=jsonb_strip_nulls(jsonb_build_object('revalidation_commit',evidence->>'revalidation_commit')),
               validated_at=NULL,
               risk_level='UNASSESSED', provenance='{}',
               review_note='검증 워커 lease가 만료되었습니다. 자동 재예약 또는 수동 재검증이 필요합니다.'
           WHERE status='VALIDATING' AND
                 (validation_lease_expires_at IS NULL OR validation_lease_expires_at < now())""",
        (VALIDATION_MAX_ATTEMPTS,))


def reclaim_on_start(connection, started_at) -> int:
    """A worker restarted in the middle of a scan (an upgrade, a crash) left its request VALIDATING under a lease of
    about 87 minutes. The request goes back to the queue at once, and the interrupted try is not counted against it.
    Only rows claimed before this process started, and only when no other intake worker reported recently, so a
    second worker's scan in progress is never taken over."""
    others = connection.execute(
        """SELECT count(*) AS n FROM worker_heartbeats
            WHERE role='intake' AND worker<>%s AND seen_at > now() - interval '2 minutes'""", (WORKER_ID,)).fetchone()
    if others and others["n"]:
        return 0
    cursor = connection.execute(
        """UPDATE mcp_intake_requests
           SET status='VALIDATION_QUEUED', validation_attempts=GREATEST(validation_attempts-1, 0),
               validation_lease_expires_at=NULL, updated_at=now(),
               review_note='검증 워커가 다시 시작되어 검사를 다시 합니다.'
           WHERE status='VALIDATING' AND updated_at < %s""", (started_at,))
    return cursor.rowcount or 0


def main() -> int:
    started_at = datetime.now(UTC)
    restarted = False
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    log("대기 중 · worker=%s" % WORKER_ID)
    while True:
        try:
            with psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=False) as connection:
                while True:
                    # 매 회전마다 살아 있음을 남기고, 죽은 워커가 들고 있던 작업을
                    # 먼저 회수한다. 이 두 줄이 없으면 실패한 감사가 조용히 영구
                    # 대기 상태로 남는다.
                    heartbeat(connection)
                    if not restarted:
                        if n := reclaim_on_start(connection, started_at):
                            log("다시 시작 전 검사 %d건을 대기열로 되돌림" % n)
                        restarted = True
                    reclaim_intake(connection)
                    connection.commit()

                    while True:
                        request = claim(connection)
                        if not request:
                            connection.commit()
                            break
                        connection.commit()
                        try:
                            validate(connection, request)
                            connection.commit()
                        except Exception as exc:  # 검증 실패도 결과다. 조용히 대기열에 남기지 않는다.
                            connection.rollback()
                            log("%s 실패: %s" % (request["id"], exc))
                            connection.execute(
                                """UPDATE mcp_intake_requests
                                   SET status='FAILED', risk_level='UNASSESSED',
                                       review_note=%s, validation_lease_expires_at=NULL,
                                       updated_at=now() WHERE id=%s AND status='VALIDATING'""",
                                ("격리 검증 실패: " + str(exc)[:400], request["id"]),
                            )
                            connection.commit()
                            shutil.rmtree(WORK_DIR / str(request["id"]), ignore_errors=True)
                            shutil.rmtree(WORK_DIR / (str(request["id"]) + '-dependencies'), ignore_errors=True)

                    time.sleep(POLL_SECONDS)
        except psycopg.Error as exc:
            log("데이터베이스 재연결 대기: %s" % exc)
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
