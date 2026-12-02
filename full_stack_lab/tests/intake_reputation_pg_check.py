"""Intake validation stores the package reputation result and grade on the request (fake scanners and lookups, real PostgreSQL)."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import psycopg
from psycopg.rows import dict_row

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / "supply_chain")]
import intake_worker as worker
import reputation as rep
from app import db
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("intake package reputation")
SBOM = {"bomFormat": "CycloneDX", "components": [{"name": "left-pad", "version": "1.3.0", "type": "library", "purl": "pkg:npm/left-pad@1.3.0"}]}
GUARDDOG = {"results": {"capability-network-outbound": [{"location": "src/net.js:1", "code": "x"}]}}
GUARDDOG_TEST_ONLY = {"results": {"threat-process-spawn-silent": [{"location": "__tests__/run.test.js:3", "code": "x"}]}}
CLEAN_DEPS = {"/packages/": {"versions": [{"publishedAt": "2023-01-01T00:00:00Z"}]}, "/projects/": {"scorecard": {"overallScore": 8.0}},
              "/versions/": {"attestations": [{"verified": True, "sourceRepository": "https://github.com/o/r"}]}}


SUB_SBOM = {"bomFormat": "CycloneDX", "components": [
    {"name": "tz", "version": "1", "type": "library", "purl": "pkg:pypi/tz@1", "properties": [{"name": "syft:location:0:path", "value": "/src/time/uv.lock"}]},
    {"name": "elsewhere", "version": "2", "type": "library", "purl": "pkg:npm/elsewhere@2", "properties": [{"name": "syft:location:0:path", "value": "/package-lock.json"}]}]}


def case_env(guarddog, osv_fail=False, mal=False, deps_fail=False, guarddog_crash=False, sbom=SBOM, mal_index=0):
    started = threading.Event()
    seen = {"concurrent": None}

    def fake_run(command, timeout, cwd=None, extra_env=None):
        tool = command[0]
        if tool.endswith("guarddog"):
            started.set()
            if guarddog_crash:
                raise OSError("guarddog missing")
            seen["guarddog_target"] = command[3]
            return SimpleNamespace(stdout="log line\n" + json.dumps(guarddog), stderr="", returncode=0)
        if tool == "gitleaks":
            seen["concurrent"] = started.wait(5)
            Path(next(a for a in command if a.startswith("--report-path=")).split("=", 1)[1]).write_text("[]")
        elif tool == "syft":
            Path(command[-1].split("=", 1)[1]).write_text(json.dumps(sbom))
        elif tool == "trivy" and command[1] == "fs":
            Path(command[command.index("--output") + 1]).write_text(json.dumps({"SchemaVersion": 2, "Results": []}))
        elif tool == "semgrep":
            Path(command[command.index("--output") + 1]).write_text(json.dumps({"results": [], "errors": []}))
        elif tool == "trivy":
            return SimpleNamespace(stdout="", stderr="", returncode=1)
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    def fake_fetch(url, body=None):
        if "querybatch" in url:
            if osv_fail:
                raise OSError("osv down")
            return {"results": [{"vulns": [{"id": "MAL-2026-1"}] if mal and i == mal_index else []} for i in range(len(body["queries"]))]}
        seen.setdefault("deps_urls", []).append(url)
        if deps_fail:
            raise OSError("deps.dev down")
        for key, value in CLEAN_DEPS.items():
            if key in url:
                return value
        return None

    return fake_run, fake_fetch, seen


def validate_once(request_id, path="", **kwargs):
    fake_run, fake_fetch, seen = case_env(**kwargs)
    with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as reports:
        def fake_clone(url, checkout, pinned=None):
            checkout.mkdir(parents=True)
            (checkout / "package.json").write_text(json.dumps({"name": "left-pad", "version": "1.3.0"}))
            (checkout / "src" / "time").mkdir(parents=True)
            (checkout / "src" / "time" / "pyproject.toml").write_text("[project]\nname = 'mcp-server-time'\nversion = '1.2.3'\n")
            return "a" * 40
        with patch.object(worker, "WORK_DIR", Path(work)), patch.object(worker, "REPORT_DIR", Path(reports)), \
                patch.object(worker, "run", fake_run), patch.object(worker, "clone", fake_clone), \
                patch.object(worker, "prepare_guarddog"), \
                patch.object(worker, "dependency_locks", lambda checkout, request, commit, reports_dir, runner: (None, checkout)), \
                patch.object(worker, "osv_malicious", lambda inv, **kw: rep.osv_malicious(inv, fake_fetch, **kw)), \
                patch.object(worker, "deps_dev", lambda spec: rep.deps_dev(spec, fake_fetch)), \
                psycopg.connect(db.DATABASE_URL, row_factory=dict_row) as connection:
            worker.validate(connection, {"id": request_id, "repository_url": "https://github.com/o/r", "repository_path": path,
                                         "display_name": "x", "requested_transport": "stdio", "evidence": {}})
            connection.commit()
    return seen


async def stored(path="", **kwargs):
    request_id = uuid.uuid4()
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, requested_transport, purpose, status)
           VALUES (%s,'lab','x','https://github.com/o/r','stdio','p','VALIDATING')""", (request_id,))
    seen = validate_once(request_id, path, **kwargs)
    row = await db.fetch_one("SELECT status, risk_level, review_note, evidence FROM mcp_intake_requests WHERE id=%s", (request_id,))
    return row, seen


async def main() -> int:
    await apply_schema()
    row, seen = await stored(guarddog=GUARDDOG)
    ev = row["evidence"]
    CHECKS.ok("clean package: grade trusted, intake validated as before",
              row["status"] == "VALIDATED" and row["risk_level"] == "LOW" and ev["reputation_summary"]["grade"] == "trusted"
              and ev["malware"]["status"] == "DONE" and ev["malware"]["osv"]["status"] == "DONE" and ev["reputation"]["status"] == "DONE",
              status=row["status"], summary=ev.get("reputation_summary"))
    CHECKS.ok("GuardDog started while another scanner was still running", seen["concurrent"] is True)
    CHECKS.ok("the four existing scanners are untouched", sorted(ev["scanners"]) == ["gitleaks", "semgrep", "syft", "trivy"]
              and all(s["status"] == "DONE" for s in ev["scanners"].values()))

    row, _ = await stored(guarddog=GUARDDOG, mal=True)
    CHECKS.ok("MAL- record: grade failed, request held with a note",
              row["status"] == "HOLD" and row["risk_level"] == "CRITICAL" and row["evidence"]["reputation_summary"]["grade"] == "failed"
              and row["evidence"]["malware"]["osv"]["hits"][0]["id"] == "MAL-2026-1" and "악성 패키지" in row["review_note"],
              status=row["status"])

    row, _ = await stored(guarddog=GUARDDOG, osv_fail=True, deps_fail=True)
    ev = row["evidence"]
    CHECKS.ok("lookup outage: undetermined, intake still validated, other results kept",
              row["status"] == "VALIDATED" and ev["reputation_summary"]["grade"] == "unknown" and ev["malware"]["osv"]["status"] == "FAILED"
              and ev["reputation"]["status"] == "FAILED" and ev["malware"]["status"] == "DONE" and ev["scanners"]["trivy"]["status"] == "DONE",
              status=row["status"], summary=ev.get("reputation_summary"))

    row, _ = await stored(guarddog=GUARDDOG, guarddog_crash=True)
    CHECKS.ok("GuardDog crash: undetermined, intake not failed",
              row["status"] == "VALIDATED" and row["evidence"]["malware"]["status"] == "FAILED"
              and row["evidence"]["reputation_summary"]["grade"] == "unknown", status=row["status"])

    row, _ = await stored(guarddog=GUARDDOG_TEST_ONLY)
    CHECKS.ok("rule hit only in test files is reference only", row["evidence"]["reputation_summary"]["grade"] == "trusted"
              and row["evidence"]["malware"]["findings"][0]["test_only"] is True)
    row, seen = await stored("src/time", guarddog={"results": {}}, sbom=SUB_SBOM, mal=True, mal_index=1)
    ev = row["evidence"]
    CHECKS.ok("subfolder request: GuardDog scans only the folder, deps.dev looks up its package",
              seen["guarddog_target"].endswith("/src/time") and ev["malware"]["scope"]["path"] == "src/time"
              and ev["reputation"]["package"] == "mcp-server-time" and ev["reputation"]["ecosystem"] == "pypi"
              and not any("left-pad" in u for u in seen["deps_urls"]), target=seen["guarddog_target"], dep=ev["reputation"])
    CHECKS.ok("malicious record outside the folder is recorded apart and does not hold the request or set the grade",
              row["status"] == "VALIDATED" and ev["malware"]["osv"]["hits"] == []
              and ev["malware"]["osv"]["other_hits"][0]["package"] == "elsewhere" and ev["reputation_summary"]["grade"] == "trusted"
              and "다른 경로" in row["review_note"], status=row["status"], note=row["review_note"])
    row, _ = await stored("src/time", guarddog={"results": {}}, sbom=SUB_SBOM, mal=True, mal_index=0)
    CHECKS.ok("malicious record inside the folder still holds the request",
              row["status"] == "HOLD" and row["evidence"]["reputation_summary"]["grade"] == "failed"
              and row["evidence"]["malware"]["osv"]["hits"][0]["package"] == "tz", status=row["status"])
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
