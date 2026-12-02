"""Package reputation for source intake: summary grade, OSV MAL- lookup, deps.dev signals, GuardDog summary. No DB, no network."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / "supply_chain")]
import intake_worker as worker
import reputation as rep

NOW = datetime(2026, 12, 2, tzinfo=UTC)
CLEAN_GD = {"status": "DONE", "findings": [{"rule": "capability-network-outbound", "locations": ["a.py:1"], "test_only": False, "capability": True}]}
OSV_OK = {"status": "DONE", "hits": []}
DEPS_OK = {"status": "DONE", "signals": []}
GD_DOC = {"results": {"threat-process-spawn-silent": [{"location": "/work/1/src/pkg/run.py:10", "code": "os.system(x)"},
                                                     {"location": "tests/test_run.py:3", "code": "x"}],
                      "threat-filesystem-read": [{"location": "src/a.test.ts:5", "code": "r"}],
                      "typosquatting": "resembles requests", "empty": []}}


def fake(table: dict):
    def fetch(url, body=None):
        for key, value in table.items():
            if key in url:
                if isinstance(value, Exception):
                    raise value
                return value
        return None
    return fetch


class Grade(unittest.TestCase):
    def test_trusted_needs_all_three_checks_done(self):
        self.assertEqual(rep.summarize(CLEAN_GD, OSV_OK, DEPS_OK), {"grade": "trusted", "reasons": []})

    def test_known_malicious_is_failed_even_with_other_signals(self):
        out = rep.summarize(CLEAN_GD, {"status": "DONE", "hits": [{"id": "MAL-1"}]}, {"status": "DONE", "signals": ["NEW_PACKAGE"]})
        self.assertEqual(out["grade"], "failed")
        self.assertIn("MALICIOUS_PACKAGE_RECORD", out["reasons"])

    def test_suspicion_is_review_not_failed(self):
        suspicious = {"status": "DONE", "findings": [{"rule": "x", "test_only": False, "capability": False}]}
        self.assertEqual(rep.summarize(suspicious, OSV_OK, DEPS_OK)["grade"], "review")
        for signal in ("NEW_PACKAGE", "DEPRECATED_VERSION", "LOW_SCORECARD", "NO_SOURCE_REPO"):
            self.assertEqual(rep.summarize(CLEAN_GD, OSV_OK, {"status": "DONE", "signals": [signal]})["grade"], "review", signal)

    def test_test_only_and_capability_findings_are_not_suspicion(self):
        only_tests = {"status": "DONE", "findings": [{"rule": "x", "test_only": True, "capability": False}]}
        self.assertEqual(rep.suspected(only_tests["findings"]), 0)
        self.assertEqual(rep.summarize(only_tests, OSV_OK, DEPS_OK)["grade"], "trusted")

    def test_tool_or_lookup_failure_is_unknown_and_keeps_other_signals(self):
        self.assertEqual(rep.summarize({"status": "FAILED", "findings": []}, OSV_OK, DEPS_OK)["grade"], "unknown")
        self.assertEqual(rep.summarize(CLEAN_GD, {"status": "FAILED", "hits": []}, DEPS_OK)["grade"], "unknown")
        self.assertEqual(rep.summarize(CLEAN_GD, OSV_OK, {"status": "FAILED", "signals": []})["grade"], "unknown")
        self.assertEqual(rep.summarize(CLEAN_GD, OSV_OK, {"status": "DONE", "signals": ["NO_RECORD"]})["grade"], "unknown")
        self.assertEqual(rep.summarize({"status": "NOT_APPLICABLE", "findings": []}, OSV_OK, DEPS_OK)["grade"], "unknown")
        self.assertEqual(rep.summarize(None, None, None)["grade"], "unknown")
        self.assertEqual(rep.summarize(CLEAN_GD, {"status": "DONE", "hits": [{"id": "MAL-1"}]}, {"status": "FAILED", "signals": []})["grade"], "failed")


class Lookups(unittest.TestCase):
    def test_osv_keeps_only_mal_ids_and_survives_outage(self):
        inventory = [{"name": "a", "version": "1", "purl": "pkg:npm/a@1"}, {"name": "b", "version": "2", "purl": "pkg:npm/b@2"}]
        reply = {"results": [{"vulns": [{"id": "GHSA-1"}]}, {"vulns": [{"id": "MAL-2024-1"}, {"id": "GHSA-2"}]}]}
        out = rep.osv_malicious(inventory, fake({"querybatch": reply}))
        self.assertEqual((out["status"], out["hits"]), ("DONE", [{"id": "MAL-2024-1", "package": "b", "version": "2"}]))
        self.assertEqual(rep.osv_malicious(inventory, fake({"querybatch": OSError("down")}))["status"], "FAILED")
        self.assertEqual(rep.osv_malicious(inventory, fake({"querybatch": {"results": []}}))["status"], "FAILED")
        self.assertEqual(rep.osv_malicious([], fake({}))["status"], "NOT_APPLICABLE")

    def test_osv_withdrawn_exceptions_pages_and_detail_failure(self):
        inventory = [{"name": f"p{i}", "version": "1.0", "purl": f"pkg:npm/p{i}@1.0"} for i in range(1203)]
        pages = []

        def fetch(url, body=None):
            if "querybatch" in url:
                pages.append(len(body["queries"]))
                out = []
                for q in body["queries"]:
                    purl, token = q["package"]["purl"], q.get("page_token")
                    vulns = {"pkg:npm/p0@1.0": [{"id": "MAL-WD"}], "pkg:npm/p1@1.0": [{"id": "MAL-EXC"}],
                             "pkg:npm/p2@1.0": [{"id": "MAL-REAL"}], "pkg:npm/p3@1.0": [{"id": "MAL-ERR"}],
                             "pkg:npm/p1202@1.0": [{"id": "MAL-LAST"}]}.get(purl, []) if not token else [{"id": "GHSA-x"}]
                    out.append({"vulns": vulns, **({"next_page_token": "t"} if purl == "pkg:npm/p5@1.0" and not token else {})})
                return {"results": out}
            vuln = url.rsplit("/", 1)[1]
            if vuln == "MAL-ERR":
                raise OSError("detail down")
            return {"MAL-WD": {"withdrawn": "2026-01-01T00:00:00Z"},
                    "MAL-EXC": {"database_specific": {"excluded_versions": ["1.0"]}},
                    "MAL-REAL": {"affected": [{"versions": ["1.0"]}]}}.get(vuln, {})
        out = rep.osv_malicious(inventory, fetch)
        self.assertEqual(out["status"], "DONE")
        self.assertEqual(sorted((h["id"], h.get("unverified", "")) for h in out["hits"]),
                         [("MAL-ERR", "detail lookup failed"), ("MAL-LAST", ""), ("MAL-REAL", "")])
        self.assertEqual(out["excluded"], 2)
        self.assertEqual(pages, [500, 500, 203, 1])
        self.assertEqual(rep.osv_malicious(inventory[:1], fake({"querybatch": {"results": [{"next_page_token": "t"}]}}))["status"], "FAILED")

    def test_deps_dev_signals(self):
        spec = {"index": "npm", "name": "@s/pkg", "version": "1.0.0", "git": "https://github.com/o/r"}
        old = {"versions": [{"publishedAt": "2024-01-01T00:00:00Z"}]}
        release = {"attestations": [{"verified": True, "sourceRepository": "https://github.com/o/r"}]}
        project = {"scorecard": {"overallScore": 7.1}}
        good = rep.deps_dev(spec, fake({"/versions/": release, "/packages/": old, "/projects/": project}), NOW)
        self.assertEqual((good["status"], good["signals"], good["provenance"], good["scorecard"]), ("DONE", [], True, 7.1))
        new = rep.deps_dev(spec, fake({"/versions/": {"isDeprecated": True}, "/packages/": {"versions": [{"publishedAt": "2026-12-01T00:00:00Z"}]},
                                       "/projects/": {"scorecard": {"overallScore": 2.0}}}), NOW)
        self.assertEqual(set(new["signals"]), {"NEW_PACKAGE", "DEPRECATED_VERSION", "LOW_SCORECARD"})
        self.assertEqual(rep.deps_dev(spec, fake({}), NOW)["signals"], ["NO_RECORD"])
        self.assertEqual(rep.deps_dev(spec, fake({"/packages/": OSError("down")}), NOW)["status"], "FAILED")
        git = rep.deps_dev({"index": "git", "git": "https://github.com/o/r"}, fake({"/projects/": project}), NOW)
        self.assertEqual((git["status"], git["signals"]), ("DONE", []))
        self.assertEqual(rep.deps_dev({"index": "git", "git": "https://example.com/x"}, fake({}), NOW)["signals"], ["NO_SOURCE_REPO"])

    def test_package_spec_reads_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertEqual(rep.package_spec(root, "u")["index"], "git")
            (root / "pyproject.toml").write_text('[project]\nname = "x_y"\nversion = "2"\n')
            self.assertEqual(rep.package_spec(root, "u"), {"index": "pypi", "name": "x_y", "version": "2", "git": "u"})
            (root / "package.json").write_text('{"name": "@a/b", "version": "3"}')
            self.assertEqual(rep.package_spec(root, "u")["index"], "npm")


def monorepo(folder: str) -> Path:
    root = Path(folder)
    (root / "src" / "time").mkdir(parents=True)
    (root / "src" / "plain").mkdir(parents=True)
    (root / "package.json").write_text('{"name": "@o/servers", "version": "0.6.2"}')
    (root / "src" / "time" / "pyproject.toml").write_text("[project]\nname = 'mcp-server-time'\nversion = '1.2.3'\n")
    return root


class Subpath(unittest.TestCase):
    def test_package_spec_reads_the_requested_folder_not_the_root(self):
        with tempfile.TemporaryDirectory() as folder:
            root = monorepo(folder)
            spec = rep.package_spec(root, "u", "src/time")
            self.assertEqual((spec["index"], spec["name"], spec["version"]), ("pypi", "mcp-server-time", "1.2.3"))
            self.assertEqual(spec["scope"], {"path": "src/time", "manifest_path": "src/time", "fallback": False})
            up = rep.package_spec(root, "u", "src/plain")
            self.assertEqual((up["name"], up["scope"]["fallback"], up["scope"]["manifest_path"]), ("@o/servers", True, ""))
            self.assertEqual(rep.package_spec(root, "u", "../../etc")["name"], "@o/servers")
            self.assertNotIn("scope", rep.package_spec(root, "u", ""))

    def test_deps_dev_looks_up_only_the_subfolder_package(self):
        asked = []

        def fetch(url, body=None):
            asked.append(url)
            return {"versions": [{"publishedAt": "2024-01-01T00:00:00Z"}]} if "/packages/" in url else None
        spec = {"index": "pypi", "name": "mcp-server-time", "version": "1.2.3", "git": "https://github.com/o/r",
                "scope": {"path": "src/time", "manifest_path": "src/time", "fallback": False}}
        out = rep.deps_dev(spec, fetch, NOW)
        self.assertEqual(out["scope"]["path"], "src/time")
        self.assertTrue(asked and all("servers" not in u and "mcp-server-time" in u or "/projects/" in u for u in asked), asked)

    def test_osv_separates_components_inside_and_outside_the_folder(self):
        inventory = [{"name": "a", "version": "1", "purl": "pkg:pypi/a@1", "locations": ["/source/src/time/uv.lock"]},
                     {"name": "b", "version": "1", "purl": "pkg:npm/b@1", "locations": ["/source/package-lock.json"]},
                     {"name": "c", "version": "1", "purl": "pkg:pypi/c@1", "locations": ["/win_amd64/c/METADATA"]}]
        reply = {"results": [{"vulns": [{"id": "MAL-1"}]}, {"vulns": [{"id": "MAL-2"}]}, {"vulns": []}]}
        out = rep.osv_malicious(inventory, fake({"querybatch": reply}), "src/time", "source/")
        self.assertEqual([h["id"] for h in out["hits"]], ["MAL-1"])
        self.assertEqual([h["id"] for h in out["other_hits"]], ["MAL-2"])
        self.assertEqual((out["scope_checked"], out["checked"]), (2, 3))
        whole = rep.osv_malicious(inventory, fake({"querybatch": reply}))
        self.assertEqual((len(whole["hits"]), "other_hits" in whole), (2, False))
        self.assertEqual(rep.summarize(CLEAN_GD, {**out, "hits": []}, DEPS_OK)["grade"], "trusted")

    def test_guarddog_scans_the_subfolder_and_marks_outside_hits(self):
        seen = []

        def run(command, timeout, cwd=None, extra_env=None):
            seen.append(command[3])
            doc = {"results": {"threat-a": [{"location": "main.py:1"}],
                               "threat-b": [{"location": f"{command[3].rsplit('/src', 1)[0]}/scripts/x.mjs:9"}]}}
            return SimpleNamespace(stdout=json.dumps(doc), stderr="", returncode=0)
        with tempfile.TemporaryDirectory() as folder, patch.object(worker, "prepare_guarddog"), patch.object(worker, "run", run):
            root = monorepo(folder)
            out = worker.malware_check(root, "src/time")
            self.assertEqual(seen, [str(root / "src" / "time")])
            self.assertEqual(out["scope"], {"path": "src/time", "scanned_path": "src/time", "fallback": False})
            found = {f["rule"]: f for f in out["findings"]}
            self.assertEqual(found["threat-a"]["locations"], ["src/time/main.py:1"])
            self.assertNotIn("out_of_scope", found["threat-a"])
            self.assertTrue(found["threat-b"]["out_of_scope"])
            self.assertEqual(rep.suspected(out["findings"]), 1)
            seen.clear()
            fallback = worker.malware_check(root, "src/plain")
            self.assertEqual((seen, fallback["scope"]["fallback"], fallback["ecosystems"]), ([str(root)], True, ["npm"]))
            seen.clear()
            self.assertNotIn("scope", worker.malware_check(root))
            self.assertEqual(seen, [str(root)])


class GuardDog(unittest.TestCase):
    def test_summary_and_test_only(self):
        found = {f["rule"]: f for f in worker.malware_findings(GD_DOC, Path("/work/1/src"))}
        self.assertFalse(found["threat-process-spawn-silent"]["test_only"])
        self.assertTrue(found["threat-filesystem-read"]["test_only"])
        self.assertNotIn("empty", found)
        self.assertNotIn("os.system", json.dumps(found))

    def test_failure_is_recorded_and_cache_env_is_passed(self):
        seen = {}

        def run(command, timeout, cwd=None, extra_env=None):
            seen.update(extra_env or {})
            return SimpleNamespace(stdout="not json", stderr="", returncode=1)
        for effect in (FileNotFoundError("guarddog"), subprocess.TimeoutExpired("guarddog", 120), None):
            with tempfile.TemporaryDirectory() as folder, patch.object(worker, "prepare_guarddog"), \
                    patch.object(worker, "run", side_effect=effect or run):
                (Path(folder) / "package.json").write_text("{}")
                out = worker.malware_check(Path(folder))
            self.assertEqual((out["status"], out["findings"]), ("FAILED", []))
        self.assertEqual(seen["GIT_PYTHON_REFRESH"], "quiet")
        self.assertIn("GUARDDOG_TOP_PACKAGES_CACHE_LOCATION", seen)

    def test_no_manifest_is_not_applicable(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(worker.malware_check(Path(folder))["status"], "NOT_APPLICABLE")


if __name__ == "__main__":
    unittest.main()
