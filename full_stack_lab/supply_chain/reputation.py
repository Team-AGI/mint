"""Package reputation for source intake: OSV malicious-package records (MAL-), deps.dev history, one summary grade.

Every lookup takes an injectable ``fetch(url, body=None) -> dict | None`` (None = 404) so tests need no network.
A lookup that fails is recorded as FAILED and never raises: the other checks and the request go on.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

OSV_URL = os.getenv("OSV_API_URL", "https://api.osv.dev").rstrip("/")
DEPS_DEV_URL = os.getenv("DEPS_DEV_URL", "https://api.deps.dev").rstrip("/")
TIMEOUT = 10
NEW_DAYS = 30
LOW_SCORE = 4.0
SYSTEM = {"npm": "npm", "pypi": "pypi"}
_REPO = re.compile(r"(?:git\+)?https?://(github\.com|gitlab\.com)/([^/\s]+)/([^/\s#?]+?)(?:\.git)?/?$")
# Signals that ask a person to look; NO_RECORD only means nothing is known yet.
REVIEW_SIGNALS = ("NEW_PACKAGE", "DEPRECATED_VERSION", "LOW_SCORECARD", "NO_SOURCE_REPO")


def http_json(url: str, body: dict | None = None) -> dict | None:
    request = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"} if body is not None else {})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def suspected(findings: list[dict]) -> int:
    """GuardDog rules that count as suspicion: test-only hits and capability markers are shown but not counted."""
    return sum(1 for f in findings if not f.get("test_only") and not f.get("capability"))


def _project_of(url: str | None) -> str | None:
    match = _REPO.match(url or "")
    return f"{match[1]}/{match[2]}/{match[3]}".lower() if match else None


def package_spec(root: Path, repository_url: str) -> dict:
    """The published package this checkout describes (name and version from its manifest), plus its repository."""
    spec = {"index": "git", "name": "", "version": "", "git": repository_url}
    try:
        package = json.loads((root / "package.json").read_text(encoding="utf-8"))
        if isinstance(package, dict) and isinstance(package.get("name"), str):
            return {**spec, "index": "npm", "name": package["name"], "version": str(package.get("version") or "")}
    except (OSError, ValueError):
        pass
    try:
        import tomllib
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8")).get("project") or {}
        if isinstance(project.get("name"), str):
            return {**spec, "index": "pypi", "name": project["name"], "version": str(project.get("version") or "")}
    except (OSError, ValueError):
        pass
    return spec


def osv_malicious(inventory: list[dict], fetch=http_json) -> dict:
    """Components that OSV lists under the OpenSSF malicious-packages database (ids start with MAL-)."""
    if not OSV_URL:
        return {"status": "DISABLED", "hits": []}
    items = [c for c in inventory if isinstance(c, dict) and c.get("purl") and c.get("type") != "file"]
    if not items:
        return {"status": "NOT_APPLICABLE", "hits": []}
    try:
        reply = fetch(f"{OSV_URL}/v1/querybatch", {"queries": [{"package": {"purl": str(c["purl"])}} for c in items]})
        results = (reply or {}).get("results")
        if not isinstance(results, list) or len(results) != len(items):
            raise ValueError("unexpected OSV reply")
        hits = [{"id": str(v["id"]), "package": str(c.get("name")), "version": str(c.get("version") or "")}
                for c, r in zip(items, results) for v in (r or {}).get("vulns") or []
                if str(v.get("id", "")).startswith("MAL-")]
    except Exception as exc:  # noqa: BLE001  any failure is "undetermined", never a block
        return {"status": "FAILED", "error": f"{type(exc).__name__}: {str(exc)[:200]}", "hits": []}
    return {"status": "DONE", "checked": len(items), "hits": hits[:50]}


def _quote(index: str, name: str) -> str:
    if index == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return quote(name, safe="")


def _source_repo(doc: dict) -> str | None:
    for a in doc.get("attestations") or []:
        if a.get("verified") and _project_of(a.get("sourceRepository")):
            return _project_of(a["sourceRepository"])
    for r in doc.get("relatedProjects") or []:
        if r.get("relationType") == "SOURCE_REPO":
            return str((r.get("projectKey") or {}).get("id") or "").lower() or None
    return next((_project_of(x.get("url")) for x in doc.get("links") or []
                 if x.get("label") == "SOURCE_REPO" and _project_of(x.get("url"))), None)


def _when(text) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text))
    except ValueError:
        return None


def deps_dev(spec: dict, fetch=http_json, now: datetime | None = None) -> dict:
    """First release, deprecation, publish attestation, source repository and OpenSSF Scorecard from deps.dev."""
    index = spec.get("index")
    if not DEPS_DEV_URL:
        return {"status": "DISABLED", "signals": []}
    now = now or datetime.now(UTC)
    info: dict = {"status": "DONE", "signals": [], "ecosystem": index}
    try:
        project = _project_of(spec.get("git"))
        if index in SYSTEM:
            name, version = str(spec["name"]), str(spec.get("version") or "")
            root = f"{DEPS_DEV_URL}/v3/systems/{SYSTEM[index]}/packages/{_quote(index, name)}"
            info.update(package=name, version=version)
            package = fetch(root)
            if package is None:
                info["signals"].append("NO_RECORD")
                return info
            dates = [d for d in (_when(v.get("publishedAt")) for v in package.get("versions") or []) if d]
            if dates:
                first = min(dates)
                info.update(first_release=first.date().isoformat(), age_days=(now - first).days)
                if info["age_days"] < NEW_DAYS:
                    info["signals"].append("NEW_PACKAGE")
            release = fetch(f"{root}/versions/{quote(version, safe='')}") or {}
            info["provenance"] = any(a.get("verified") for a in release.get("attestations") or [])
            if release.get("isDeprecated"):
                info["signals"].append("DEPRECATED_VERSION")
            project = _source_repo(release) or project
        if not project:
            info["signals"].append("NO_SOURCE_REPO")
            return info
        info["repo"] = project
        found = fetch(f"{DEPS_DEV_URL}/v3/projects/{quote(project, safe='')}")
        if found is None:
            if index not in SYSTEM:
                info["signals"].append("NO_RECORD")
            return info
        card = found.get("scorecard") or {}
        if isinstance(card.get("overallScore"), (int, float)):
            info["scorecard"] = round(float(card["overallScore"]), 1)
            if info["scorecard"] < LOW_SCORE:
                info["signals"].append("LOW_SCORECARD")
    except Exception as exc:  # noqa: BLE001
        return {"status": "FAILED", "signals": [], "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
    return info


def summarize(malware: dict | None, osv: dict | None, reputation: dict | None) -> dict:
    """One value for other features: failed (known malicious) > review (suspicion) > unknown (not all checked) > trusted.

    trusted needs GuardDog, OSV and deps.dev all completed with no suspicion and a public record.
    """
    malware, osv, reputation = malware or {}, osv or {}, reputation or {}
    reasons = []
    if osv.get("hits"):
        reasons.append("MALICIOUS_PACKAGE_RECORD")
    if suspected(malware.get("findings") or []):
        reasons.append("SUSPECT_CODE")
    reasons += [s for s in reputation.get("signals") or [] if s in REVIEW_SIGNALS]
    if "MALICIOUS_PACKAGE_RECORD" in reasons:
        return {"grade": "failed", "reasons": reasons}
    if reasons:
        return {"grade": "review", "reasons": reasons}
    gaps = [f"{name.upper()}_{state.get('status')}" for name, state in
            (("guarddog", malware), ("osv", osv), ("deps_dev", reputation)) if state.get("status") != "DONE"]
    if "NO_RECORD" in (reputation.get("signals") or []):
        gaps.append("NO_RECORD")
    return {"grade": "unknown", "reasons": gaps} if gaps else {"grade": "trusted", "reasons": []}
