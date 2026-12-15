"""Supplier reputation for remote MCP endpoints and source repositories: official registry listing, TLS certificate,
domain age and GitHub publisher, folded into one grade named like the package reputation grades.

Every lookup times out after 5 seconds and a failed lookup is recorded as FAILED for that item only; nothing here raises,
so a supplier that cannot be checked never blocks a request by itself.
"""
from __future__ import annotations

import asyncio
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.parse import quote, urlsplit

TIMEOUT = 5
REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0/servers"
RDAP_URL = "https://rdap.org/domain/"
GITHUB_URL = "https://api.github.com"
NEW_DAYS = 30
OLD_DAYS = 365
STARS = 100
MIN_SIGNALS = 2
SECOND_LEVEL = {"co", "or", "go", "ac", "ne", "com", "net", "org"}
_REPO = re.compile(r"(?:git\+)?https?://github\.com/([^/\s]+)/([^/\s#?]+?)(?:\.git)?/?$")
DONE, FAILED, NA = "DONE", "FAILED", "NOT_APPLICABLE"


def fetch_json(url: str) -> dict | None:
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "mint-supplier-check"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def registrable(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def github_repo(url: str) -> tuple[str, str] | None:
    found = _REPO.match((url or "").strip())
    return (found.group(1), found.group(2)) if found else None


def _days_since(stamp: str | None) -> int | None:
    try:
        return (datetime.now(UTC) - datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))).days
    except (TypeError, ValueError):
        return None


def _publisher(namespace: str, host: str) -> str:
    if namespace.startswith("io.github."):
        return "github"
    domain = ".".join(reversed(namespace.split("."))) if namespace else ""
    return "domain" if domain and host and (host == domain or host.endswith("." + domain) or domain.endswith("." + registrable(host))) else ""


def registry_signal(host: str, repo: tuple[str, str] | None, fetch=fetch_json) -> dict:
    term = repo[1] if repo else registrable(host).split(".")[0]
    try:
        listing = fetch(f"{REGISTRY_URL}?search={quote(term)}&version=latest") or {}
    except Exception as exc:  # noqa: BLE001
        return {"status": FAILED, "error": type(exc).__name__}
    for item in listing.get("servers") or []:
        server = item.get("server") or item
        remotes = {urlsplit(r.get("url") or "").hostname for r in server.get("remotes") or []}
        source = github_repo((server.get("repository") or {}).get("url") or "")
        if (host and host in remotes) or (repo and source and source[0].lower() == repo[0].lower() and source[1].lower() == repo[1].lower()):
            meta = (item.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
            namespace = str(server.get("name") or "").split("/")[0]
            return {"status": DONE, "listed": True, "name": server.get("name"), "namespace": namespace,
                    "state": meta.get("status") or server.get("status") or "active", "publisher": _publisher(namespace, host),
                    "repository": (server.get("repository") or {}).get("url") or ""}
    return {"status": DONE, "listed": False}


def tls_signal(host: str, port: int = 443) -> dict:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {"status": DONE, "verified": False, "expired": "expired" in str(exc).lower(), "error": (exc.verify_message or "")[:120]}
    except Exception as exc:  # noqa: BLE001
        return {"status": FAILED, "error": type(exc).__name__}
    pick = lambda field, key: next((v for rdn in cert.get(field, ()) for k, v in rdn if k == key), "")
    left = (ssl.cert_time_to_seconds(cert["notAfter"]) - datetime.now(UTC).timestamp()) / 86400
    return {"status": DONE, "verified": True, "expired": left < 0, "issuer": pick("issuer", "organizationName") or pick("issuer", "commonName"),
            "organization": pick("subject", "organizationName"), "days_left": int(left)}


def domain_signal(host: str, fetch=fetch_json) -> dict:
    domain = registrable(host)
    try:
        record = fetch(RDAP_URL + quote(domain)) or {}
    except Exception as exc:  # noqa: BLE001
        return {"status": FAILED, "error": type(exc).__name__}
    stamp = next((e.get("eventDate") for e in record.get("events") or [] if e.get("eventAction") == "registration"), None)
    age = _days_since(stamp)
    return {"status": DONE, "domain": domain, "registered": (stamp or "")[:10], "age_days": age} if age is not None else {"status": FAILED, "domain": domain, "error": "NoRegistrationDate"}


def github_signal(owner: str, repo: str | None, fetch=fetch_json) -> dict:
    try:
        info = (fetch(f"{GITHUB_URL}/repos/{quote(owner)}/{quote(repo)}") or {}) if repo else {}
        account = fetch(f"{GITHUB_URL}/orgs/{quote(owner)}") or fetch(f"{GITHUB_URL}/users/{quote(owner)}")
    except Exception as exc:  # noqa: BLE001
        return {"status": FAILED, "owner": owner, "error": type(exc).__name__}
    if not account:
        return {"status": DONE, "owner": owner, "found": False}
    return {"status": DONE, "owner": owner, "found": True, "kind": account.get("type"), "verified": bool(account.get("is_verified")),
            "created": (account.get("created_at") or "")[:10], "account_days": _days_since(account.get("created_at")),
            "stars": info.get("stargazers_count"), "archived": bool(info.get("archived")), "pushed": (info.get("pushed_at") or "")[:10]}


def grade(signals: dict) -> dict:
    """failed on a known negative, trusted on no negative plus two positives or a GitHub-verified organization,
    unknown when nothing could be read."""
    done = {k: v for k, v in signals.items() if v.get("status") == DONE}
    reg, tls, dom, git = (done.get(k) or {} for k in ("registry", "tls", "domain", "github"))
    negative = [code for code, hit in (
        ("REGISTRY_DEPRECATED", reg.get("listed") and reg.get("state") not in (None, "active")),
        ("REPOSITORY_ARCHIVED", git.get("archived")),
        ("TLS_EXPIRED", tls and tls.get("expired")),
        ("TLS_UNVERIFIED", tls and not tls.get("verified") and not tls.get("expired")),
        ("DOMAIN_NEW", dom and dom["age_days"] < NEW_DAYS)) if hit]
    if negative:
        return {"grade": "failed", "reasons": negative}
    if not done:
        return {"grade": "unknown", "reasons": ["LOOKUP_FAILED"]}
    positive = [code for code, hit in (
        ("REGISTRY_VERIFIED", reg.get("listed") and reg.get("publisher")),
        ("DOMAIN_AGED", dom and dom["age_days"] >= OLD_DAYS),
        ("TLS_ORGANIZATION", tls and tls.get("organization")),
        ("GITHUB_VERIFIED", git.get("found") and git.get("verified")),
        ("GITHUB_ESTABLISHED", git.get("found") and (git.get("account_days") or 0) >= OLD_DAYS and (git.get("stars") or 0) >= STARS)) if hit]
    # GitHub checked that a verified organization owns its domain: that alone is a known supplier.
    trusted = len(positive) >= MIN_SIGNALS or "GITHUB_VERIFIED" in positive
    return {"grade": "trusted" if trusted else "review", "reasons": positive}


def investigate_sync(endpoint: str = "", repository_url: str = "") -> dict:
    host = urlsplit(endpoint).hostname or "" if endpoint else ""
    repo = github_repo(repository_url) if repository_url else None
    port = urlsplit(endpoint).port or 443 if endpoint else 443
    with ThreadPoolExecutor(max_workers=4) as pool:
        listed = pool.submit(registry_signal, host, repo)
        tls = pool.submit(tls_signal, host, port) if host else None
        dom = pool.submit(domain_signal, host) if host else None
        registry = listed.result()
        owner = repo[0] if repo else (registry.get("namespace", "")[len("io.github."):] if registry.get("publisher") == "github" else "")
        source = repo or github_repo(registry.get("repository") or "")
        git = pool.submit(github_signal, owner, source[1] if source else None) if owner else None
        signals = {"registry": registry, "tls": tls.result() if tls else {"status": NA}, "domain": dom.result() if dom else {"status": NA},
                   "github": git.result() if git else {"status": NA}}
    return {**grade(signals), "signals": signals, "checked_at": datetime.now(UTC).isoformat(timespec="seconds")}


async def investigate(endpoint: str = "", repository_url: str = "") -> dict:
    try:
        return await asyncio.wait_for(asyncio.to_thread(investigate_sync, endpoint, repository_url), timeout=8)
    except Exception:  # noqa: BLE001
        return {"grade": "unknown", "reasons": ["LOOKUP_FAILED"], "signals": {}, "checked_at": datetime.now(UTC).isoformat(timespec="seconds")}
