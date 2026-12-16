"""The MCP Registry: registry/catalog.toml + registry/contracts.lock.json -> database.

catalog.toml says what the organisation approved (servers, tools with r/w/x, data
classification, usage relationships). contracts.lock.json pins what those servers
looked like when they were approved (tool description/schema hashes, server version).
Both are reviewed in git; the database is the runtime copy the policy path reads.

Run as a module to (re)generate the lock from the live servers:

    python -m app.registry_lock lock      # prints the lock JSON for every catalog server

Servers an admin registers from the Console after an approved intake request
live beside the reviewed files in REGISTRY_RUNTIME_DIR/servers.json, in the same shape
plus their pinned contracts. catalog() is the union of the two - like LiteLLM's config
servers + DB servers - and the reviewed file wins a name clash.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any

from psycopg.types.json import Jsonb

from . import db
from .contract import canonical_hash

REGISTRY_DIR = Path(os.getenv("REGISTRY_DIR", "/registry"))
CATALOG_PATH = REGISTRY_DIR / "catalog.toml"
LOCK_PATH = REGISTRY_DIR / "contracts.lock.json"
RUNTIME_PATH = (Path(os.environ["REGISTRY_RUNTIME_DIR"]) / "servers.json"
                if os.getenv("REGISTRY_RUNTIME_DIR") else None)

_cache: dict[str, Any] = {"mtime": None, "catalog": None, "runtime": None}


def _stamp(path: Path | None) -> int | None:
    return path.stat().st_mtime_ns if path and path.exists() else None


def runtime() -> dict:
    """Console registrations: servers, usage_relationships, contracts and the event history."""
    doc = json.loads(RUNTIME_PATH.read_text(encoding="utf-8")) if _stamp(RUNTIME_PATH) else {}
    for key, empty in (("servers", {}), ("usage_relationships", []), ("contracts", {}), ("history", [])):
        doc.setdefault(key, empty)
    return doc


def save_runtime(doc: dict) -> None:
    """Replace servers.json atomically: gateway-sse reads it while the gateway writes."""
    if RUNTIME_PATH is None:
        raise RuntimeError("REGISTRY_RUNTIME_DIR가 설정되지 않아 Console에서 서버를 등록할 수 없습니다.")
    temporary = RUNTIME_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(temporary, RUNTIME_PATH)


def reviewed_servers() -> dict[str, dict]:
    return (tomllib.loads(CATALOG_PATH.read_text(encoding="utf-8")) if CATALOG_PATH.exists() else {}).get("servers", {})


def catalog() -> dict:
    """catalog.toml ∪ Console registrations, reloaded when either file changes."""
    stamp = (_stamp(CATALOG_PATH), _stamp(RUNTIME_PATH))
    if _cache["catalog"] is None or _cache["mtime"] != stamp:
        merged = tomllib.loads(CATALOG_PATH.read_text(encoding="utf-8")) if stamp[0] else {"servers": {}}
        extra = runtime()
        reviewed = merged.setdefault("servers", {})
        # Registrations made before intake enforcement are retained as historical
        # records, but cannot become operating approvals by surviving an upgrade.
        merged["servers"] = {**reviewed, **{k: v for k, v in extra["servers"].items()
                                           if k not in reviewed and v.get("intake_id")}}
        merged["usage_relationships"] = [*merged.get("usage_relationships", []), *extra["usage_relationships"]]
        _cache["catalog"], _cache["runtime"], _cache["mtime"] = merged, extra, stamp
    return _cache["catalog"]


def catalog_version() -> str:
    raw = (CATALOG_PATH.read_bytes() if CATALOG_PATH.exists() else b"") + \
        (RUNTIME_PATH.read_bytes() if _stamp(RUNTIME_PATH) else b"")
    return "catalog-" + hashlib.sha256(raw).hexdigest()[:12]


def pinned_protocol(server_id: str) -> str | None:
    """The protocol version recorded with the approved contract (lock first, as in sync)."""
    catalog()  # reloads the cache when a file changed
    contract = lock().get("servers", {}).get(server_id) or _cache["runtime"]["contracts"].get(server_id) or {}
    return contract.get("protocol_version")


def runtime_endpoints() -> set[str]:
    """Endpoints an admin approved by registering them; they count as allowed egress."""
    catalog()  # reloads the cache when a file changed
    return {spec["endpoint"] for key, spec in _cache["runtime"]["servers"].items()
            if key in servers() and spec.get("intake_id")}


def servers() -> dict[str, dict]:
    return {key: spec for key, spec in catalog().get("servers", {}).items()
            if not spec.get("runtime") or spec.get("local")}


def server(server_id: str) -> dict | None:
    return servers().get(server_id)


# An approval's audience may be every active employee. The approval stays an envelope: its
# reviewed tools, actions and argument constraints still bind, only the list of people is open.
ALL_PRINCIPALS = "*"


def permits(allowed: list[str] | None, token: str) -> bool:
    return allowed is None or ALL_PRINCIPALS in allowed or token in allowed


def withheld(server_id: str, token: str) -> bool:
    """A unit or personal stop in force for this person on this server, as last refreshed from the database
    (core.refresh_department_audiences). The call check reads the database itself."""
    return token in ((_runtime_spec(server_id) or {}).get("withheld_principals") or [])


def usable(server_id: str, token: str) -> bool:
    """Whether this person may use this server now: in its audience and not stopped. Listings, PC settings and the
    CLI use this; the call check decides the same from the database."""
    return permits(allowed_principals(server_id), token) and not withheld(server_id, token)


def allowed_principals(server_id: str) -> list[str] | None:
    """Who may call a server; None means whoever the policy allows.

    A Console registration without an approved intake serves nobody until it is
    registered through one.
    Reviewed catalog.toml servers keep the policy-only scope.
    """
    spec = _runtime_spec(server_id)
    if spec is None:
        return None
    return spec.get("allowed_principals") if spec.get("intake_id") else []


def is_console_registration(server_id: str) -> bool:
    return _runtime_spec(server_id) is not None


def _runtime_spec(server_id: str) -> dict | None:
    """The Console registration behind server_id, unless catalog.toml owns that id."""
    spec = server(server_id)
    return spec if spec is not None and spec is _cache["runtime"]["servers"].get(server_id) else None


def approved_tools(server_id: str) -> dict[str, str]:
    return dict((server(server_id) or {}).get("tools", {}))


def reviewed_tools(server_id: str) -> set[str]:
    """Tools a person has scoped. A catalog.toml server is reviewed in git as a whole; a
    Console registration serves only the approved tools that carry a scope review."""
    approved = set((server(server_id) or {}).get("tools", {}))
    spec = _runtime_spec(server_id)
    return approved if spec is None else (approved & set(spec.get("tool_reviews") or {})) - set(spec.get("blocked_tools") or [])


def source_ref(spec: dict) -> str:
    """Supply-chain attribution key: one per package version, never shared by two servers."""
    return f"{spec['package']}@{spec['version']}"


def lock() -> dict:
    if not LOCK_PATH.exists():
        return {"servers": {}}
    return json.loads(LOCK_PATH.read_text(encoding="utf-8"))


def lock_digest() -> str:
    return hashlib.sha256(LOCK_PATH.read_bytes()).hexdigest() if LOCK_PATH.exists() else ""


def usage_relationships() -> list[dict]:
    return list(catalog().get("usage_relationships", []))


async def sync() -> dict:
    """Bring mcp_servers / mcp_tools / usage_relationships in line with the files.

    Approved hashes are taken from the lock only when the lock itself changed since
    the last sync (or the row has none). A contract re-approved at runtime through
    the Console therefore survives restarts until someone commits a new lock - and
    then the committed lock wins, which is the reviewable state.
    """
    cat_servers = servers()
    registered = runtime()
    pinned = {**registered["contracts"], **lock().get("servers", {})}
    digest = lock_digest()
    applied = await db.fetch_one("SELECT value FROM gateway_settings WHERE key='contracts_lock_digest'")
    apply_lock = bool(digest) and (not applied or applied["value"] != digest)
    reviewed_ids = set(reviewed_servers())
    stats = {"servers": 0, "tools": 0, "lock_applied": apply_lock}

    for server_id, spec in cat_servers.items():
        await db.execute(
            """INSERT INTO mcp_servers(id, display_name, transport, endpoint, source_url, source_ref, supplier,
                                       license, status, status_reason, package, version, deployment, downstream,
                                       exit_terms, server_held_credentials)
               VALUES (%s,%s,'streamable-http',%s,%s,%s,%s,%s,'PENDING','카탈로그 등록, 계약 확인 전',%s,%s,%s,%s,%s,%s)
               ON CONFLICT (id) DO UPDATE SET display_name=EXCLUDED.display_name, endpoint=EXCLUDED.endpoint,
                 source_url=EXCLUDED.source_url, source_ref=EXCLUDED.source_ref, supplier=EXCLUDED.supplier,
                 license=EXCLUDED.license, package=EXCLUDED.package, version=EXCLUDED.version,
                 deployment=EXCLUDED.deployment, downstream=EXCLUDED.downstream,
                 exit_terms=EXCLUDED.exit_terms, server_held_credentials=EXCLUDED.server_held_credentials""",
            (server_id, spec["display_name"], spec["endpoint"], spec["source_url"], source_ref(spec),
             spec["supplier"], spec.get("license"), spec["package"], spec["version"],
             spec.get("deployment", "internal"), spec.get("downstream"),
             Jsonb(spec.get("exit_terms") or {}), Jsonb(spec.get("server_held_credentials") or [])),
        )
        stats["servers"] += 1
        approved = spec.get("tools", {})
        pinned_tools = (pinned.get(server_id) or {}).get("tools", {})
        pinned_version = (pinned.get(server_id) or {}).get("server_version")
        console_reviews = (spec.get("tool_reviews") or {}) if server_id in registered["servers"] and server_id not in reviewed_ids else None
        # Every advertised tool gets a row, approved or not: an unapproved tool that
        # appears or disappears is still a change to the contract.
        from .core import suggested_action  # lazy: core imports registry
        pending = spec.get("pending_source_tools") or {}
        known = set(approved) | set(pinned_tools) | set(pending)
        for name in sorted(known):
            # An unapproved tool stays disabled; its row shows what the tool does, not a placeholder risk class.
            entry = pinned_tools.get(name) or pending.get(name)
            action = approved.get(name) or suggested_action((entry or {}).get("annotations") if isinstance(entry, dict) else None, name)
            enabled = (name in approved and (console_reviews is None or name in console_reviews)
                       and name not in (spec.get("blocked_tools") or []))
            review = (spec.get("tool_reviews") or {}).get(name)
            await db.execute(
                """INSERT INTO mcp_tools(server_id, name, action, enabled, scope_review)
                   VALUES (%s,%s,%s,%s,%s)
                   ON CONFLICT (server_id, name) DO UPDATE SET action=EXCLUDED.action, enabled=EXCLUDED.enabled,
                                                               scope_review=EXCLUDED.scope_review""",
                (server_id, name, action, enabled, Jsonb(review) if review else None),
            )
            entry = pinned_tools.get(name)
            console = server_id in registered["servers"] and server_id not in reviewed_ids
            if entry and (apply_lock or console):
                # A Console registration pins its contract once; a later re-approval lives in the DB
                # and must survive restarts, so only an empty row takes the registration's hashes.
                await db.execute(
                    """UPDATE mcp_tools SET approved_description_hash=%s, approved_schema_hash=%s,
                               approved_server_version=%s, approved_output_schema_hash=%s WHERE server_id=%s AND name=%s"""
                    + (" AND approved_schema_hash IS NULL" if console else ""),
                    (entry["description_sha256"], entry["schema_sha256"], pinned_version,
                     # A lock entry without an output hash is a legacy approval: unpinned, not "none".
                     entry.get("output_schema_sha256"), server_id, name),
                )
            stats["tools"] += 1
        if spec.get("valid_until"):
            # BeyondTrust식 기한 있는 사용 승인: 기한이 지나면 P-APPROVAL-EXPIRY-001이 호출을 막는다.
            await db.execute("UPDATE mcp_tools SET approval_valid_until=%s WHERE server_id=%s",
                             (spec["valid_until"], server_id))
        # Tools that neither the catalog nor the lock know any more.
        await db.execute(
            "DELETE FROM mcp_tools WHERE server_id=%s AND NOT (name = ANY(%s::text[]))",
            (server_id, sorted(known)),
        )

    # Servers that left the catalog are switched off, not deleted: their audit rows
    # and termination cases still refer to them.
    await db.execute(
        """UPDATE mcp_servers SET status='DISABLED', status_reason=CASE WHEN EXISTS (SELECT 1 FROM mcp_runtimes r JOIN mcp_intake_requests i ON i.id=r.intake_id WHERE i.registered_server_id=mcp_servers.id) THEN '엔드포인트 실행으로 재승인 필요' ELSE '카탈로그에서 제거된 서버' END
           WHERE NOT (id = ANY(%s::text[])) AND status <> 'DISABLED'""",
        (sorted(cat_servers),),
    )
    for rel in usage_relationships():
        await db.execute(
            """INSERT INTO usage_relationships(id, server_id, organization, purpose, provider, owner_department,
                                               allowed_resources)
               VALUES (%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (id) DO UPDATE SET server_id=EXCLUDED.server_id, purpose=EXCLUDED.purpose,
                 provider=EXCLUDED.provider, owner_department=EXCLUDED.owner_department,
                 allowed_resources=EXCLUDED.allowed_resources""",
            (rel["id"], rel["server"], catalog().get("organization", {}).get("name", "BoB Corp"),
             rel["purpose"], rel["provider"], rel.get("owner_department"), Jsonb(rel.get("allowed_resources", []))),
        )
    if apply_lock:
        await db.execute(
            """INSERT INTO gateway_settings(key, value, updated_by) VALUES ('contracts_lock_digest',%s,'registry-sync')
               ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_by=EXCLUDED.updated_by, updated_at=now()""",
            (digest,),
        )
    return stats


def tool_hashes(tool: dict) -> dict:
    return {"description_sha256": canonical_hash(tool["description"]),
            "schema_sha256": canonical_hash(tool["input_schema"]),
            "output_schema_sha256": canonical_hash(tool.get("output_schema"))}


def review_matches(approved: dict | None, tool: dict) -> bool:
    if not approved:
        return False
    observed = tool_hashes(tool)
    if "output_schema_sha256" not in approved:
        # A review from before output schemas were pinned covered the rest; see output_contract.pinned.
        observed.pop("output_schema_sha256")
    return approved == observed


if __name__ == "__main__":
    # The lock command lives in registry_lock now. Exit non-zero rather than print nothing: callers redirect
    # this output into the lock file, and an empty replacement would pass for an approved lock.
    sys.exit("moved: python -m app.registry_lock lock")
