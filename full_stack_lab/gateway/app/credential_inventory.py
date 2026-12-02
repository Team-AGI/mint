"""Which service credentials the Gateway holds, shown without any value.

Operator credentials live in the read-only credentials file (plaintext, owner-only permissions); employee
credentials live in the database as AES-GCM ciphertext. Nothing here returns, logs or hashes a secret: only
endpoint, binding scope, expiry and last use.
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path

from . import db, registry

LOG = logging.getLogger(__name__)

# Default horizon after which a credential counts as "expires too far away". This is an MINT choice, not a
# convention of any product; OWASP NHI7 names long-lived secrets without giving a number. 0 turns the check off.
DEFAULT_MAX_DAYS = 90


def max_days() -> int:
    try:
        return max(0, int(os.getenv("UPSTREAM_CREDENTIAL_MAX_DAYS", str(DEFAULT_MAX_DAYS))))
    except ValueError:
        return DEFAULT_MAX_DAYS


def state(expires_at: float, now: float | None = None) -> str:
    """none (no expiry), expired, far (beyond the configured horizon) or ok."""
    now = time.time() if now is None else now
    if not expires_at:
        return "none"
    if expires_at <= now:
        return "expired"
    limit = max_days()
    return "far" if limit and expires_at - now > limit * 86400 else "ok"


def operator_rows() -> list[dict] | None:
    """Rows of the operator credentials file without the token, or None when no file is configured or readable."""
    location = os.getenv("MCP_UPSTREAM_CREDENTIALS_FILE", "")
    if not location:
        return None
    try:
        rows = json.loads(Path(location).read_text())["credentials"]
        return [{"endpoint": r["endpoint"], "principals": list(r["allowed_principals"]),
                 "expires_at": float(r.get("expires_at") or 0)} for r in rows]
    except (OSError, ValueError, TypeError, KeyError):
        LOG.warning("operator credential file could not be read")
        return None


def warnings() -> dict | None:
    """Counts for the readiness check; None when there is nothing to warn about, so the answer stays unchanged."""
    rows = operator_rows()
    if not rows:
        return None
    states = [state(r["expires_at"]) for r in rows]
    found = {"no_expiry": states.count("none"), "over_limit": states.count("far")}
    return {**found, "max_days": max_days()} if any(found.values()) else None


async def _operator_last_used(endpoint: str, principals: list[str]) -> object:
    ids = [sid for sid, spec in registry.servers().items() if spec.get("endpoint") == endpoint]
    if not ids:
        return None
    shared = "*" in principals
    row = await db.fetch_one(
        """SELECT max(created_at) AS at FROM decisions
            WHERE server_id=ANY(%s::text[]) AND client->>'upstream_credential'='operator'
              AND (%s OR user_token=ANY(%s::text[]))""", (ids, shared, principals))
    return row["at"] if row else None


async def inventory() -> dict:
    now = time.time()
    names = {sid: spec.get("display_name") or sid for sid, spec in registry.servers().items()}
    by_endpoint = {spec.get("endpoint"): names[sid] for sid, spec in registry.servers().items()}
    file_rows = operator_rows()
    operator = []
    for r in file_rows or []:
        operator.append({
            "endpoint": r["endpoint"], "server": by_endpoint.get(r["endpoint"]),
            "shared": "*" in r["principals"], "people": 0 if "*" in r["principals"] else len(r["principals"]),
            "expires_at": datetime.fromtimestamp(r["expires_at"], UTC).isoformat() if r["expires_at"] else None, "state": state(r["expires_at"], now),
            "storage": "plaintext-file", "last_used_at": await _operator_last_used(r["endpoint"], r["principals"])})
    employees = await db.fetch_all(
        """SELECT c.endpoint, c.kind, c.account, c.expires_at, c.created_at, c.last_used_at, p.display_name
             FROM user_upstream_credentials c LEFT JOIN principals p ON p.token=c.principal
            ORDER BY c.endpoint, c.created_at""")
    employee = [{"endpoint": r["endpoint"], "server": by_endpoint.get(r["endpoint"]), "owner": r["display_name"],
                 "account": r["account"], "kind": r["kind"], "expires_at": r["expires_at"],
                 "state": state(r["expires_at"].timestamp() if r["expires_at"] else 0, now), "storage": "encrypted",
                 "created_at": r["created_at"], "last_used_at": r["last_used_at"]} for r in employees]
    return {"operator": operator, "employee": employee, "operator_file": file_rows is not None, "max_days": max_days(),
            "no_expiry": sum(1 for r in operator if r["state"] == "none"),
            "over_limit": sum(1 for r in operator if r["state"] == "far")}
