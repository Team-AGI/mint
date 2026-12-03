"""OCSF 1.4 events (API Activity, Detection Finding, Entity Management) over HTTPS, with a PostgreSQL outbox independent of MCP dispatch."""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import logging
import os
import re
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

LOG = logging.getLogger(__name__)
SOURCE_COLUMNS = {
    "decisions": "id,created_at,request_id,trace_id,user_token,server_id,tool_name,action,decision,policy_id,upstream_attempted,upstream_executed,prev_sha256,entry_sha256",
    "approval_events": "id,created_at,kind,outcome,target_kind,target_id,actor",
    "ops_alerts": "id,created_at,kind,origin,origin_id,synthetic",
}


def reference(value):
    return hashlib.sha256(str(value).encode()).hexdigest() if value is not None else None


SLUG = re.compile(r"[a-z][a-z0-9-]{0,79}")
ACTIVITY = {"r": (2, "Read"), "w": (3, "Update")}
# decision -> (action_id, disposition_id, disposition, status_id, severity_id); OCSF 1.4 disposition enum.
DECISIONS = {"Allow": (1, 1, "Allowed", 1, 1), "Alert": (1, 19, "Alert", 1, 3), "Restrict": (1, 99, "Restricted", 1, 1),
             "Approval": (2, 99, "Pending approval", 2, 1), "Block": (2, 2, "Blocked", 2, 3)}
OUTCOME_STATUS = {"recorded": 1, "approved": 1, "rejected": 2, "refused": 2}


def _ident(value):
    """Identifier for the SIEM: SHA-256 reference when SIEM_PSEUDONYMIZE=1, else the plain value if it is plain text."""
    if value is None:
        return None
    if os.environ.get("SIEM_PSEUDONYMIZE") == "1":
        return reference(value)
    return str(value) if re.fullmatch(r"[\w.@:/+=-]{1,256}", str(value)) else None


def event(source, row):
    if source not in SOURCE_COLUMNS:
        raise ValueError("Unsupported SIEM source")
    timestamp = row["created_at"]
    if not isinstance(timestamp, datetime) or timestamp.utcoffset() is None:
        raise ValueError("SIEM timestamps require a timezone")
    chain_hash = row.get("entry_sha256") if source == "decisions" else None
    if chain_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", chain_hash):
        raise ValueError("Invalid SIEM chain hash")
    # Retries must identify the ledger event, independent of DB session timezone or worker lifetime.
    uid = f"mint:{source}:{row['id']}:{chain_hash or reference(timestamp.astimezone(timezone.utc).isoformat())}"
    metadata = {"version": "1.4.0", "product": {"vendor_name": "MINT", "name": "MINT"}, "uid": uid, "log_name": source}
    base = {"time": int(timestamp.timestamp() * 1000)}
    if source == "decisions":
        decision = row["decision"]
        if decision not in DECISIONS:
            raise ValueError("Unsupported decision")
        action_id, disposition_id, disposition, status_id, severity = DECISIONS[decision]
        activity_id, activity_name = ACTIVITY.get(row.get("action"), (99, "Other"))
        policy = row.get("policy_id") or ""
        correlation = _ident(row.get("trace_id") or row.get("request_id"))
        if correlation:
            metadata["correlation_uid"] = correlation
        unmapped = {"mint_decision": decision, "upstream_attempted": bool(row.get("upstream_attempted")),
                    "upstream_executed": bool(row.get("upstream_executed"))}
        for key in ("prev_sha256", "entry_sha256"):
            value = row.get(key) or ""
            unmapped[key] = value if re.fullmatch(r"[0-9a-f]{64}", value) else None
        server = _ident(row.get("server_id"))
        return {**base, "category_uid": 6, "category_name": "Application Activity", "class_uid": 6003, "class_name": "API Activity",
                "activity_id": activity_id, "activity_name": activity_name, "type_uid": 6003 * 100 + activity_id,
                "severity_id": severity, "status_id": status_id, "action_id": action_id,
                "disposition_id": disposition_id, "disposition": disposition,
                "actor": {"user": {"uid": _ident(row.get("user_token"))}},
                "api": {"operation": _ident(row.get("tool_name")), "service": {"name": server}},
                "resources": [{"uid": server, "type": "MCP server"}],
                "policy": {"uid": policy if re.fullmatch(r"[A-Z][A-Z0-9-]{0,99}", policy) else None},
                "metadata": metadata, "unmapped": unmapped}
    if source == "approval_events":
        kind, outcome, target_kind = (row.get(k) or "" for k in ("kind", "outcome", "target_kind"))
        kind, outcome, target_kind = (v if SLUG.fullmatch(v) else None for v in (kind, outcome, target_kind))
        return {**base, "category_uid": 3, "category_name": "Identity & Access Management", "class_uid": 3004,
                "class_name": "Entity Management", "activity_id": 99, "activity_name": kind or "Other",
                "type_uid": 3004 * 100 + 99, "severity_id": 1, "status_id": OUTCOME_STATUS.get(outcome, 99), "status": outcome,
                "actor": {"user": {"uid": _ident(row.get("actor"))}},
                "entity": {"uid": _ident(row.get("target_id")), "type": target_kind},
                "metadata": metadata}
    if row.get("synthetic") is not False:
        raise ValueError("Synthetic alerts cannot be forwarded")
    kind = row.get("kind") or ""
    kind = kind if SLUG.fullmatch(kind) else None
    return {**base, "category_uid": 2, "category_name": "Findings", "class_uid": 2004, "class_name": "Detection Finding",
            "activity_id": 1, "activity_name": "Create", "type_uid": 200401, "severity_id": 3, "status_id": 1,
            "finding_info": {"uid": f"mint-alert-{row['id']}", "title": kind, "types": [kind] if kind else []},
            "metadata": metadata, "unmapped": {"origin_ref": reference(row.get("origin_id"))}}


async def sample():
    """The OCSF form of the latest decision, for a console preview. Nothing is sent."""
    from . import db
    row = await db.fetch_one(f"SELECT {SOURCE_COLUMNS['decisions']} FROM decisions ORDER BY id DESC LIMIT 1")
    return event("decisions", row) if row else None


def settings(environ=None):
    values = os.environ if environ is None else environ
    endpoint = values.get("SIEM_URL", "").strip()
    if not endpoint:
        return None
    try:
        parts = urlsplit(endpoint)
        parts.port
    except ValueError:
        raise ValueError("Invalid SIEM URL") from None
    loopback_http = (values.get("SIEM_ALLOW_LOOPBACK_HTTP") == "1" and parts.scheme == "http"
                     and parts.hostname in {"localhost", "127.0.0.1", "::1"})
    if (parts.scheme != "https" and not loopback_http) or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("SIEM requires an HTTPS URL without credentials, query or fragment")
    return {"url": endpoint, "token_file": values.get("SIEM_TOKEN_FILE", ""), "ca_file": values.get("SIEM_CA_FILE", "")}


def send(config, payload):
    parts = urlsplit(config["url"])
    headers = {"Content-Type": "application/json", "Idempotency-Key": payload["metadata"]["uid"]}
    # Read on every attempt so token/CA replacement needs no worker restart.
    if config["token_file"]:
        token = Path(config["token_file"]).read_text(encoding="utf-8").strip()
        if not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
            raise ValueError("Invalid SIEM credential file")
        headers["Authorization"] = "Bearer " + token
    # shortcut: 5s bounds idle socket I/O; add a total deadline before supporting untrusted receivers.
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=5,
                     context=ssl.create_default_context(cafile=config["ca_file"] or None))
    else:
        connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        connection.request("POST", parts.path or "/", body=json.dumps(payload, ensure_ascii=False, allow_nan=False).encode(), headers=headers)
        response = connection.getresponse()
        # No redirects, receiver bodies, response headers or credentials enter local logs.
        return response.status
    finally:
        connection.close()


async def deliver_one(config):
    from . import db
    async with db.transaction() as connection:
        row = await (await connection.execute(
            """SELECT * FROM siem_outbox WHERE delivered_at IS NULL AND next_attempt_at<=now()
               ORDER BY next_attempt_at,id LIMIT 1 FOR UPDATE SKIP LOCKED""")).fetchone()
        if not row:
            return False
        error = None
        uid = None
        try:
            columns = SOURCE_COLUMNS[row["source"]]
            source = await (await connection.execute(
                f"SELECT {columns} FROM {row['source']} WHERE id=%s", (row["source_id"],))).fetchone()
            payload = event(row["source"], source)
            uid = payload["metadata"]["uid"]
            # The outbox counter rolls back on a crash after ACK; process logs retain each attempt's UID.
            LOG.info("SIEM attempt uid=%s queue_id=%s committed_attempts=%s", uid, row["id"], row["attempts"])
            status = await asyncio.to_thread(send, config, payload)
            LOG.info("SIEM response uid=%s status=%s", uid, status)
            if not 200 <= status < 300:
                error = f"HTTP-{status}"
        except Exception as exc:
            error = type(exc).__name__
        if error:
            LOG.info("SIEM retry uid=%s queue_id=%s error=%s", uid, row["id"], error)
            delay = min(3600, 5 * 2 ** min(row["attempts"], 10))
            await connection.execute(
                """UPDATE siem_outbox SET attempts=attempts+1,last_error=%s,
                   next_attempt_at=now()+make_interval(secs=>%s) WHERE id=%s""", (error, delay, row["id"]))
        else:
            await connection.execute(
                "UPDATE siem_outbox SET attempts=attempts+1,last_error=NULL,delivered_at=now() WHERE id=%s", (row["id"],))
    LOG.info("SIEM queue committed uid=%s queue_id=%s result=%s", uid, row["id"], error or "received")
    return True


async def status():
    from . import db
    row = await db.fetch_one(
        """SELECT count(*) FILTER (WHERE delivered_at IS NULL) AS pending,
           count(*) FILTER (WHERE delivered_at IS NULL AND attempts>0) AS retrying,
           min(created_at) FILTER (WHERE delivered_at IS NULL) AS oldest_pending,
           max(delivered_at) AS last_delivered FROM siem_outbox""")
    try:
        configured = settings() is not None
    except ValueError:
        configured = False
    return {**row, "configured": configured}


async def watch():
    config = settings()
    if not config:
        raise ValueError("SIEM_URL is required for the SIEM worker")
    while True:
        try:
            # Bound each sweep; persistent rows, including permanent errors, are never discarded.
            for _ in range(50):
                if not await deliver_one(config):
                    break
        except Exception as exc:
            LOG.warning("SIEM worker unavailable: %s", type(exc).__name__)
        await asyncio.sleep(5)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(watch())
