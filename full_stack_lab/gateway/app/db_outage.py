"""Database outage: approved reads keep running from a snapshot (owner decision 12-14, "approved calls pass during an
outage, recorded").

While the database answers, a snapshot of what decides an approved call is kept on disk every minute: active
accounts, revoked tokens, the approved and reviewed tools with their contract hashes, the tools' use state, the active
managed PCs with the servers and controls they hold, whether organisation rules are in force and the enforcement mode.

When the database cannot be reached, a call that is an approved read under that snapshot runs and is recorded under
P-CONTROL-DEGRADED-002: the account is active and its token not revoked, the server is usable by this person (the
registry file carries audiences and suspensions), the tool is approved, reviewed and in use, its live contract still
matches the approved hashes, the arguments fit the approved schema, nothing in them names a destination or carries
personal data, secrets or untrusted content, the tool needs no consent, approval or confirmation, no organisation
rules are in force, and the person is within the call ceilings (counted here). Servers that use each person's own
credentials are not reachable this way. A server that runs on a PC runs on the caller's own PC, under the approval the
snapshot holds for that PC, through a job queue kept in this process (the database one is down); the PC checks the
live contract against the approved hashes as it does for every call. Everything else is refused as before.

The snapshot must be from before the outage (at most SNAPSHOT_MAX_AGE_SECONDS older than its start) and the outage
no older than DEGRADED_GRACE_SECONDS; its start is kept in a file so a restart does not extend it. Each decision is
written, minimized like a ledger row, to a local journal before the answer is returned, and appended to the hash
chain when the database answers again.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import time
import uuid
from collections import deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
from fastapi import HTTPException
from jsonschema import Draft202012Validator

from . import db

logger = logging.getLogger(__name__)
POLICY_ID = "P-CONTROL-DEGRADED-002"
STATE_DIR = Path(os.getenv("DEGRADED_STATE_DIR") or Path(os.getenv("REGISTRY_RUNTIME_DIR", "/tmp")) / "degraded")
SNAPSHOT_SECONDS = int(os.getenv("DEGRADED_SNAPSHOT_SECONDS", "60"))
SNAPSHOT_MAX_AGE_SECONDS = int(os.getenv("DEGRADED_SNAPSHOT_MAX_AGE_SECONDS", "900"))
REFUSED = "데이터베이스에 연결되지 않아 실행하지 않았습니다. 승인된 읽기 도구만 장애 중에 실행할 수 있습니다."
ALLOWED = "데이터베이스에 연결되지 않아 승인 사본에 따라 승인된 읽기 호출을 실행했습니다."

# Set while a call runs on this path, so the upstream client takes its checks from the snapshot.
active: contextvars.ContextVar[dict | None] = contextvars.ContextVar("db_outage_active", default=None)
_snapshot: dict[str, Any] = {}
_calls: dict[str, deque] = {}
_running: dict[str, int] = {}
_journal_lock = asyncio.Lock()
# Once the database is found unreachable, requests go to the snapshot at once instead of each waiting out the pool
# timeout (an MCP session's initialize, tools/list and call would each wait). A probe every PROBE_SECONDS clears it.
_down = {"since": 0.0}
PROBE_SECONDS = 5


def mark_down() -> None:
    if not _down["since"]:
        _down["since"] = time.monotonic()


def down() -> bool:
    return bool(_down["since"])


def snapshot_path() -> Path:
    return STATE_DIR / "snapshot.json"


def journal_path() -> Path:
    return STATE_DIR / "journal.jsonl"


def outage_path() -> Path:
    return STATE_DIR / "outage_since"


def is_outage(exc: BaseException) -> bool:
    """The database could not be reached (connection, pool, timeout), as opposed to a query it refused."""
    found = isinstance(exc, (psycopg.OperationalError, ConnectionError, TimeoutError, asyncio.TimeoutError)) or (
        isinstance(exc, OSError) and not isinstance(exc, psycopg.Error))
    if found:
        mark_down()
    return found


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# ── snapshot ────────────────────────────────────────────────────────────────

async def capture() -> dict:
    """Read what decides an approved call while the database answers."""
    from . import core, endpoint_plane, local_jobs, registry, tool_sunset
    principals = await db.fetch_all(
        """SELECT token, user_id, email, display_name, role, department, job_title, status, managed_required, org_unit_id
             FROM principals""")
    revoked = await db.fetch_all("SELECT jti::text AS jti FROM agent_revoked_tokens WHERE expires_at > now()")
    tools = await db.fetch_all(
        """SELECT t.server_id, t.name, t.action, t.description, t.input_schema, t.output_schema,
                  t.approved_schema_hash, t.approved_description_hash, t.approved_output_schema_hash,
                  t.approved_server_version, t.approval_valid_until, s.display_name, s.endpoint
             FROM mcp_tools t JOIN mcp_servers s ON s.id = t.server_id
            WHERE t.enabled AND t.input_schema IS NOT NULL
              AND t.approved_schema_hash=t.observed_schema_hash
              AND (t.approved_output_schema_hash IS NULL OR t.approved_output_schema_hash=t.observed_output_schema_hash)
              AND t.approved_description_hash=t.observed_description_hash
              AND EXISTS (SELECT 1 FROM (SELECT exact_match,restricted_tools FROM catalog_snapshots
                          WHERE server_id=s.id ORDER BY id DESC LIMIT 1) c
                          WHERE c.exact_match OR (c.restricted_tools IS NOT NULL AND NOT t.name=ANY(c.restricted_tools)))
              AND COALESCE(s.lifecycle, 'OPERATING') = 'OPERATING'
              AND s.status NOT IN ('DISABLED', 'BLOCKED_SUPPLY_CHAIN', 'DRIFT')""")
    use_state: dict[str, dict] = {}
    for server_id in sorted({row["server_id"] for row in tools}):
        names = [row["name"] for row in tools if row["server_id"] == server_id]
        try:
            states = await tool_sunset.check_many(server_id, names)
        except Exception:
            states = {}
        for name in names:
            state = states.get(name) or {}
            use_state[f"{server_id}/{name}"] = bool(state.get("available", True) and state.get("active"))
    devices, grants, rows, policies = [], [], {}, {}
    for device in await db.fetch_all(
            "SELECT * FROM endpoint_agents WHERE status='active' AND managed_state='active' AND device_epoch IS NOT NULL"):
        try:
            policy = await endpoint_plane.managed_policy(device)
        except Exception:
            continue
        if not endpoint_plane.policy_installed(policy, device["policy_hash"], device["configuration_hashes"]):
            continue
        held = list(endpoint_plane.held_servers(device, policy))
        rows[device["endpoint_id"]], policies[device["endpoint_id"]] = device, policy
        heartbeat = device.get("heartbeat_at")
        devices.append({"endpoint_id": device["endpoint_id"], "owner_token": device["owner_token"],
                        "device_epoch": device["device_epoch"], "key_prefix": device["key_prefix"],
                        "key_hash": device["key_hash"], "scopes": list(device["scopes"] or []),
                        "controls": [policy["control_hash"], endpoint_plane.legacy_hash(policy)],
                        "servers": held, "local_uid": device.get("local_uid"),
                        # local_jobs._device: a runner account and a fresh check report
                        "runs_local": bool((device.get("local_uid") or (device.get("detail") or {}).get("local_sid"))
                                           and heartbeat and (datetime.now(UTC) - heartbeat).total_seconds() < 180)})
        for server_id in held:
            local = (registry.server(server_id) or {}).get("local") or {}
            if not local.get("manifest_sha256"):
                continue
            async with db.transaction() as connection:
                row = await local_jobs.authorized(connection, device, server_id, local["manifest_sha256"], "tools/call")
            if row and row["observed"] and not row["handover"]:
                grants.append({"device_id": device["endpoint_id"], "server_id": server_id,
                               "manifest_sha256": row["manifest_sha256"], "policy_generation": row["policy_generation"],
                               "signature_generation": row["signature_generation"],
                               "expires_at": row["expires_at"].isoformat(), "lifecycle": row["lifecycle"] or "OBSERVING"})
    version = await db.fetch_one("SELECT local_execution_policy_version() AS version")
    editor = await db.fetch_one("SELECT active FROM policy_editor_state WHERE singleton")
    _pc_rows.clear()
    _pc_rows.update(rows)
    _pc_policies.clear()
    _pc_policies.update(policies)
    return {
        "taken_at": datetime.now(UTC).isoformat(),
        "principals": [{**row, "org_unit_id": str(row["org_unit_id"]) if row["org_unit_id"] else None} for row in principals],
        "revoked": [row["jti"] for row in revoked],
        "tools": [{**row, "approval_valid_until": row["approval_valid_until"].isoformat() if row["approval_valid_until"] else None}
                  for row in tools],
        "use_state": use_state,
        "devices": devices,
        "local_grants": grants,
        "local_policy_version": version["version"] if version else None,
        "organisation_rules": bool(editor and editor["active"]),
        "enforcement": await core.enforcement_mode(),
    }


def keep(snapshot: dict) -> None:
    _write(snapshot_path(), json.dumps(snapshot, ensure_ascii=False, default=str))
    _snapshot.clear()
    _snapshot.update(snapshot)


def current() -> dict:
    if not _snapshot and snapshot_path().exists():
        try:
            _snapshot.update(json.loads(snapshot_path().read_text(encoding="utf-8")))
        except (OSError, ValueError):
            logger.warning("degraded snapshot unreadable")
    return _snapshot


# ── outage window ───────────────────────────────────────────────────────────

def outage_started(now: datetime | None = None) -> datetime:
    """The first failure of this outage; kept in a file because the database is the thing that is down."""
    path = outage_path()
    try:
        return datetime.fromisoformat(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        started = now or datetime.now(UTC)
        _write(path, started.isoformat())
        return started


def outage_over() -> None:
    try:
        outage_path().unlink()
    except FileNotFoundError:
        pass


def usable(now: datetime | None = None) -> tuple[dict | None, str]:
    """The snapshot this outage may run on, or why there is none."""
    from .core import DEGRADED_GRACE_SECONDS
    now = now or datetime.now(UTC)
    snap = current()
    if not snap.get("taken_at"):
        return None, "no snapshot"
    started = outage_started(now)
    taken = datetime.fromisoformat(snap["taken_at"])
    if (started - taken).total_seconds() > SNAPSHOT_MAX_AGE_SECONDS:
        return None, "snapshot older than the outage allows"
    if (now - started).total_seconds() > DEGRADED_GRACE_SECONDS:
        return None, "outage longer than the degraded window"
    return snap, ""


# ── ingress ─────────────────────────────────────────────────────────────────

def person(snap: dict, *, token: str | None = None, user_id: str | None = None) -> dict | None:
    for row in snap.get("principals") or []:
        if (token and row["token"] == token) or (user_id and row["user_id"] == user_id):
            return row
    return None


def managed_failure(snap: dict, row: dict, claims: dict, server: str | None = None) -> str | None:
    """The managed-PC rule of endpoint_plane.managed_failure, against the PCs that were in order at the snapshot."""
    if not row.get("managed_required") and not claims.get("device_id"):
        return None
    if not claims.get("device_id") or "mcp" not in str(claims.get("scope", "")).split():
        return "관리형 엔드포인트 인증이 필요합니다. 내 PC 연결에서 설치 키트를 받으세요."
    device = next((d for d in snap.get("devices") or [] if d["endpoint_id"] == claims["device_id"]), None)
    if (not device or device["owner_token"] != row["token"] or device["device_epoch"] != claims.get("device_epoch")
            or claims.get("device_policy") not in device["controls"]):
        return "활성 상태가 아니거나 이 사용자에게 등록되지 않은 엔드포인트입니다."
    if server and server not in device["servers"]:
        return "사용할 수 없는 서버입니다."
    return None


def _device_by_key(snap: dict, key: str | None) -> dict | None:
    import hmac
    from .endpoint_plane import _hash_key
    if not key or len(key) < 16:
        return None
    digest = _hash_key(key)
    return next((d for d in snap.get("devices") or [] if d.get("key_prefix") == key[:8] and d.get("key_hash")
                 and hmac.compare_digest(d["key_hash"], digest)), None)


def device(key: str | None, scope: str) -> dict:
    """endpoint_device while the database is down: a managed PC that was in order at the snapshot."""
    snap, why = usable()
    if not snap:
        raise PermissionError(f"데이터베이스에 연결되지 않아 지금은 처리할 수 없습니다. ({why})")
    found = _device_by_key(snap, key)
    if not found or (scope and scope not in found.get("scopes", [])):
        raise PermissionError("엔드포인트 장치 자격이 유효하지 않습니다.")
    return {**found, "degraded": True}


# In memory only, rebuilt by each snapshot: the PC rows and the managed policies the snapshot judged, for the PC's own
# policy fetch and check report while the database is down. Without them the kit drops its MCP token at its next
# round (a minute) and every harness on the PC stops. A gateway restarted during an outage starts without them.
_pc_rows: dict[str, dict] = {}
_pc_policies: dict[str, dict] = {}


def pc_policy(device: dict) -> dict:
    """/api/endpoint/managed-policy while the database is down."""
    snap, why = usable()
    policy = _pc_policies.get(device["endpoint_id"])
    if not snap or not policy:
        raise PermissionError(f"데이터베이스에 연결되지 않아 지금은 정책을 줄 수 없습니다. ({why or 'no policy'})")
    return policy


def pc_heartbeat(device: dict, policy_hash: str, hashes: dict, checks: dict, user_command_settings: list | None) -> dict:
    """/api/endpoint/heartbeat while the database is down: the same compliance test against the snapshot's policy.
    Nothing is stored; a PC out of order gets no MCP token (it cannot be quarantined until the database answers)."""
    from . import endpoint_plane
    policy = pc_policy(device)
    row = _pc_rows[device["endpoint_id"]]
    simple = endpoint_plane.managed_mode(row) == "simple"
    if user_command_settings and not simple:
        checks = {**checks, "user_command_helpers": False}
    compliant = (endpoint_plane.policy_installed(policy, policy_hash, hashes)
                 and set(checks) == endpoint_plane.managed_checks(row, checks) and all(v is True for v in checks.values())
                 and (simple or not user_command_settings))
    if not compliant:
        logger.warning("database unreachable; PC %s reports controls not in order: no MCP token", device["endpoint_id"])
    return {"state": "active", "compliant": compliant, "policy_hash": policy["policy_hash"]}


def device_token(key: str | None) -> dict:
    """/oauth/device-token while the database is down: a managed PC that was in order at the snapshot keeps getting
    its five-minute MCP token, so the outage window is not cut short by the token's lifetime."""
    from .agent_contract import issue_token
    snap, why = usable()
    if not snap:
        raise PermissionError(f"데이터베이스에 연결되지 않아 지금은 발급할 수 없습니다. ({why})")
    if not key or len(key) < 16:
        raise PermissionError("엔드포인트 장치 자격이 필요합니다.")
    device = _device_by_key(snap, key)
    if not device or "enforcement" not in device.get("scopes", []):
        raise PermissionError("엔드포인트 장치 자격이 유효하지 않습니다.")
    row = person(snap, token=device["owner_token"])
    if not row or row["status"] != "active":
        raise PermissionError("사용할 수 없는 계정입니다.")
    token, signed = issue_token(row, minutes=5, client_id=device["endpoint_id"],
                                extra={"device_id": device["endpoint_id"], "device_epoch": device["device_epoch"],
                                       "scope": "mcp", "device_policy": device["controls"][0]})
    logger.warning("database unreachable; MCP token issued from the snapshot to %s", device["endpoint_id"])
    return {"access_token": token, "token_type": "Bearer", "expires_in": 300, "scope": "mcp"}


def authenticate(user: dict, claims: dict) -> dict:
    """authenticated_user while the database is down: the token is already verified; the rest comes from the snapshot."""
    snap, gap = usable()
    if not snap:
        logger.warning("database unreachable; ingress refused: %s", gap)
        raise HTTPException(503, "데이터베이스에 연결되지 않아 지금은 처리할 수 없습니다.")
    if claims.get("jti") in set(snap.get("revoked") or []):
        raise HTTPException(401, "로그아웃된 인증입니다.")
    row = person(snap, user_id=claims.get("sub"))
    if not row:
        raise HTTPException(401, "신원 관리대장에 없는 계정입니다.")
    if row["status"] != "active":
        raise HTTPException(403, "사용할 수 없는 계정입니다.", headers={"X-Account-Status": row["status"]})
    if failure := managed_failure(snap, row, claims):
        raise HTTPException(403, failure, headers={"X-Endpoint-Policy": "ENDPOINT-MANAGED-001"})
    # The same shape as authenticated_user: the MCP session binding and the call's managed-PC rule read "claims".
    return {**user, "principal": row["token"], "name": row["display_name"], "department": row["department"] or "미지정",
            "job_title": row["job_title"], "roles": [row["role"]], "status": row["status"],
            "managed_required": row["managed_required"], "email": row["email"], "claims": claims, "degraded": True}


def approved_tools(server: str | None, principal: str) -> list[dict]:
    """The rows tools/list shows while the database is down."""
    from . import pac, registry
    snap, _ = usable()
    if not snap:
        return []
    who = person(snap, token=principal)
    if not who or who["status"] != "active":
        return []
    rows = []
    for row in snap.get("tools") or []:
        if server and row["server_id"] != server:
            continue
        if (not registry.usable(row["server_id"], principal) or row["name"] not in registry.reviewed_tools(row["server_id"])
                or not snap["use_state"].get(f"{row['server_id']}/{row['name']}")
                or not pac.visible(who, row["server_id"], row["name"], row["action"])):
            continue
        rows.append(row)
    return rows


# ── the call ────────────────────────────────────────────────────────────────

def gap(snap: dict, principal: dict | None, server_id: str, tool: str, arguments: dict, cls, now: datetime) -> str:
    """Why this call may not run during the outage; empty when it may."""
    from . import core, registry, user_credentials
    from .core import untrusted_markers
    if not principal or principal["status"] != "active":
        return "account"
    if snap.get("organisation_rules"):
        return "organisation rules in force"
    spec = registry.server(server_id) or {}
    if not spec:
        return "not registered"
    if str(spec.get("endpoint") or "").startswith("local:") and not (spec.get("local") or {}).get("manifest_sha256"):
        return "no approved PC manifest"
    if user_credentials.service_for(spec):
        return "per-person credential"
    if not registry.usable(server_id, principal["token"]) or tool not in registry.reviewed_tools(server_id):
        return "not usable"
    row = next((t for t in snap.get("tools") or [] if t["server_id"] == server_id and t["name"] == tool), None)
    if not row or not snap["use_state"].get(f"{server_id}/{tool}"):
        return "tool not approved"
    if row["approval_valid_until"] and datetime.fromisoformat(row["approval_valid_until"]) <= now:
        return "approval expired"
    review = (spec.get("tool_reviews") or {}).get(tool) or {}
    if any(review.get(key) for key in ("high_impact", "consent", "self_confirm", "approval_required")):
        return "needs approval, consent or confirmation"
    if cls.action != "r" or cls.base_action != "r":
        return "not a read"
    if cls.destinations or cls.dlp or untrusted_markers(arguments):
        return "destination, secret or untrusted content"
    if len(json.dumps(arguments, ensure_ascii=False).encode()) > core.MAX_ARGUMENT_BYTES:
        return "arguments too large"
    if not Draft202012Validator(row["input_schema"]).is_valid(arguments):
        return "arguments outside the approved schema"
    return ""


def _ceiling(token: str) -> str:
    from . import core
    now = time.monotonic()
    window = _calls.setdefault(token, deque())
    while window and now - window[0] > core.RATE_LIMIT_WINDOW_SECONDS:
        window.popleft()
    if len(window) >= core.RATE_LIMIT_CALLS:
        return "call ceiling"
    if _running.get(token, 0) >= core.CONCURRENCY_LIMIT:
        return "concurrency ceiling"
    window.append(now)
    return ""


async def journal(event: dict, kind: str = "final") -> None:
    """Keep the ledger row of a decision made without the database. An "intent" line is written before the call is
    sent and stands for it only if the gateway stopped before the "final" line: the call may have run."""
    from .core import ledger_record
    record = await ledger_record(event)
    line = json.dumps({"at": datetime.now(UTC).isoformat(), "kind": kind, "record": record, "timings": event.get("timings")},
                      ensure_ascii=False, default=str)
    async with _journal_lock:
        path = journal_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)


async def call(payload: dict, cls, request_id: str, trace_id: str, laps) -> dict:
    """execute_call while the database is down."""
    from . import core
    server_id, tool = str(payload.get("server_id") or ""), str(payload.get("tool") or "")
    arguments = payload.get("arguments") if isinstance(payload.get("arguments"), dict) else {}
    token = str(payload.get("user_token") or "")
    now = datetime.now(UTC)
    snap, why = usable(now)
    principal = person(snap, token=token) if snap else None
    event = {
        "request_id": request_id, "trace_id": trace_id, "user_token": token or "unknown",
        "role": principal["role"] if principal else "unknown", "server_id": server_id, "tool_name": tool,
        "data_class": cls.data_class, "action": cls.action, "resource_id": cls.primary.id,
        "destinations": [d.view() for d in cls.destinations],
        "client": {**(payload.get("client") or {}), "database_outage": True}, "summary": cls.summary(),
        "upstream_executed": False, "upstream_attempted": False,
        "enforcement": (snap or {}).get("enforcement") or "enforce", "would_decision": None, "would_policy_id": None,
        "approval_id": None, "request_payload": {"server_id": server_id, "tool": tool, "arguments": arguments},
        "result": None, "error": "database unreachable", "policy_input": None, "risk_score": 0,
        "privacy_types": [], "sequence_flags": [],
    }
    reason = why or gap(snap, principal, server_id, tool, arguments, cls, now)
    if not reason:
        claims = payload.get("transport_claims") or {}
        if failure := managed_failure(snap, principal, claims, server_id):
            reason = failure
        elif runs_on_pc(server_id) and not local_grant(snap, claims.get("device_id"), server_id, now):
            reason = "not approved to run on this PC"
    if not reason:
        try:
            found = await core.privacy.analyze(core._outbound_text(arguments), core._privacy_ignore(cls))
            if found:
                reason = "personal data"
        except Exception:
            reason = "personal-data inspection unavailable"
    if not reason:
        reason = _ceiling(token)
    if reason:
        logger.warning("database unreachable; call refused: %s", reason)
        event.update(core.local_verdict("P-CONTROL-FAIL-CLOSED", "Block", REFUSED,
                                        conditions={"matched": ["database.unreachable"], "violated": [reason]}))
        return await _finish(event, laps)
    event.update(core.local_verdict(POLICY_ID, "Allow", ALLOWED,
                                    conditions={"matched": ["database.unreachable", "snapshot.approved", "action.read"],
                                                "violated": []}))
    _running[token] = _running.get(token, 0) + 1
    marker = active.set({"snapshot": snap, "principal": principal})
    try:
        event["upstream_attempted"] = True
        await journal({**event, "reason": ALLOWED + " 결과는 기록되지 않았습니다(전송 중 게이트웨이 중단)."}, "intent")
        raw, problem = await _send(snap, server_id, tool, arguments, token, payload)
        if problem:
            event.update(core.local_verdict("MCP-CATALOG-001", "Block", "요청한 도구의 승인 계약을 확인할 수 없습니다.",
                                            conditions={"matched": ["database.unreachable"], "violated": [problem]}))
            event["upstream_attempted"] = False
        else:
            event["upstream_executed"] = True
            event["result"], masked = await core._inspected_result(raw)
            event["result_evidence"] = core.response_evidence(event["result"], "masked" if masked else "returned", masked)
    except Exception as exc:
        event.update(core._upstream_failure(exc, event))
    finally:
        active.reset(marker)
        _running[token] = max(0, _running.get(token, 1) - 1)
    return await _finish(event, laps)


async def _finish(event: dict, laps) -> dict:
    event["timings"] = laps.view()
    try:
        await journal(event)
    except Exception:
        logger.exception("outage journal not written for %s", event["request_id"])
        if event.get("upstream_executed"):
            pass  # the answer already exists; refusing it now would not undo the call
        else:
            from .core import local_verdict
            event.update(local_verdict("P-CONTROL-FAIL-CLOSED", "Block", REFUSED))
    return {**event, "decision_id": None, "latency_ms": int((time.perf_counter() - laps.started) * 1000)}


async def _send(snap: dict, server_id: str, tool: str, arguments: dict, token: str, payload: dict) -> tuple[dict | None, str]:
    """Connect, check the live contract against the approved hashes, and call."""
    from . import baseline, core, output_contract, poisoning, registry, upstream
    from .contract import canonical_hash
    spec = registry.server(server_id) or {}
    row = next(t for t in snap["tools"] if t["server_id"] == server_id and t["name"] == tool)
    async with upstream.session(spec["endpoint"], principal=token, protocol=registry.pinned_protocol(server_id),
                                server_id=server_id, device_id=(payload.get("transport_claims") or {}).get("device_id")) as client:
        listed = await upstream.list_all_tools(client)
        observed = {t.name: upstream.tool_view(t) for t in listed}
        item = observed.get(tool)
        if not item:
            return None, "tool no longer offered"
        if (canonical_hash(item["description"]) != row["approved_description_hash"]
                or canonical_hash(item["input_schema"]) != row["approved_schema_hash"]
                or not output_contract.matches(row, item.get("output_schema"))):
            return None, "contract changed"
        reviewed = spec.get("poisoning_review") or {}
        if not registry.review_matches(reviewed.get(tool), item) and poisoning.findings(item):
            return None, "tool metadata unsafe"
        info = getattr(client, "server_info", None)
        if baseline.version_change(spec, row.get("approved_server_version"), (info.version if info else "") or "unknown"):
            return None, "server version changed"
        if not Draft202012Validator(item["input_schema"]).is_valid(arguments):
            return None, "arguments outside the live schema"
        result = await client.call_tool(tool, arguments)
        out = {"content": upstream.content_items(result), "is_error": bool(result.is_error)}
        if result.structured_content is not None:
            out["structured"] = result.structured_content
        schema = item.get("output_schema") if row.get("approved_output_schema_hash") else None
        protocol = str(getattr(client, "protocol_version", "")) or None
    return await asyncio.to_thread(core._guarded_result, out, protocol, schema), ""


# ── PC execution ────────────────────────────────────────────────────────────
# The fields local_jobs.claim hands a runner and validate_job answers, kept here while the database is down.
_local_jobs: dict[str, dict] = {}
_local_wake: dict[str, asyncio.Event] = {}


def runs_on_pc(server_id: str) -> bool:
    from . import registry
    return str((registry.server(server_id) or {}).get("endpoint") or "").startswith("local:")


def local_grant(snap: dict, device_id: str | None, server_id: str, now: datetime | None = None) -> dict | None:
    """The approval this PC held for the server's current manifest at the snapshot, still in force."""
    from . import registry
    now = now or datetime.now(UTC)
    digest = ((registry.server(server_id) or {}).get("local") or {}).get("manifest_sha256")
    device = next((d for d in snap.get("devices") or [] if d["endpoint_id"] == device_id), None)
    if not digest or not device or not device.get("runs_local"):
        return None
    return next((g for g in snap.get("local_grants") or [] if g["device_id"] == device_id and g["server_id"] == server_id
                 and g["manifest_sha256"] == digest and g["lifecycle"] == "OPERATING"
                 and datetime.fromisoformat(g["expires_at"]) > now), None)


def local_waiting(device_id: str) -> bool:
    return any(j["device_id"] == device_id and j["state"] == "queued" for j in _local_jobs.values())


def local_job(job_id: str) -> dict | None:
    return _local_jobs.get(str(job_id))


def _wake(device_id: str) -> None:
    _local_wake.setdefault(device_id, asyncio.Event()).set()


def _view(job: dict) -> dict:
    return {key: (value.isoformat() if isinstance(value, datetime) else value)
            for key, value in job.items() if not key.startswith("_")}


async def local_exchange(device_id: str, local: dict, method: str, params: dict, timeout: float) -> dict:
    """local_jobs.exchange for a call allowed on this path: queue it for the caller's own PC and wait for the answer."""
    from . import local_jobs
    local_jobs.validate_params(params)
    snap = (active.get() or {}).get("snapshot") or {}
    server = local["manifest"]["server_id"]
    now = datetime.now(UTC)
    grant = local_grant(snap, device_id, server, now)
    device = next((d for d in snap.get("devices") or [] if d["endpoint_id"] == device_id), None)
    transport = local_jobs.transport_context.get()
    if method != "tools/call" or not grant or not device or transport.get("_principal") != device["owner_token"]:
        raise local_jobs.NotStarted("데이터베이스에 연결되지 않아 이 엔드포인트의 로컬 실행 승인을 확인할 수 없습니다.")
    local_jobs.approval_window(local["manifest"])
    if sum(1 for j in _local_jobs.values() if j["device_id"] == device_id and j["state"] == "queued") >= local_jobs.QUEUE_LIMIT:
        raise local_jobs.NotStarted("로컬 실행 대기열 또는 생성률 상한입니다.", "P-RATE-003")
    run = min(timeout, local_jobs.RUN_SECONDS)
    wait = run + min(local_jobs.PREPARE_SECONDS, max(0, timeout - run))
    job = {"id": str(uuid.uuid4()), "device_id": device_id, "user_token": device["owner_token"], "server_id": server,
           "manifest_sha256": local["manifest_sha256"], "manifest": local["manifest"], "signature": local["signature"],
           "method": method, "params": params, "created_at": now, "deadline": now + timedelta(seconds=wait),
           "policy_generation": grant["policy_generation"], "device_epoch": device["device_epoch"],
           "device_policy": device["controls"][0], "request_id": None, "token_jti": transport.get("jti"),
           "control_sha256": local_jobs.control_generation(server), "policy_version": snap.get("local_policy_version"),
           "run_seconds": run, "conversation_hash": None, "process_group": None, "state": "queued", "claimed_at": None,
           "started_at": None, "finished_at": None, "lease_until": None, "stop_requested": False,
           "account_uid": device.get("local_uid"), "database_outage": True}
    job["_done"] = asyncio.get_running_loop().create_future()
    job["_failure"] = False
    _local_jobs[job["id"]] = job
    _wake(device_id)
    try:
        await asyncio.wait_for(asyncio.shield(job["_done"]), wait)
    except TimeoutError:
        claimed = job["claimed_at"] is not None
        job.update(state="expired", stop_requested=True)
        if not claimed:
            raise local_jobs.NotStarted("엔드포인트가 로컬 실행 요청을 받지 않았습니다.") from None
        raise TimeoutError("로컬 실행 결과가 기한 안에 오지 않았습니다.") from None
    finally:
        asyncio.get_running_loop().call_later(local_jobs.RUN_SECONDS, _local_jobs.pop, job["id"], None)
    if job["state"] != "done":
        raise TimeoutError("수령 뒤 로컬 실행 결과를 확인하지 못했습니다.")
    if job["error"]:
        raise (local_jobs.LocalExecutionError if job["_failure"] else RuntimeError)(job["error"])
    return job["result"]


async def local_claim(device_id: str, wait: float, resume) -> dict | None:
    """local_jobs.claim: one job at a time per PC. A kept read process is not resumed while the database is down."""
    from . import local_jobs
    if resume:
        return None
    loop = asyncio.get_running_loop()
    end = loop.time() + wait
    while True:
        wake = _local_wake.setdefault(device_id, asyncio.Event())
        wake.clear()
        now = datetime.now(UTC)
        mine = sorted((j for j in _local_jobs.values() if j["device_id"] == device_id), key=lambda j: j["created_at"])
        busy = any(j["state"] == "claimed" and j["deadline"] > now for j in mine)
        job = None if busy else next((j for j in mine if j["state"] == "queued" and j["deadline"] > now), None)
        if job:
            job.update(state="claimed", claimed_at=now,
                       lease_until=min(job["deadline"], now + timedelta(seconds=local_jobs.CLAIM_SECONDS)))
            return _view(job)
        remaining = end - loop.time()
        if remaining <= 0:
            return None
        try:
            await asyncio.wait_for(wake.wait(), remaining)
        except TimeoutError:
            pass


def local_control(device_id: str, job_id: str, *, start: bool = False) -> dict:
    """local_jobs.validate_job for a job queued on this path."""
    from . import local_jobs, registry
    job = _local_jobs.get(str(job_id))
    if not job or job["device_id"] != device_id:
        raise local_jobs.NotStarted("이 엔드포인트의 요청이 아닙니다.")
    if job["stop_requested"]:
        raise local_jobs.NotStarted("중지 요청이 기록된 로컬 작업입니다.")
    now = datetime.now(UTC)
    snap, _ = usable(now)
    grant = local_grant(snap or {}, device_id, job["server_id"], now)
    if (not grant or grant["policy_generation"] != job["policy_generation"] or job["state"] != "claimed"
            or job["deadline"] <= now or job["lease_until"] <= now
            or local_jobs.control_generation(job["server_id"]) != job["control_sha256"]
            or ((registry.server(job["server_id"]) or {}).get("local") or {}).get("manifest_sha256") != job["manifest_sha256"]):
        raise local_jobs.NotStarted("정책·서명 세대·철회 상태가 바뀌었거나 실행 기한이 지났습니다.")
    if start:
        if job["started_at"] is not None:
            raise local_jobs.NotStarted("이미 실행을 시작한 요청입니다. 다시 실행하지 않습니다.")
        job["started_at"] = now
        job["deadline"] = min(job["deadline"], now + timedelta(seconds=min(local_jobs.RUN_SECONDS, job["run_seconds"])))
        job["lease_until"] = job["deadline"]
    elif job["started_at"] is None:
        job["lease_until"] = min(job["deadline"], now + timedelta(seconds=local_jobs.CLAIM_SECONDS))
    tools = [t for t in snap.get("tools") or [] if t["server_id"] == job["server_id"]]
    return {"policy_generation": grant["policy_generation"], "manifest_sha256": grant["manifest_sha256"],
            "signature_generation": grant["signature_generation"], "revoked": False, "lifecycle": grant["lifecycle"],
            "device_epoch": job["device_epoch"], "device_policy": job["device_policy"], "account_uid": job["account_uid"],
            "policy_version": job["policy_version"], "control_sha256": job["control_sha256"],
            "protocol_version": registry.pinned_protocol(job["server_id"]),
            "expires_at": grant["expires_at"], "deadline": job["deadline"].isoformat(),
            "contracts": {t["name"]: {"description_sha256": t["approved_description_hash"],
                                      "schema_sha256": t["approved_schema_hash"],
                                      "output_schema_sha256": t["approved_output_schema_hash"],
                                      "description_clean_sha256": local_jobs.clean_description_hash(t)} for t in tools}}


async def local_complete(device_id: str, job_id: str, result: dict | None, error: str | None, *, stopped: bool,
                         retained: bool, diagnostics: dict | None) -> bool:
    """local_jobs.complete for a job queued on this path."""
    from . import local_jobs
    job = _local_jobs.get(str(job_id))
    if not job or job["device_id"] != device_id or job["claimed_at"] is None or job["state"] == "done" or job["_done"].done():
        return False
    if (result is None) == (error is None):
        raise ValueError("결과와 오류 중 하나만 보냅니다.")
    if retained or not stopped:
        raise ValueError("컨테이너 정지 확인이 필요합니다.")
    if result is not None and len(json.dumps(result)) > local_jobs.MAX_RESULT_BODY:
        result, error = None, "로컬 실행 결과가 상한을 넘었습니다."
    if error is not None and diagnostics is not None:
        error = await local_jobs.failure_message(error, diagnostics)
        job["_failure"] = True
    now = datetime.now(UTC)
    ok = job["state"] == "claimed" and job["deadline"] > now and not job["stop_requested"]
    job.update(state="done" if ok else "expired", result=result, error=error and error[:500], finished_at=now)
    job["_done"].set_result(None)
    return True


def dispatch_allowed(principal: str, server_id: str, endpoint: str) -> bool:
    """upstream._dispatch_allowed from the snapshot, for a call on this path."""
    from . import registry
    state = active.get() or {}
    snap = state.get("snapshot") or {}
    spec = registry.server(server_id)
    who = person(snap, token=principal)
    return bool(spec and spec["endpoint"] == endpoint and who and who["status"] == "active"
                and any(t["server_id"] == server_id for t in snap.get("tools") or []))


# ── recovery ────────────────────────────────────────────────────────────────

async def replay() -> int:
    """Append the journaled rows to the ledger once the database answers; a row already there is skipped."""
    from .core import append_record
    path = journal_path()
    if not path.exists():
        return 0
    async with _journal_lock:
        items = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        finished = {item["record"]["request_id"] for item in items if item.get("kind", "final") == "final"}
        appended = 0
        for item in items:
            record = item["record"]
            if item.get("kind") == "intent" and record["request_id"] in finished:
                continue  # the call's own outcome is on the next line
            if await db.fetch_one("SELECT 1 FROM decisions WHERE request_id=%s AND decision=%s AND policy_id=%s AND reason=%s",
                                  (record["request_id"], record["decision"], record["policy_id"], record["reason"])):
                continue
            await append_record(record, item.get("timings"), datetime.fromisoformat(item["at"]))
            appended += 1
        path.unlink()
    return appended


async def probe() -> bool:
    try:
        await asyncio.wait_for(db.fetch_one("SELECT 1 AS up"), PROBE_SECONDS)
    except Exception:
        if not await db.reachable(PROBE_SECONDS):
            return False
        # The database answers but the pool is still backing off its reconnection: start it afresh.
        await db.reconnect()
        try:
            await asyncio.wait_for(db.fetch_one("SELECT 1 AS up"), PROBE_SECONDS)
        except Exception:
            return False
    _down["since"] = 0.0
    return True


async def maintain() -> None:
    """Keep the snapshot fresh, and on recovery append the journal and close the outage."""
    while True:
        if down():
            if not await probe():
                await asyncio.sleep(PROBE_SECONDS)
                continue
        try:
            keep(await capture())
            from . import mcp_sessions
            await mcp_sessions.save_unsaved()
            if journal_path().exists():
                started = outage_path().read_text(encoding="utf-8").strip() if outage_path().exists() else ""
                appended = await replay()
                logger.warning("database answered again; %d outage decisions appended to the ledger", appended)
                if appended:
                    from .alert_store import emit_alert
                    await emit_alert("database-degraded", "gateway", started or datetime.now(UTC).isoformat(),
                                     {"since": started, "appended": appended})
            outage_over()
        except Exception as exc:
            if not is_outage(exc):
                logger.exception("degraded snapshot not refreshed")
        for _ in range(SNAPSHOT_SECONDS // PROBE_SECONDS):
            if down():
                break
            await asyncio.sleep(PROBE_SECONDS)
