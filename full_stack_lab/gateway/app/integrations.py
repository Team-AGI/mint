"""Which control plane governs each integration, and what evidence says so.

The Gateway enforces only the calls that reach it. A vendor's native connector is
governed in the vendor's admin plane, a local plugin or stdio server by the endpoint,
and a shadow server by nobody until an endpoint closes its path. This module puts the
registry, harness reports, endpoint inventory and listeners side by side in one model
and says, per item, who manages it, whether that manager actually enforces it now, and
how it can be bypassed. It reads; it never changes a registration or a device.

class   gateway_mcp · gateway_backend_connector · vendor_native_connector ·
        local_plugin_or_stdio · shadow_or_unknown
state   gateway_enforced · endpoint_enforced · vendor_enforced · observed_only ·
        unknown_not_enrolled · bypass_possible

`endpoint_enforced` needs a Linux managed device whose last heartbeat (under 180 s) says
the AppArmor profiles, the UID nftables table and the protected harness files match.
A simple-mode device (the employee's own account, nothing confined) is `observed_only`
even when healthy: the Gateway still decides every call, the endpoint enforces nothing.
Any other account on that device, an old agent that did not report the others, Windows
or WSL is a bypass, not an enforcement. `vendor_enforced` needs an administrator's
recorded check of the vendor admin console; it is labelled as a manual record.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Header, HTTPException
from pydantic import Field
from psycopg.types.json import Jsonb

from . import classify, db, registry
from .agent_contract import StrictModel, authenticated_user
from .connectors import DEFAULT_KINDS, DEVICE_PREFIX, REVIEW_DAYS, registered_hosts, require_admin, state_of
from .endpoint_plane import HEARTBEAT_SECONDS, managed_checks, managed_mode, managed_platform

router = APIRouter()
PLATFORM_LABEL = {"wsl": "WSL", "windows": "Windows", "linux": "Linux", "macos": "macOS", "other": "이 플랫폼"}
STATES = ("gateway_enforced", "endpoint_enforced", "vendor_enforced", "observed_only", "unknown_not_enrolled", "bypass_possible")
CLASSES = ("gateway_mcp", "gateway_backend_connector", "vendor_native_connector", "local_plugin_or_stdio", "shadow_or_unknown")


def host_report(device: dict, now: datetime) -> dict | None:
    """The validated heartbeat report of other accounts, if it is current.

    Only the managed heartbeat writes it, but an older row or a hand-edited detail must
    not break the inventory or keep vouching after the agent stopped reporting."""
    host = (device.get("detail") or {}).get("host")
    if not isinstance(host, dict) or not isinstance(host.get("other_accounts", []), list):
        return None
    if any(not isinstance(a, dict) or not isinstance(a.get("name"), str) for a in host.get("other_accounts", [])):
        return None
    try:
        reported = datetime.fromisoformat(str(host.get("reported_at")))
    except ValueError:
        return None
    return host if (now - reported).total_seconds() < HEARTBEAT_SECONDS else None


def os_telemetry(device: dict, now: datetime) -> str:
    """Whether the kernel-event channel is being collected right now. Without it a zero
    count of denials means nothing, so the count is shown only while this is `fresh`."""
    status = ((device.get("detail") or {}).get("observation") or {}).get("os") or {}
    if not device.get("device_epoch") or not isinstance(status, dict):
        return "unknown"
    if status.get("state") != "success":
        return "failed" if status.get("state") in {"failed", "unauthorized"} else "unknown"
    try:
        age = (now - datetime.fromisoformat(str(status.get("reported_at")).replace("Z", "+00:00"))).total_seconds()
    except ValueError:
        return "unknown"
    return "fresh" if 0 <= age <= HEARTBEAT_SECONDS else "stale"


def platform_of(device: dict, host: dict | None = None) -> str:
    host = host or {}
    text = f"{device.get('platform') or ''} {host.get('kernel') or ''}".lower()
    if host.get("wsl") or "microsoft" in text or "wsl" in text:
        return "wsl"
    if "windows" in text or text.startswith("win"):
        return "windows"
    if "darwin" in text or "macos" in text or managed_platform(device) == "macos":
        return "macos"
    return "linux" if "linux" in text else "other"


# Local accounts a harness creates for its own sandbox (Codex on Windows), not people who could use MCP around the kit.
HARNESS_SANDBOX_ACCOUNTS = {"CodexSandboxOffline", "CodexSandboxOnline"}


def device_state(device: dict, now: datetime) -> dict:
    """The managed account's path, and every other path the same device leaves open."""
    host = host_report(device, now)
    platform = platform_of(device, host)
    checks = device.get("enforcement_checks") or {}
    age = (now - device["heartbeat_at"]).total_seconds() if device.get("heartbeat_at") else None
    bypass, unmanaged = [], []
    for account in (host or {}).get("other_accounts") or []:
        if account.get("name") in HARNESS_SANDBOX_ACCOUNTS:
            continue  # the managed user's own Codex runs its sandboxed commands as these; not another person's path
        groups = [str(g) for g in account.get("privileged_groups") or []]
        unmanaged.append({"name": account["name"], "uid": account.get("uid"), "privileged_groups": groups, "scope": "out_of_scope"})
        bypass.append(f"{account['name']}({','.join(groups)}) 통제 범위 밖" if groups else f"{account['name']} 통제 범위 밖")
    if device.get("device_epoch") and host is None:
        bypass.append("같은 엔드포인트의 다른 계정 보고 없음")
    # A Windows device under the managed installer is enforced like Linux; WSL and unmanaged Windows are not.
    managed_windows = platform == "windows" and device.get("device_epoch") and managed_platform(device) == "windows"
    managed_macos = platform == "macos" and device.get("device_epoch") and managed_platform(device) == "macos"
    if platform in {"windows", "wsl"} and not managed_windows:
        bypass.append(f"{PLATFORM_LABEL[platform]} 엔드포인트 통제 미지원")
    if device.get("status") != "active":
        bypass, unmanaged = [], []  # a revoked device is no path at all; it is listed only as history
    managed = device.get("managed_state")
    simple = bool(device.get("device_epoch")) and managed_mode(device) == "simple"
    if device.get("status") != "active":
        state, evidence = "unknown_not_enrolled", "등록 해제됨"
    elif simple:
        fresh = managed == "active" and age is not None and age < HEARTBEAT_SECONDS
        state = "observed_only"
        evidence = ("간편 모드 · 게이트웨이 판정 적용" if fresh else
                    "간편 모드 · 활성화 대기" if managed == "pending" else
                    "간편 모드 · 격리" if managed == "quarantined" else "간편 모드 · 점검 보고 만료")
    elif platform != "linux" and not managed_windows and not managed_macos:
        state, evidence = "observed_only", f"{PLATFORM_LABEL[platform]} 엔드포인트 통제 미지원"
    elif (managed == "active" and age is not None and age < HEARTBEAT_SECONDS
          and set(checks) == managed_checks(device) and all(v is True for v in checks.values())):
        state, evidence = "endpoint_enforced", f"엔드포인트 점검 정상 · {int(age)}초 전"
    elif managed in {"active", "quarantined"}:
        state = "bypass_possible"
        evidence = "격리 · 엔드포인트 점검 불일치" if managed == "quarantined" else "엔드포인트 점검 보고 만료"
    elif managed == "pending":
        state, evidence = "observed_only", "활성화 대기"
    else:
        state, evidence = "observed_only", "보고만 있음"
    return {"endpoint_id": device["endpoint_id"], "hostname": device.get("hostname"), "owner": device.get("owner_token"),
            "platform": platform, "account": device.get("local_username"), "uid": device.get("local_uid"),
            "account_state": state, "mode": managed_mode(device) if device.get("device_epoch") else None,
            # Simple mode claims no endpoint control to lose; its other paths are listed, not re-labelled.
            "state": "bypass_possible" if bypass and state != "unknown_not_enrolled" and not simple else state,
            "evidence": evidence, "bypass": bypass, "verified_at": device.get("heartbeat_at") or device.get("last_seen_at"),
            # What the state rests on: the kernel heartbeat for a confined account, else the agent's own report.
            "evidence_kind": ("kernel" if state == "endpoint_enforced" else "none" if state == "unknown_not_enrolled" else "report"),
            "evidence_at": device.get("heartbeat_at") or device.get("last_seen_at"), "checks": checks,
            "kernel_denials_24h": int(device.get("kernel_denials") or 0),
            "kernel_denials_state": os_telemetry(device, now), "unmanaged_accounts": unmanaged}


def item_evidence(state: str, device: dict | None, seen: Any) -> dict:
    if device and device.get("account_state") == "endpoint_enforced" and state in {"endpoint_enforced", "bypass_possible"}:
        return {"evidence_kind": "kernel", "evidence_at": device.get("verified_at")}
    return {"evidence_kind": "report", "evidence_at": seen}


def endpoint_item_state(device: dict | None, approved: bool) -> tuple[str, str, list[str]]:
    """An item found on a device is enforced only as far as that device is."""
    if device is None:
        return ("observed_only" if approved else "bypass_possible"), "엔드포인트 인증 없는 자체 보고", ["관리형 엔드포인트 없음"]
    if device["state"] == "endpoint_enforced":
        return "endpoint_enforced", device["evidence"], []
    if device["account_state"] == "endpoint_enforced":
        return "bypass_possible", f"관리 계정은 엔드포인트에서 차단 · {device['evidence']}", device["bypass"]
    return ("observed_only" if approved else "bypass_possible"), device["evidence"], device["bypass"] or [device["evidence"]]


def harness_item_state(device: dict | None, approved: bool, active: bool, status: str) -> tuple[str, str, list[str]]:
    """A harness-reported item. Under the device credential (`device` is the reporting device) it is enforced as far
    as that device is; the kit reports with a Console token from whichever OS account ran it, so it has no device
    and is never enforcement evidence. An item the harness reports as off is not the same as one that vanished."""
    state, evidence, bypass = endpoint_item_state(device, approved)
    if active:
        return state, evidence, bypass
    if status == "absent":
        return "observed_only", "마지막 보고에서 사라짐", bypass
    if device is None:
        return "observed_only", "하네스에서 비활성 보고", bypass
    return state, f"하네스에서 비활성 · {evidence}", bypass


def holder_gap(person: dict | None, has_device: bool) -> str:
    """Why a person who may use a server is not confined to the gateway on their PC, in the person's actual terms."""
    if person and person.get("ai_gateway_only"):
        return "키트 없이 게이트웨이만 사용 · PC의 직접 연결은 막지 않음"
    if has_device:
        return "간편 모드 엔드포인트 · PC의 직접 연결은 막지 않음"
    if person and person.get("role") == "admin":
        return "관리자 계정 · 관리형 엔드포인트 대상 아님"
    return "관리형 엔드포인트 미등록"


async def snapshot() -> dict:
    now = datetime.now(UTC)
    raw_devices = await db.fetch_all(
        """SELECT a.*, (SELECT count(*) FROM endpoint_os_events e WHERE e.endpoint_id=a.endpoint_id
                            AND e.observed_at > now() - interval '24 hours') AS kernel_denials
             FROM endpoint_agents a WHERE a.agent_version<>'unregistered' OR a.device_epoch IS NOT NULL""")
    devices = {d["endpoint_id"]: device_state(d, now) for d in raw_devices}
    people = await db.fetch_all("""SELECT token, user_id, display_name, role, status, managed_required, ai_gateway_only
                                     FROM principals WHERE status='active'""")
    name_of = {p["token"]: p["display_name"] or p["user_id"] or p["token"] for p in people}
    person_of = {p["token"]: p for p in people}
    # The managed account is confined even when its device has other open accounts; those
    # accounts are listed as their own bypass reasons, not as "no managed device".
    enforced_owners = {d["owner"] for d in devices.values() if d["account_state"] == "endpoint_enforced"}
    owners_with_device = {d["owner"] for d in devices.values() if d["state"] != "unknown_not_enrolled"}
    for person in people:
        if person["managed_required"] and person["token"] not in owners_with_device:
            devices[f"unenrolled:{person['token']}"] = {
                "endpoint_id": None, "owner": person["token"], "platform": None, "state": "unknown_not_enrolled",
                "account_state": "unknown_not_enrolled", "evidence": "관리형 엔드포인트 없음", "bypass": [], "verified_at": None,
                "evidence_kind": "none", "evidence_at": None, "checks": {}}
    items: list[dict] = []

    # Gateway routes: enforced for what reaches them; open wherever a holder is unmanaged.
    traversal = {r["server_id"]: r for r in await db.fetch_all(
        """SELECT server_id, max(created_at) FILTER (WHERE upstream_executed) AS executed_at,
                  max(id) FILTER (WHERE upstream_executed) AS executed_id,
                  max(created_at) AS last_at, count(*) FILTER (WHERE created_at > now() - interval '7 days') AS calls_7d
             FROM decisions WHERE created_at > now() - interval '30 days'
              AND COALESCE(client->>'event_kind','tools/call')='tools/call' GROUP BY server_id""")}
    # Only servers the registry still holds; a row left behind by a removed catalog entry is history, not an integration.
    for server in await db.fetch_all("SELECT id, endpoint, status, lifecycle, display_name FROM mcp_servers"
                                     " WHERE id = ANY(%s::text[]) ORDER BY id", (sorted(registry.servers()),)):
        spec = registry.server(server["id"]) or {}
        provider = classify.url_destination(server["endpoint"]).external
        allowed = registry.allowed_principals(server["id"])
        holders = sorted({p["token"] for p in people} if allowed is None or registry.ALL_PRINCIPALS in allowed else allowed)
        operating = server["status"] == "READY" and server["lifecycle"] == "OPERATING"
        # A server the Gateway refuses has no holders; direct use of the SaaS is `residual`.
        bypass = [f"{name_of.get(p, p)}: {holder_gap(person_of.get(p), p in owners_with_device)}"
                  for p in holders if p not in enforced_owners] if operating else []
        bypass += sorted({f"{name_of.get(d['owner'], d['owner'])}@{d['hostname']}: {b}" for d in devices.values()
                          if operating and d["owner"] in holders for b in d["bypass"]})
        seen = traversal.get(server["id"]) or {}
        items.append({
            "class": "gateway_backend_connector" if provider else "gateway_mcp",
            "key": f"gateway:{server['id']}", "name": server["display_name"] or server["id"], "target": server["endpoint"],
            "harness": None, "owner": ", ".join(name_of.get(p, p) for p in holders) or "—", "device": None,
            "discovered_from": "서버 등록", "discovered_at": spec.get("registered_at"),
            "source": spec.get("source_url") or (f"도입 신청 {spec['intake_id']}" if spec.get("intake_id") else "검토 카탈로그"),
            "managed_by": "gateway", "enforced": True,
            "state": "bypass_possible" if operating and bypass else "gateway_enforced",
            "evidence": (f"게이트웨이 실행 기록 · 7일 {seen['calls_7d']}건"
                         if seen.get("executed_at") else "게이트웨이 실행 기록 없음") + ("" if operating else " · 호출 차단 상태"),
            "approval": {"state": "approved" if operating else (server["lifecycle"] if server["lifecycle"] != "OPERATING" else server["status"]).lower(),
                         "expires_at": spec.get("valid_until")},
            "bypass": bypass, "last_verified_at": seen.get("last_at"),
            "evidence_kind": "ledger" if seen.get("last_at") else "none",
            "evidence_at": seen.get("executed_at") or seen.get("last_at"), "evidence_ref": seen.get("executed_id"),
            # Outside any device: the same SaaS account used from another machine.
            "residual": ["다른 기기·웹에서의 SaaS 접근은 벤더 정책 소관"] if provider else []})

    # Harness reports (from the kit, or from a managed device): vendor connectors/apps/features and local plugins.
    decided = {d["item_key"]: d for d in await db.fetch_all("SELECT * FROM harness_decisions")}
    vendor_records = {v["item_key"]: v["record"] for v in await db.fetch_all("SELECT * FROM harness_vendor_controls")}
    harness_rows = await db.fetch_all(
            """SELECT item_key, harness, kind, name, target, principal, workstation, status, active, first_seen, last_seen
                 FROM harness_items ORDER BY last_seen DESC LIMIT 2000""")
    kinds_by_key: dict[str, set] = {}
    for row in harness_rows:
        kinds_by_key.setdefault(row["item_key"], set()).add(row["kind"])
    registered = registered_hosts()  # POL-E-06: same rule as connectors.groups
    for row in harness_rows:
        # 하네스 기본 기능(이미지 생성·웹 검색 등)은 MCP 연동이 아니다. 켬/끔은 하네스 설정에서 다룬다.
        if row["kind"] == "feature":
            continue
        decision = decided.get(row["item_key"]) or {}
        # Same rule as connectors.groups: a key mixed with plugins is reviewed, not allowed by default.
        approval = state_of(decision.get("decision"), kinds_by_key[row["item_key"]] <= DEFAULT_KINDS, row["first_seen"], now)
        if row["item_key"].partition(":host:")[2] in registered:
            approval = "denied"
        local = row["kind"] in {"plugin", "server"} and not row["target"].startswith(("http://", "https://"))
        vendor = vendor_records.get(row["item_key"]) or {}
        bound = row["workstation"].startswith(DEVICE_PREFIX)
        device_id = row["workstation"][len(DEVICE_PREFIX):] if bound else None
        state, evidence, bypass = harness_item_state(devices.get(device_id), approval in ("approved", "default"), row["active"], row["status"])
        if row["kind"] in {"connector", "app"} and vendor.get("console_state") == "blocked" and vendor.get("verified_at"):
            # A manual record ages like a review: past REVIEW_DAYS it no longer vouches.
            checked = datetime.fromisoformat(vendor["verified_at"])
            if REVIEW_DAYS and (now - checked).days < REVIEW_DAYS:
                state, evidence = "vendor_enforced", "벤더 콘솔 차단 · 수동 확인"
            else:
                evidence = "벤더 콘솔 수동 확인 만료"
        items.append({
            "class": "local_plugin_or_stdio" if local else "vendor_native_connector",
            "key": f"{row['item_key']}|{row['principal']}|{row['workstation']}", "item_key": row["item_key"],
            "name": row["name"], "target": row["target"], "harness": row["harness"],
            "owner": row["principal"], "device": device_id or row["workstation"],
            "discovered_from": "엔드포인트 보고" if bound else "PC 보고", "discovered_at": row["first_seen"], "source": row["kind"],
            "managed_by": "endpoint" if local or state == "endpoint_enforced" else "vendor", "enforced": state in {"endpoint_enforced", "vendor_enforced"},
            "state": state, "evidence": evidence,
            "approval": {"state": approval, "expires_at": None, "decided_by": decision.get("decided_by"),
                         "review_days": REVIEW_DAYS},
            "vendor_control": vendor or None, "bypass": bypass, "last_verified_at": row["last_seen"],
            **({"evidence_kind": "manual", "evidence_at": vendor.get("verified_at")} if state == "vendor_enforced"
               else {"evidence_kind": "report", "evidence_at": row["last_seen"]})})

    # Device-bound inventory: configs and listeners the endpoint agent reported.
    for row in await db.fetch_all(
            """SELECT 'config' AS source, endpoint_id, config_path AS location, server_label AS name, transport,
                      endpoint_ref AS target, classification, registry_match, reported_at AS seen
                 FROM endpoint_inventory WHERE classification <> 'registered'
               UNION ALL
               SELECT 'listener', endpoint_id, source || ' ' || address || COALESCE(':' || port, ''),
                      COALESCE(server_name, process_name, address), source, COALESCE(command_line, ''), classification,
                      registry_match, observed_at
                 FROM endpoint_listeners WHERE classification <> 'registered'"""):
        device = devices.get(row["endpoint_id"])
        state, evidence, bypass = endpoint_item_state(device, False)
        stdio = row["transport"] in {"stdio", "stdio-process"}
        items.append({
            "class": "local_plugin_or_stdio" if stdio and row["classification"] == "retired-residue" else "shadow_or_unknown",
            "key": f"{row['source']}:{row['endpoint_id']}:{row['location']}:{row['name']}", "name": row["name"],
            # 같은 미등록 서버는 엔드포인트·지문이 달라도 한 항목으로 묶는다.
            "item_key": f"shadow:{row['source']}:{row['name']}",
            "target": row["target"], "harness": None, "owner": (device or {}).get("owner"), "device": row["endpoint_id"],
            "discovered_from": f"엔드포인트 {'설정' if row['source'] == 'config' else '리스너'} {row['location']}",
            "discovered_at": row["seen"], "source": row["classification"],
            "managed_by": "endpoint" if state == "endpoint_enforced" else "none", "enforced": state == "endpoint_enforced",
            "state": state, "evidence": evidence,
            "approval": {"state": "unapproved", "expires_at": None}, "bypass": bypass, "last_verified_at": row["seen"],
            **item_evidence(state, device, row["seen"])})

    summary = {"states": {s: sum(i["state"] == s for i in items) for s in STATES},
               "classes": {c: sum(i["class"] == c for i in items) for c in CLASSES},
               "devices": {s: sum(d["state"] == s for d in devices.values()) for s in STATES}}
    return {"generated_at": now.isoformat(), "items": items, "devices": list(devices.values()), "summary": summary}


class VendorControl(StrictModel):
    key: str = Field(min_length=3, max_length=300)
    console_state: Literal["allowed", "limited", "blocked", "unknown"]
    allowed_actions: list[str] = Field(default_factory=list, max_length=30)
    oauth_scopes: list[str] = Field(default_factory=list, max_length=30)
    role_access: str = Field(default="", max_length=200)
    evidence_url: str = Field(default="", max_length=500)
    note: str = Field(default="", max_length=500)


@router.get("/api/integrations")
async def list_integrations(authorization: str | None = Header(default=None)) -> Any:
    require_admin(await authenticated_user(authorization))
    return await snapshot()


@router.put("/api/integrations/vendor-control")
async def record_vendor_control(request: VendorControl, authorization: str | None = Header(default=None)) -> dict:
    """An administrator's record of what the vendor admin console shows. Not fetched from the vendor."""
    user = await authenticated_user(authorization)
    require_admin(user)
    if not await db.fetch_one("SELECT 1 FROM harness_items WHERE item_key=%s LIMIT 1", (request.key,)):
        raise HTTPException(404, "보고된 적 없는 항목입니다.")
    record = {**request.model_dump(exclude={"key"}), "verified_by": user["principal"],
              "verified_at": datetime.now(UTC).isoformat(timespec="seconds"), "source": "manual-admin-console-check"}
    await db.execute(
        """INSERT INTO harness_vendor_controls(item_key, record) VALUES (%s, %s)
           ON CONFLICT (item_key) DO UPDATE SET record=EXCLUDED.record, recorded_at=now()""",
        (request.key, Jsonb(record)))
    return {"key": request.key, "vendor_control": record}


if __name__ == "__main__":
    from datetime import timedelta
    now = datetime.now(UTC)
    fresh = now.isoformat(timespec="seconds")
    from .endpoint_plane import MANAGED_CHECKS, MANAGED_CHECKS_BY_PLATFORM
    checks = {key: True for key in MANAGED_CHECKS}
    base = {"endpoint_id": "d1", "status": "active", "managed_state": "active", "platform": "Linux 7.0", "device_epoch": "e",
            "heartbeat_at": now, "enforcement_checks": checks, "owner_token": "user", "local_username": "managed"}
    # managed_heartbeat persists this marker when user_command_helpers is reported.
    host = lambda accounts, **extra: {"command_settings_checked": True,
                                    "host": {"kernel": "7.0", "wsl": False, "other_accounts": accounts, "reported_at": fresh, **extra}}
    clean = device_state({**base, "detail": host([])}, now)
    assert clean["state"] == "endpoint_enforced", clean
    legacy_checks = {key: value for key, value in checks.items() if key != "user_command_helpers"}
    legacy = {**base, "enforcement_checks": legacy_checks, "detail": {"host": host([])["host"]}}
    assert device_state(legacy, now)["state"] == "endpoint_enforced"
    assert device_state({**legacy, "detail": host([])}, now)["state"] == "bypass_possible"  # a scanned device cannot downgrade
    shared = device_state({**base, "detail": host([{"name": "lab-admin", "uid": 1000, "privileged_groups": ["sudo", "docker"]}])}, now)
    assert shared["account_state"] == "endpoint_enforced" and shared["state"] == "bypass_possible", shared
    assert shared["unmanaged_accounts"] == [{"name": "lab-admin", "uid": 1000, "privileged_groups": ["sudo", "docker"], "scope": "out_of_scope"}], shared
    assert all("통제 범위 밖" in label for label in shared["bypass"]), shared
    assert clean["unmanaged_accounts"] == [] and clean["kernel_denials_state"] == "unknown", clean
    observed = {**base, "detail": {**host([]), "observation": {"os": {"state": "success", "reported_at": fresh}}}}
    assert device_state(observed, now)["kernel_denials_state"] == "fresh"
    old = {**base, "detail": {"observation": {"os": {"state": "success", "reported_at": (now - timedelta(seconds=HEARTBEAT_SECONDS + 5)).isoformat()}}}}
    assert device_state(old, now)["kernel_denials_state"] == "stale"
    assert device_state({**base, "detail": {"observation": {"os": {"state": "failed"}}}}, now)["kernel_denials_state"] == "failed"
    assert device_state({**base, "detail": {}}, now)["state"] == "bypass_possible"  # old agent: other accounts unknown
    stale = {"host": {**host([])["host"], "reported_at": (now - timedelta(seconds=HEARTBEAT_SECONDS)).isoformat()}}
    assert device_state({**base, "detail": stale}, now)["state"] == "bypass_possible"  # an old empty report vouches for nothing
    assert device_state({**base, "detail": {"host": "x"}}, now)["state"] == "bypass_possible"  # malformed detail never crashes
    assert device_state({**base, "detail": {"host": {"other_accounts": [1], "reported_at": fresh}}}, now)["state"] == "bypass_possible"
    wsl = device_state({**base, "platform": "Linux 6.6-microsoft-standard-WSL2", "detail": host([])}, now)
    assert wsl["account_state"] == "observed_only" and wsl["state"] == "bypass_possible", wsl
    assert device_state({**base, "heartbeat_at": now - timedelta(seconds=HEARTBEAT_SECONDS), "detail": host([])}, now)["account_state"] == "bypass_possible"
    assert device_state({**base, "heartbeat_at": now - timedelta(seconds=HEARTBEAT_SECONDS - 1), "detail": host([])}, now)["account_state"] == "endpoint_enforced"
    assert device_state({**base, "enforcement_checks": {**checks, "nftables_active": False}, "detail": host([])}, now)["account_state"] == "bypass_possible"
    assert device_state({**base, "managed_state": "pending", "detail": host([])}, now)["state"] == "observed_only"
    win = {**base, "platform": "Windows 11", "enforcement_checks": {key: True for key in MANAGED_CHECKS_BY_PLATFORM["windows"]}}
    managed_win = device_state({**win, "detail": {"local_sid": "S-1-5-21-1-2-3-1001", **host([])}}, now)
    assert managed_win["state"] == "endpoint_enforced", managed_win
    assert device_state({**win, "detail": host([])}, now)["account_state"] == "observed_only"  # observed only, no managed install
    revoked = device_state({**base, "status": "revoked", "detail": {}}, now)
    assert revoked["state"] == "unknown_not_enrolled" and revoked["bypass"] == [], revoked
    assert endpoint_item_state(None, True)[0] == "observed_only" and endpoint_item_state(None, False)[0] == "bypass_possible"
    assert endpoint_item_state(clean, False)[0] == "endpoint_enforced"
    assert endpoint_item_state(shared, False)[0] == "bypass_possible"
    # Simple mode: healthy is still observed only, labelled as the Gateway's decision, never endpoint control.
    simple = {**win, "enforcement_checks": {"protected_configs": True},
              "detail": {"local_sid": "S-1-5-21-1-2-3-1001", "mode": "simple", **host([{"name": "other", "uid": 1002}])}}
    healthy = device_state(simple, now)
    assert healthy["state"] == healthy["account_state"] == "observed_only" and healthy["mode"] == "simple", healthy
    assert healthy["evidence"] == "간편 모드 · 게이트웨이 판정 적용" and healthy["bypass"], healthy
    assert device_state({**simple, "managed_state": "pending"}, now)["evidence"] == "간편 모드 · 활성화 대기"
    print("integrations self-check OK")
