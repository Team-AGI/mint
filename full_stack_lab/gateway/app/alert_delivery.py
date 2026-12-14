"""POL-O-18: deliver alerts to the designated contact by webhook, retry, and escalate to the upper contact.

An alert reaches the primary contact first. If that delivery has not succeeded, or has succeeded but nobody
acknowledged the alert in the console within the escalation window, the same alert goes to the secondary contact.
Argument values and document contents never enter a message: the text is built from a fixed set of evidence keys.
"""
from __future__ import annotations

import asyncio
import http.client
import json
import logging
import os
import re
import ssl
from urllib.parse import urlsplit

from . import db, review

LOG = logging.getLogger(__name__)
ESCALATE_SECONDS = int(os.getenv("ALERT_ESCALATE_SECONDS", "900"))
MAX_ATTEMPTS = int(os.getenv("ALERT_MAX_ATTEMPTS", "6"))
TIERS = {"primary": "1차 담당자", "secondary": "상위 연락처"}
SEVERITY = {"critical": "치명", "high": "높음", "medium": "보통", "low": "낮음"}
# kind -> (name, severity, procedure, console path template)
KINDS = {
    "new-tool": ("새 도구 발견", "high",
                 "콘솔 → 서버 → 해당 서버 → 도구·범위에서 새 도구를 검토하십시오. 의심되면 「긴급 중지」를 누르십시오.", "#/servers/{server_id}"),
    "unapproved-connection": ("미승인 연결", "high",
                              "콘솔 → 호출·감사 → 경보에서 대상 서버와 사용자를 확인하고, 필요하면 서버 상세에서 「긴급 중지」를 누르십시오.", "#/activity?t=alerts"),
    "call-burst": ("호출 급증", "high",
                   "콘솔 → 서버 → 해당 서버 → 호출 추이에서 급증 원인을 조사하십시오. 의도하지 않은 호출이면 「긴급 중지」를 누르십시오.", "#/servers/{server_id}"),
    "unapproved-endpoint-mcp": ("미등록 MCP 사용", "high",
                                "콘솔 → 엔드포인트 → 미등록 MCP에서 항목을 확인하고, 사용 대상이 아니면 해당 PC 사용자에게 설정 제거를 요청하십시오.", "#/endpoints?t=shadow"),
    "endpoint-quarantined": ("엔드포인트 격리", "high",
                             "콘솔 → 엔드포인트 → 기기에서 격리 사유를 확인하고, 원인을 해소한 뒤 복구하십시오.", "#/endpoints?t=devices"),
    "endpoint-registration": ("장치 등록 요청", "medium", "자산 목록과 소유자를 대조한 뒤 활성화하세요.", "#/endpoints?t=devices"),
    "endpoint-registration-conflict": ("장치 등록 충돌", "high", "기존 장치는 유지했습니다. 자산과 소유자를 확인하세요.", "#/endpoints?t=devices"),
    "endpoint-replaced": ("장치 교체", "medium", "기존 장치 인증과 교체 이력을 확인하세요.", "#/endpoints?t=devices"),
    "endpoint-report-lost": ("엔드포인트 보고 중단", "high",
                             "콘솔 → 엔드포인트 → 기기에서 마지막 보고 시각을 확인하고 해당 PC의 사용자에게 설치 키트 서비스가 실행 중인지 확인을 요청하십시오. "
                             "PC가 정상 보고를 다시 시작하거나 등록이 해제되면 경보가 해소됩니다. "
                             "이 경보는 서비스 중지 후 3분부터 접근 토큰이 만료될 때까지 시도된 요청만 포착하며, PC가 꺼져 있거나 요청이 없으면 발생하지 않습니다.",
                             "#/endpoints?t=devices"),
    "incident-deadline": ("사고 보고 기한 임박", "high",
                          "콘솔 → 호출·감사 → 사고 보고에서 기한과 필요한 증빙을 확인하십시오.", "#/activity?t=incidents"),
    "database-degraded": ("데이터베이스 장애 중 처리", "high",
                          "데이터베이스에 연결되지 않던 동안 승인 사본으로 처리한 호출을 감사 원장에 이어 썼습니다. 콘솔 → 호출·감사에서 "
                          "정책 P-CONTROL-DEGRADED-002와 차단 기록을 확인하고 데이터베이스 장애 원인을 점검하십시오.", "#/activity?policy=P-CONTROL-DEGRADED-002&policy_exact=1"),
    "policy-engine-degraded": ("정책 엔진 저하 판정", "high",
                               "정책 엔진에 연결되지 않아 승인된 읽기 호출만 저하 판정으로 실행하고 있습니다. 콘솔 → 설정 → 시스템 상태에서 정책 엔진을 확인하고 복구하십시오. "
                               "정책 엔진이 다시 응답하면 경보가 해소되고, 저하 판정 시간이 지나면 모든 호출을 차단합니다.", "#/settings?s=status"),
    "policy-self-test-failed": ("정책 점검 실패", "high",
                                "콘솔 → 정책에서 정책 엔진 상태를 확인하고 배포 정책과 일치하는지 점검하십시오.", "#/policy"),
    "provisional-approval": ("선허용", "medium",
                             "콘솔 → 도입 심사에서 해당 신청을 열어 정식 승인하거나 회수하십시오. 정식 승인하지 않으면 기한이 지나 자동으로 닫힙니다.", "#/intake/{intake_id}"),
    "package-vulnerability": ("패키지 취약점", "high",
                              "콘솔 → 서버 → 공급망에서 영향 서버를 확인하고, 패치가 없으면 「긴급 중지」 또는 접근 제한으로 위험을 낮추십시오.", "#/servers?t=supply"),
    "policy-exception": ("시한부 예외 부여", "medium",
                         "콘솔 → 정책 → 예외에서 대상 직원·도구와 사유를 확인하고, 부당하면 「회수」를 누르십시오.", "#/policy?t=exceptions"),
}
DEFAULT_KIND = ("위험 경보", "medium", "콘솔 → 호출·감사 → 경보에서 내용을 확인하고 필요하면 서버를 「긴급 중지」하십시오.", "#/activity?t=alerts")


def _config_allowed(url: str) -> bool:
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        return False
    loopback = (os.getenv("ALERT_ALLOW_LOOPBACK_HTTP") == "1" and parts.scheme == "http"
                and parts.hostname in {"localhost", "127.0.0.1", "::1"})
    return bool((parts.scheme == "https" or loopback) and parts.hostname and not parts.username
                and not parts.password and not parts.fragment)


def mask(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}/…"


def kind_of(url: str) -> str:
    host = urlsplit(url).hostname or ""
    return "slack" if host == "hooks.slack.com" or host.endswith(".slack.com") else "webhook"


def payload(url: str, text: str, blocks: list | None = None) -> dict:
    return {"text": text, "blocks": blocks} if blocks and kind_of(url) == "slack" else {"text": text}


def send(url: str, text: str, blocks: list | None = None) -> int:
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=5, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        connection.request("POST", path, body=json.dumps(payload(url, text, blocks), ensure_ascii=False).encode(),
                           headers={"Content-Type": "application/json"})
        return connection.getresponse().status
    finally:
        connection.close()


async def recipients() -> dict:
    rows = {r["tier"]: r for r in await db.fetch_all("SELECT * FROM alert_recipients")}
    return {tier: ({"name": r["display_name"], "kind": kind_of(r["webhook_url"]), "url": mask(r["webhook_url"]), "updated_at": r["updated_at"],
                    "last_test_at": r["last_test_at"], "last_test_ok": r["last_test_ok"]} if (r := rows.get(tier)) else None)
            for tier in TIERS}


async def set_recipients(primary: dict, secondary: dict | None, actor: str) -> dict:
    existing = {r["tier"]: r for r in await db.fetch_all("SELECT tier,webhook_url FROM alert_recipients")}
    wanted = {"primary": primary, "secondary": secondary}
    rows = {}
    for tier, item in wanted.items():
        if item is None:
            continue
        url = (item.get("url") or "").strip() or (existing.get(tier) or {}).get("webhook_url", "")
        if not _config_allowed(url):
            raise ValueError("웹훅 주소는 HTTPS 주소여야 합니다.")
        rows[tier] = (item["name"].strip(), url)
    async with db.transaction() as connection:
        for tier, (name, url) in rows.items():
            await connection.execute(
                """INSERT INTO alert_recipients(tier,display_name,webhook_url,updated_by) VALUES (%s,%s,%s,%s)
                   ON CONFLICT (tier) DO UPDATE SET display_name=EXCLUDED.display_name,webhook_url=EXCLUDED.webhook_url,
                     updated_by=EXCLUDED.updated_by,updated_at=now(),last_test_at=NULL,last_test_ok=NULL""",
                (tier, name, url, actor))
        if secondary is None:
            await connection.execute("DELETE FROM alert_recipients WHERE tier='secondary'")
    return await recipients()


async def clear_recipients(actor: str) -> dict:
    """No recipient at all: pending deliveries stop and the console shows the unset state again."""
    async with db.transaction() as connection:
        await connection.execute("DELETE FROM alert_recipients")
        # Deliveries still waiting had nowhere left to go; delivered and failed ones stay as the record.
        await connection.execute("DELETE FROM alert_deliveries WHERE delivered_at IS NULL AND failed_at IS NULL")
    LOG.info("alert recipients removed by %s", actor)
    return await recipients()


# What a person can act on, instead of the resolver's or socket library's own class name.
SEND_ERRORS = {"gaierror": "웹훅 주소의 호스트를 찾을 수 없습니다. 주소를 확인하세요.",
               "TimeoutError": "웹훅 주소가 응답하지 않습니다(시간 초과).", "timeout": "웹훅 주소가 응답하지 않습니다(시간 초과).",
               "ConnectionRefusedError": "웹훅 주소가 연결을 거부했습니다.", "SSLCertVerificationError": "웹훅 주소의 인증서를 확인할 수 없습니다.",
               "SSLError": "웹훅 주소와 보안 연결을 맺지 못했습니다."}


def send_error(exc: Exception) -> str:
    return SEND_ERRORS.get(type(exc).__name__, "웹훅 주소로 보내지 못했습니다. 주소와 수신 서버 상태를 확인하세요.")


async def send_test(tier: str, actor: str) -> dict:
    row = await db.fetch_one("SELECT display_name,webhook_url FROM alert_recipients WHERE tier=%s", (tier,))
    if not row:
        raise LookupError("수신처가 설정되지 않았습니다.")
    text = f"[MINT 시험 경보] 경보 수신처 시험입니다. 조치가 필요한 경보가 아닙니다.\n수신처: {row['display_name']} ({TIERS[tier]})\n시험자: {actor}"
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]
    try:
        status = await asyncio.to_thread(send, row["webhook_url"], text, blocks)
        ok, error = 200 <= status < 300, None if 200 <= status < 300 else f"수신 서버가 HTTP {status}로 응답했습니다."
    except Exception as exc:
        ok, error = False, send_error(exc)
    await db.execute("UPDATE alert_recipients SET last_test_at=now(),last_test_ok=%s WHERE tier=%s", (ok, tier))
    return {"tier": tier, "ok": ok, "error": error}


def _clip(value, limit=120):
    return str(value)[:limit]


def _console_url(path: str) -> str:
    public = os.getenv("GATEWAY_PUBLIC_URL", os.getenv("IDP_ISSUER", "")).rstrip("/")
    return f"{public}/workspace{path}" if public else ""


def _facts(alert: dict) -> dict:
    e = alert.get("evidence") or {}
    title, default_severity, procedure, path = KINDS.get(alert["kind"], DEFAULT_KIND)
    severity = SEVERITY.get(e.get("severity") if e.get("severity") in SEVERITY else default_severity)
    server = alert.get("server_name") or e.get("label") or e.get("server_id") or e.get("hostname") or "확인 불가"
    tool = e.get("tool_name") or e.get("tool") or ", ".join(map(str, (e.get("added") or [])[:10])) or e.get("package")
    detail = [e.get("package") and f"{e['package']} {e.get('version') or ''}".strip(), e.get("vuln_id"),
              e.get("channel"), e.get("place"), *(f"{f} 변경" for f in (e.get("files") or [])[:5]),
              e.get("policy_id")]
    policy = e.get("policy_id")
    return {"title": title, "severity": severity, "procedure": procedure,
            "where": _clip(server) + (f" · {_clip(tool)}" if tool else ""),
            "reason": " · ".join(_clip(x) for x in detail if x) or title,
            "policy": policy if isinstance(policy, str) and re.fullmatch(r"[A-Z][A-Z0-9-]{0,99}", policy) else None,
            "url": _console_url(path.format(server_id=e.get("server_id") or "", intake_id=e.get("intake_id") or ""))}


def message(alert: dict, tier: str, name: str, reason: str, primary_name: str | None) -> str:
    f = _facts(alert)
    lines = []
    if tier == "secondary":
        why = "1차 담당자에게 전달하지 못해" if reason == "delivery-failed" else "1차 담당자가 시간 안에 확인하지 않아"
        lines.append(f"[상위 전달] {why} 전달합니다." + (f" 1차 담당자: {primary_name}" if primary_name else ""))
    lines += [f"[MINT 경보] {f['title']} · 심각도 {f['severity']}", f"서버·도구: {f['where']}", f"사유: {f['reason']}",
              f"담당자: {name} ({TIERS[tier]})", f"조치 절차: {f['procedure']}", f"콘솔: {f['url'] or '콘솔 주소가 설정되지 않았습니다.'}",
              "확인: 콘솔 → 호출·감사 → 경보에서 「확인」을 누르면 상위 전달이 중지됩니다."]
    return "\n".join(lines)


def _button(url: str) -> list:
    return [{"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "콘솔에서 열기"}, "url": url}]}] if url else []


def slack_blocks(alert: dict, tier: str, name: str, reason: str, primary_name: str | None) -> list:
    """Block Kit form of message(): the same fixed evidence keys, nothing else."""
    f = _facts(alert)
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": _clip(f"{f['title']} · {f['severity']}", 150)}},
              {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*서버·도구*\n{f['where']}"},
                                             {"type": "mrkdwn", "text": f"*사유*\n{f['reason']}"},
                                             {"type": "mrkdwn", "text": f"*담당자*\n{name} ({TIERS[tier]})"}]},
              {"type": "section", "text": {"type": "mrkdwn", "text": f"*조치 절차*\n{f['procedure']}"}},
              {"type": "context", "elements": [{"type": "mrkdwn", "text": "근거 정책 POL-O-18" + (f" · {f['policy']}" if f["policy"] else "")}]}]
    if tier == "secondary":
        why = "1차 담당자에게 전달하지 못해" if reason == "delivery-failed" else "1차 담당자가 시간 안에 확인하지 않아"
        blocks.insert(0, {"type": "context", "elements": [{"type": "mrkdwn", "text": f"상위 전달 · {why}" + (f" (1차: {primary_name})" if primary_name else "")}]})
    return blocks + _button(f["url"])


REVIEW_KINDS = {"intake": "도입 신청", "approval": "호출 승인", "change": "정의 변경"}


def _review_text(label: str, title: str, who: str, url: str) -> str:
    return f"[MINT 검토 요청] {label} · {title}\n신청자·요청자: {who}\n콘솔: {url or '콘솔 주소가 설정되지 않았습니다.'}"


def _review_blocks(label: str, title: str, who: str, url: str) -> list:
    return [{"type": "header", "text": {"type": "plain_text", "text": _clip(f"검토 요청 · {label}", 150)}},
            {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*대상*\n{title}"}, {"type": "mrkdwn", "text": f"*신청자·요청자*\n{who}"}]},
            *_button(url)]


async def notify_review(kind: str, title: str, who: str, path: str) -> bool:
    """Best effort, one attempt, primary recipient only; never raises into the caller."""
    try:
        row = await db.fetch_one("SELECT webhook_url FROM alert_recipients WHERE tier='primary'")
        if not row or not row.get("webhook_url"):
            return False
        label, title, who = REVIEW_KINDS.get(kind, "검토"), _clip(title), _clip(who)
        url = _console_url(path)
        blocks = _review_blocks(label, title, who, url) if kind_of(row["webhook_url"]) == "slack" else None
        return 200 <= await asyncio.to_thread(send, row["webhook_url"], _review_text(label, title, who, url), blocks) < 300
    except Exception as exc:
        LOG.info("review notification not sent: %s", type(exc).__name__)
        return False


async def _enqueue(recipient_tiers: set) -> None:
    if "primary" in recipient_tiers:
        await db.execute(
            """INSERT INTO alert_deliveries(alert_id,tier,reason)
               SELECT a.id,'primary','new' FROM ops_alerts a
                WHERE NOT a.synthetic AND a.acked_at IS NULL AND a.created_at>now()-interval '1 day'
               ON CONFLICT DO NOTHING""")
    if "secondary" in recipient_tiers:
        await db.execute(
            """INSERT INTO alert_deliveries(alert_id,tier,reason)
               SELECT d.alert_id,'secondary',CASE WHEN d.delivered_at IS NULL THEN 'delivery-failed' ELSE 'unacknowledged' END
                 FROM alert_deliveries d JOIN ops_alerts a ON a.id=d.alert_id
                WHERE d.tier='primary' AND a.acked_at IS NULL AND a.resolved_at IS NULL AND d.created_at>now()-interval '1 day'
                  AND (d.failed_at IS NOT NULL OR d.created_at<now()-make_interval(secs=>%s))
               ON CONFLICT DO NOTHING""", (ESCALATE_SECONDS,))


async def deliver_one() -> bool:
    async with db.transaction() as connection:
        row = await (await connection.execute(
            """SELECT d.*,r.display_name,r.webhook_url,a.kind,a.evidence,s.display_name AS server_name,
                      (SELECT display_name FROM alert_recipients WHERE tier='primary') AS primary_name
                 FROM alert_deliveries d JOIN ops_alerts a ON a.id=d.alert_id
                 LEFT JOIN alert_recipients r ON r.tier=d.tier
                 LEFT JOIN mcp_servers s ON s.id=a.evidence->>'server_id'
                WHERE d.delivered_at IS NULL AND d.failed_at IS NULL AND d.next_attempt_at<=now() AND a.acked_at IS NULL
                ORDER BY d.next_attempt_at,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED""")).fetchone()
        if not row:
            return False
        error = None
        try:
            if not row["webhook_url"]:
                raise LookupError
            text = message(row, row["tier"], row["display_name"], row["reason"], row["primary_name"])
            blocks = slack_blocks(row, row["tier"], row["display_name"], row["reason"], row["primary_name"]) if kind_of(row["webhook_url"]) == "slack" else None
            status = await asyncio.to_thread(send, row["webhook_url"], text, blocks)
            if not 200 <= status < 300:
                error = f"HTTP-{status}"
        except Exception as exc:
            error = type(exc).__name__
        if not error:
            await connection.execute(
                "UPDATE alert_deliveries SET attempts=attempts+1,last_error=NULL,delivered_at=now() WHERE id=%s", (row["id"],))
        else:
            LOG.info("Alert delivery retry alert_id=%s tier=%s error=%s", row["alert_id"], row["tier"], error)
            final = row["attempts"] + 1 >= MAX_ATTEMPTS
            await connection.execute(
                """UPDATE alert_deliveries SET attempts=attempts+1,last_error=%s,
                          failed_at=CASE WHEN %s THEN now() END,next_attempt_at=now()+make_interval(secs=>%s) WHERE id=%s""",
                (error, final, min(600, 5 * 2 ** min(row["attempts"], 7)), row["id"]))
    return True


async def sweep() -> None:
    tiers = {r["tier"] for r in await db.fetch_all("SELECT tier FROM alert_recipients")}
    await _enqueue(tiers)
    for _ in range(50):
        if not await deliver_one():
            break
    # A failure in the last attempts can make the primary row final; escalate in the same sweep.
    await _enqueue(tiers)
    for _ in range(50):
        if not await deliver_one():
            break


async def watch() -> None:
    while True:
        try:
            await sweep()
        except Exception as exc:
            LOG.warning("Alert delivery worker unavailable: %s", type(exc).__name__)
        await asyncio.sleep(5)


async def health() -> dict:
    tiers = {r["tier"] for r in await db.fetch_all("SELECT tier FROM alert_recipients")}
    if "primary" not in tiers:
        return {"configured": False, "secondary": "secondary" in tiers, "undelivered": 0,
                "problem": "경보 수신처 미설정"}
    row = await db.fetch_one(
        """SELECT count(*) AS n FROM ops_alerts a
            WHERE NOT a.synthetic AND a.acked_at IS NULL AND a.created_at>now()-interval '1 day'
              AND NOT EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.alert_id=a.id AND d.delivered_at IS NOT NULL)
              AND EXISTS (SELECT 1 FROM alert_deliveries p WHERE p.alert_id=a.id AND p.tier='primary'
                           AND (p.failed_at IS NOT NULL OR p.created_at<now()-make_interval(secs=>%s)))""", (ESCALATE_SECONDS,))
    return {"configured": True, "secondary": "secondary" in tiers, "undelivered": row["n"],
            "problem": "경보 전달 실패" if row["n"] else None}


async def attach(rows: list[dict]) -> None:
    """Delivery state per alert for the console list."""
    ids = [r["id"] for r in rows]
    found: dict[int, list] = {}
    if ids:
        for d in await db.fetch_all(
                """SELECT d.alert_id,d.tier,d.reason,d.attempts,d.created_at,d.delivered_at,d.failed_at,r.display_name AS recipient
                     FROM alert_deliveries d LEFT JOIN alert_recipients r ON r.tier=d.tier
                    WHERE d.alert_id=ANY(%s) ORDER BY d.id""", (ids,)):
            found.setdefault(d.pop("alert_id"), []).append(d)
    for row in rows:
        row["deliveries"] = found.get(row["id"], [])


async def acknowledge(ids: list[int], actor: str) -> int:
    done = await db.fetch_all(
        """UPDATE ops_alerts SET acked_at=now(),acked_by=%s WHERE id=ANY(%s) AND NOT synthetic AND acked_at IS NULL RETURNING id""",
        (actor, ids))
    for row in done:
        await review.record_event("alert-ack", "recorded", "alert", row["id"], actor)
    return len(done)
