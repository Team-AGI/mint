"""POL-O-18: alerts reach the designated contact, retry, and escalate to the upper contact.

Webhook receivers are local fake HTTP servers; no external service is called.
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import alert_delivery, alert_store, audit, db
from termination_lab_support import Checks, add_server, apply_schema, run

CHECKS = Checks("POL-O-18 alert delivery")
SERVER = "o18-server"


class Receiver:
    def __init__(self) -> None:
        self.status, self.bodies = 200, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                outer.bodies.append(json.loads(self.rfile.read(length)))
                self.send_response(outer.status)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/hook"

    def texts(self):
        return [b["text"] for b in self.bodies]


async def alert(origin_id: str, evidence: dict | None = None, kind: str = "new-tool", synthetic: bool = False) -> int:
    row = await alert_store.emit_alert(kind, "lab", origin_id, evidence or {"server_id": SERVER, "added": ["wipe_disk"]}, synthetic)
    return row["id"]


async def deliveries(alert_id: int) -> dict:
    rows = await db.fetch_all("SELECT * FROM alert_deliveries WHERE alert_id=%s", (alert_id,))
    return {r["tier"]: r for r in rows}


async def exhaust_primary(alert_id: int) -> None:
    """Make every retry due now until the primary row is final."""
    for _ in range(alert_delivery.MAX_ATTEMPTS + 1):
        await db.execute("UPDATE alert_deliveries SET next_attempt_at=now() WHERE alert_id=%s AND tier='primary' AND failed_at IS NULL", (alert_id,))
        await alert_delivery.sweep()


async def scenarios(first: Receiver, upper: Receiver) -> None:
    # No contact configured: the alert is a visible problem and nothing is queued.
    before = await alert("quiet")
    health = await alert_delivery.health()
    await alert_delivery.sweep()
    CHECKS.ok("no recipient: problem is shown", health["configured"] is False and "설정되지 않았습니다" in health["problem"], health=health)
    CHECKS.ok("no recipient: nothing queued", not await deliveries(before))
    await alert_delivery.acknowledge([before], "lab-admin")

    # Configuration rules.
    for bad in ("http://example.com/hook", "https://user:pass@example.com/hook", "ftp://example.com/x", ""):
        try:
            await alert_delivery.set_recipients({"name": "x", "url": bad}, None, "lab-admin")
            rejected = False
        except ValueError:
            rejected = True
        CHECKS.ok(f"webhook address refused: {bad or 'empty'}", rejected)
    os.environ["ALERT_ALLOW_LOOPBACK_HTTP"] = "1"
    shown = await alert_delivery.set_recipients({"name": "보안 담당자", "url": first.url}, {"name": "보안 책임자", "url": upper.url}, "lab-admin")
    CHECKS.ok("recipients saved, address masked", shown["primary"]["name"] == "보안 담당자" and first.url not in json.dumps(shown, default=str), shown=shown)
    kept = await alert_delivery.set_recipients({"name": "보안 담당자 2", "url": None}, {"name": "보안 책임자", "url": None}, "lab-admin")
    CHECKS.ok("empty address keeps the stored one",
              kept["primary"]["name"] == "보안 담당자 2" and (await db.fetch_one("SELECT webhook_url FROM alert_recipients WHERE tier='primary'"))["webhook_url"] == first.url)
    await alert_delivery.set_recipients({"name": "보안 담당자", "url": None}, {"name": "보안 책임자", "url": None}, "lab-admin")

    # Primary delivery with the required content and without argument or document text.
    good = await alert("good", {"server_id": SERVER, "added": ["wipe_disk"], "arguments": {"token": "TOPSECRET"}, "content": "DOCUMENT-BODY"})
    synthetic = await alert("syn", synthetic=True)
    await alert_delivery.sweep()
    text = "\n".join(first.texts())
    CHECKS.ok("primary received the alert once", len(first.bodies) == 1, count=len(first.bodies))
    CHECKS.ok("message carries server, tool, reason, contact, procedure, link and severity",
              all(token in text for token in (SERVER, "wipe_disk", "사유:", "보안 담당자", "조치 절차:", "긴급 중지", "콘솔:", "심각도 높음")), text=text)
    CHECKS.ok("message omits argument and document text", "TOPSECRET" not in text and "DOCUMENT-BODY" not in text)
    CHECKS.ok("upper contact not used while primary succeeds", not upper.bodies)
    CHECKS.ok("synthetic alerts are not delivered", not await deliveries(synthetic))
    CHECKS.ok("delivery recorded", (await deliveries(good))["primary"]["delivered_at"] is not None)

    # Acknowledged inside the window: no escalation even after the window passes.
    await db.execute("UPDATE alert_deliveries SET created_at=now()-interval '20 minutes' WHERE alert_id=%s", (good,))
    await alert_delivery.acknowledge([good], "lab-admin")
    await alert_delivery.sweep()
    CHECKS.ok("acknowledged alert does not escalate", "secondary" not in await deliveries(good) and not upper.bodies)
    acked = await db.fetch_one("SELECT acked_by,acked_at FROM ops_alerts WHERE id=%s", (good,))
    CHECKS.ok("acknowledging admin and time recorded", acked["acked_by"] == "lab-admin" and acked["acked_at"] is not None)

    # Primary failure: retries with growing delay, then the upper contact.
    first.status = 500
    failing = await alert("failing", {"server_id": SERVER, "added": ["rm_all"]})
    await alert_delivery.sweep()
    row = (await deliveries(failing))["primary"]
    delay = await db.fetch_one("SELECT extract(epoch FROM next_attempt_at-now()) AS s FROM alert_deliveries WHERE id=%s", (row["id"],))
    CHECKS.ok("first failure is retried later", row["attempts"] == 1 and row["delivered_at"] is None and row["failed_at"] is None
              and row["last_error"] == "HTTP-500" and delay["s"] > 0, row=row)
    CHECKS.ok("no escalation inside the retry window", "secondary" not in await deliveries(failing))
    await exhaust_primary(failing)
    both = await deliveries(failing)
    CHECKS.ok("retries stop at the attempt limit", both["primary"]["failed_at"] is not None and both["primary"]["attempts"] == alert_delivery.MAX_ATTEMPTS)
    CHECKS.ok("failed primary escalates with a recorded reason", both["secondary"]["reason"] == "delivery-failed" and both["secondary"]["delivered_at"] is not None)
    CHECKS.ok("upper contact message says why", any("[상위 전달]" in t and "전달하지 못해" in t and "rm_all" in t for t in upper.texts()), texts=upper.texts())
    CHECKS.ok("escalated delivery is not a console problem", (await alert_delivery.health())["problem"] is None)

    # Primary succeeded but nobody acknowledged within the window.
    first.status = 200
    quiet = await alert("unseen", {"server_id": SERVER, "added": ["send_mail"]})
    await alert_delivery.sweep()
    CHECKS.ok("fresh unacknowledged alert waits", "secondary" not in await deliveries(quiet))
    await db.execute("UPDATE alert_deliveries SET created_at=now()-interval '20 minutes' WHERE alert_id=%s", (quiet,))
    await alert_delivery.sweep()
    rows = await deliveries(quiet)
    CHECKS.ok("unacknowledged alert escalates after the window", rows["secondary"]["reason"] == "unacknowledged" and rows["secondary"]["delivered_at"] is not None)
    CHECKS.ok("upper message says nobody confirmed", any("확인하지 않아" in t and "send_mail" in t for t in upper.texts()))

    # Console list state.
    listing = await audit.alerts(50)
    mine = {a["id"]: a for a in listing["alerts"]}
    CHECKS.ok("alert list carries delivery state and acknowledgement",
              [d["tier"] for d in mine[quiet]["deliveries"]] == ["primary", "secondary"] and mine[good]["acked_by"] == "lab-admin")
    CHECKS.ok("alert list carries delivery health", listing["delivery"]["configured"] is True)

    # Test send.
    ok = await alert_delivery.send_test("primary", "lab-admin")
    CHECKS.ok("test send succeeds and is marked as a test", ok["ok"] is True and "시험" in first.texts()[-1])
    first.status = 503
    bad = await alert_delivery.send_test("primary", "lab-admin")
    stored = await db.fetch_one("SELECT last_test_ok FROM alert_recipients WHERE tier='primary'")
    CHECKS.ok("failed test send is reported", bad["ok"] is False and "HTTP 503" in bad["error"] and stored["last_test_ok"] is False)
    # The reason is for the person who typed the address, not the resolver's class name (QA-SA-008).
    CHECKS.ok("an unknown host reads as an address problem",
              "호스트를 찾을 수 없습니다" in alert_delivery.send_error(__import__("socket").gaierror(-2, "Name or service not known")))

    # No upper contact: a failed primary stays a console problem.
    await alert_delivery.set_recipients({"name": "보안 담당자", "url": None}, None, "lab-admin")
    stuck = await alert("stuck", {"server_id": SERVER, "added": ["format"]})
    await alert_delivery.sweep()
    await exhaust_primary(stuck)
    health = await alert_delivery.health()
    CHECKS.ok("failed delivery without an upper contact shows a problem", health["problem"] == "경보 전달 실패" and health["undelivered"] >= 1, health=health)
    await alert_delivery.acknowledge([stuck], "lab-admin")
    CHECKS.ok("acknowledging clears the problem", (await alert_delivery.health())["problem"] is None)


async def main() -> int:
    await apply_schema()
    await add_server(SERVER)
    first, upper = Receiver(), Receiver()
    try:
        await CHECKS.case("scenarios", scenarios(first, upper))
    finally:
        first.httpd.shutdown()
        upper.httpd.shutdown()
    cleared = await alert_delivery.clear_recipients("lab-admin")
    left = await db.fetch_one("SELECT count(*) AS n FROM alert_deliveries WHERE delivered_at IS NULL AND failed_at IS NULL")
    CHECKS.ok("recipients can be removed and waiting deliveries stop (QA-SA-009)",
              cleared == {"primary": None, "secondary": None} and left["n"] == 0, cleared=cleared)
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
