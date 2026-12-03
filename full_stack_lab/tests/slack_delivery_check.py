"""Slack Block Kit delivery and review notifications; other receivers keep the plain text body."""
from __future__ import annotations

import asyncio
import json
import os
from unittest.mock import AsyncMock, patch

from app import alert_delivery as ad
from termination_lab_support import Checks

CHECKS = Checks("Slack delivery")
SLACK, PLAIN = "https://hooks.slack.com/services/T/B/x", "https://chat.example.com/hook/abc"
os.environ["GATEWAY_PUBLIC_URL"] = "https://mint.example.com"
ALERT = {"kind": "new-tool", "server_name": "깃허브", "evidence": {"server_id": "gh", "added": ["wipe_disk"], "policy_id": "POL-A-01",
                                                                 "secret_argument": "do-not-send"}}
text = ad.message(ALERT, "primary", "보안 담당자", "new", None)
blocks = ad.slack_blocks(ALERT, "primary", "보안 담당자", "new", None)
body = json.dumps(blocks, ensure_ascii=False)

CHECKS.ok("slack payload has blocks and fallback text", set(ad.payload(SLACK, text, blocks)) == {"text", "blocks"} and ad.payload(SLACK, text, blocks)["text"] == text)
CHECKS.ok("other host gets only text", ad.payload(PLAIN, text, blocks) == {"text": text})
CHECKS.ok("kind_of", [ad.kind_of(u) for u in (SLACK, "https://acme.slack.com/x", "https://notslack.com/x", PLAIN)] == ["slack", "slack", "webhook", "webhook"])
CHECKS.ok("block layout", [b["type"] for b in blocks] == ["header", "section", "section", "context", "actions"]
          and blocks[4]["elements"][0]["url"] == "https://mint.example.com/workspace#/servers/gh" and "콘솔에서 열기" in body)
CHECKS.ok("policy basis context", "근거 정책 POL-O-18 · POL-A-01" in body)
CHECKS.ok("only fixed evidence reaches blocks", "do-not-send" not in body and "wipe_disk" in body)
os.environ.pop("GATEWAY_PUBLIC_URL")
os.environ.pop("IDP_ISSUER", None)
CHECKS.ok("no console url means no button", ad.slack_blocks(ALERT, "primary", "n", "new", None)[-1]["type"] == "context")
os.environ["GATEWAY_PUBLIC_URL"] = "https://mint.example.com"


async def main() -> None:
    sent = []

    def fake_send(url, text, blocks=None):
        sent.append((url, text, blocks))
        return 200

    with patch.object(ad.db, "fetch_one", AsyncMock(return_value=None)):
        CHECKS.ok("no recipient: False without raising", await ad.notify_review("intake", "t", "w", "#/intake") is False)
    with patch.object(ad.db, "fetch_one", AsyncMock(side_effect=RuntimeError("db down"))):
        CHECKS.ok("lookup failure: False without raising", await ad.notify_review("intake", "t", "w", "#/intake") is False)
    with patch.object(ad.db, "fetch_one", AsyncMock(return_value={"webhook_url": SLACK})), patch.object(ad, "send", fake_send):
        ok = await ad.notify_review("approval", "x" * 500, "alice", "#/approvals")
        CHECKS.ok("slack review notice", ok and sent[0][2] and "[MINT 검토 요청] 호출 승인 · " in sent[0][1] and len(sent[0][1]) < 300
                  and "https://mint.example.com/workspace#/approvals" in sent[0][1])
    with patch.object(ad.db, "fetch_one", AsyncMock(return_value={"webhook_url": PLAIN})), patch.object(ad, "send", fake_send):
        await ad.notify_review("change", "t", "w", "#/x")
        CHECKS.ok("plain receiver gets no blocks", sent[1][2] is None)
    with patch.object(ad.db, "fetch_one", AsyncMock(return_value={"webhook_url": PLAIN})), patch.object(ad, "send", lambda *a: 500):
        CHECKS.ok("HTTP failure: False", await ad.notify_review("change", "t", "w", "#/x") is False)
    with patch.object(ad.db, "fetch_one", AsyncMock(return_value={"webhook_url": PLAIN})), patch.object(ad, "send", lambda *a: 1 / 0):
        CHECKS.ok("send error: False without raising", await ad.notify_review("change", "t", "w", "#/x") is False)


asyncio.run(main())
raise SystemExit(CHECKS.finish())
