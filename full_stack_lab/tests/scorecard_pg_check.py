"""MCP policy scorecard: applicable policies are chosen by kind and tool classes, server state turns a covered
policy into 「미충족」 (changed definitions, missing scope review, expired approval), and each day keeps a row."""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

from app import db, registry, scorecard
from psycopg.types.json import Jsonb
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("MCP 정책 점검표")
FEATURES = [
    {"id": "all", "name": "모두", "applies": "all", "policies": {"POL-O-01": {"coverage": "enforced"}, "POL-I-02": {"coverage": "enforced"},
                                                                  "POL-R-02": {"coverage": "enforced"}, "POL-D-01": {"coverage": "partial", "outside": "밖"}}},
    {"id": "remote", "name": "원격", "applies": "remote", "policies": {"POL-R-16": {"coverage": "enforced"}}},
    {"id": "local", "name": "로컬", "applies": "local", "policies": {"POL-I-08": {"coverage": "enforced"}}},
    {"id": "exec", "name": "실행", "applies": "exec-tools", "policies": {"POL-I-10": {"coverage": "partial", "outside": "심사"}}},
]


async def main() -> int:
    await apply_schema()
    picked = scorecard.applicable(FEATURES, remote=True, actions=["r", "w"])
    CHECKS.ok("원격·쓰기 서버에는 원격 기능만, 실행 기능은 빠짐", "POL-R-16" in picked and "POL-I-08" not in picked and "POL-I-10" not in picked)
    CHECKS.ok("삭제·전송·실행 도구가 있으면 그 기능이 들어감", "POL-I-10" in scorecard.applicable(FEATURES, remote=False, actions=["x"]))

    good = {"remote": True, "status": "READY", "endpoint": "https://x.example.test/mcp", "tools": {"read": "r"},
            "tool_reviews": {"read": {}}, "valid_until": (datetime.now(UTC) + timedelta(days=30)).isoformat(), "lifecycle": "OPERATING"}
    card = scorecard.build(picked, good)
    by = {r["policy_id"]: r for r in card["rows"]}
    CHECKS.ok("정상 서버는 모두 충족, 종료 정책은 세지 않음", card["counts"]["fail"] == 0 and by["POL-D-01"]["status"] == "na"
              and card["score"] == 100 and card["level"] == "low", card={k: v for k, v in card.items() if k != "rows"})
    bad = {**good, "status": "DRIFT", "endpoint": "http://x.example.test/mcp", "tool_reviews": {},
           "valid_until": (datetime.now(UTC) - timedelta(days=1)).isoformat()}
    card = scorecard.build(picked, bad)
    by = {r["policy_id"]: r["status"] for r in card["rows"]}
    CHECKS.ok("정의 변경·범위 심사 없음·기한 만료·평문 주소는 미충족",
              by["POL-O-01"] == by["POL-I-02"] == by["POL-R-02"] == by["POL-R-16"] == "fail", statuses=by)
    CHECKS.ok("미충족이 있으면 점수와 위험도가 내려감", card["score"] < 50 and card["level"] in {"medium", "high"})

    sid, intake = f"sc-{uuid.uuid4().hex[:6]}", uuid.uuid4()
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, endpoint_url, requested_transport, purpose, status, intake_kind, evidence)
           VALUES (%s,'emp-sc','sc','','https://sc.example.test/mcp','streamable-http','점검표 시험','APPROVED','remote-endpoint',%s)""",
        (intake, Jsonb({"supplier_reputation": {"grade": "trusted"}})))
    await db.execute(
        """INSERT INTO mcp_servers(id, display_name, transport, endpoint, source_url, source_ref, supplier, status, status_reason)
           VALUES (%s,%s,'streamable-http','https://sc.example.test/mcp','https://example.test','lab','lab','READY','lab')""", (sid, sid))
    doc = registry.runtime()
    doc.setdefault("servers", {})[sid] = {"intake_id": str(intake), "endpoint": "https://sc.example.test/mcp", "tools": {"read": "r"},
                                          "tool_reviews": {"read": {}}, "valid_until": good["valid_until"]}
    doc.setdefault("history", [])
    registry.save_runtime(doc)
    card = await scorecard.server_card(sid)
    rows = await scorecard.history(sid)
    CHECKS.ok("서버 점검표가 계산되고 오늘 행이 남음", card is not None and card["score"] is not None and len(rows) == 1
              and rows[0]["score"] == card["score"], score=card and card["score"])
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
