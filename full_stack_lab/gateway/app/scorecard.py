"""MCP policy scorecard: the organization's policies checked for one MCP, at intake and while it runs.

Each applicable policy (chosen from the feature ledger by the server's kind and tool classes) starts from how the
product covers it: enforced by the gateway, recorded by a person, or partly outside the product. The server's
own state then decides where that is not enough: a changed definition, an expired approval, a critical finding
without accepted risk, a tool without a scope review, a low supplier grade. The result is a status per policy,
a score and a risk level, and one row per day so the change over time can be shown."""
from __future__ import annotations

import time
from datetime import UTC, datetime

from . import db, organization_policy, poisoning, registry, review

STATUS_POINTS = {"pass": 1.0, "watch": 0.5, "fail": 0.0}
INTAKE_EXTRA = ("POL-O-06", "POL-O-07", "POL-O-08", "POL-R-16")
LEVEL_WEIGHT = {"High": 3, "Medium": 2, "Low": 1}
_recorded_at = 0.0


def applicable(features: list[dict], *, remote: bool, actions: list[str]) -> dict[str, dict]:
    """policy id -> the strongest covering entry among features that concern this MCP."""
    rank = {"enforced": 0, "recorded": 1, "partial": 2}
    fits = {"all": True, "remote": remote, "local": not remote,
            "write-tools": bool({"w", "x"} & set(actions)), "exec-tools": "x" in actions}
    out: dict[str, dict] = {}
    for feature in features:
        if not fits.get(feature.get("applies"), False):
            continue
        for pid, entry in (feature.get("policies") or {}).items():
            if pid not in out or rank[entry["coverage"]] < rank[out[pid]["coverage"]]:
                out[pid] = {**entry, "feature": feature["id"], "feature_name": feature["name"], "feature_name_en": feature.get("name_en")}
    return out


def _base(entry: dict) -> tuple[str, str]:
    if entry["coverage"] == "enforced":
        return "pass", "제품이 자동으로 집행합니다."
    if entry["coverage"] == "recorded":
        return "watch", "관리자의 확인과 기록이 필요합니다."
    return "watch", entry.get("outside") or "제품 밖 조치가 함께 필요합니다."


def _evaluate(pid: str, entry: dict, f: dict) -> tuple[str, str]:
    status, reason = _base(entry)
    grade = f.get("supplier_grade")
    gate = f.get("gate") or {}
    critical = gate.get("critical") or {}
    if pid == "POL-I-01":
        if grade == "trusted":
            return "pass", "공급자 평판 높음."
        if grade == "failed":
            return "fail", "공급자 평판 낮음."
        return "watch", "공급자 평판 보통 또는 확인 불가 · 관리자 승인으로 도입." if f.get("approved") else "공급자 평판 보통 또는 확인 불가."
    if pid in {"POL-I-02", "POL-I-03"} and f.get("tools") is not None:
        missing = [t for t in f["tools"] if t not in (f.get("tool_reviews") or {})]
        return ("fail", f"범위 심사가 없는 도구 {len(missing)}개.") if missing else ("pass", f"도구 {len(f['tools'])}개 모두 범위 심사됨.")
    if pid == "POL-I-04":
        flagged = f.get("poisoned") or []
        return ("fail", f"지시성 문구가 있는 도구 {len(flagged)}개.") if flagged else ("pass", "도구 설명에서 지시성 문구가 발견되지 않음.")
    if pid == "POL-I-10":
        open_x = [t for t, a in (f.get("tools") or {}).items() if a == "x" and not ((f.get("tool_reviews") or {}).get(t) or {}).get("confirm")]
        if f.get("tools") is None:
            pending = [t for t, a in (f.get("proposed") or {}).items() if a == "x"]
            return ("watch", f"삭제·전송·실행 도구 {len(pending)}개 · 승인 때 본인 확인 지정 필요.") if pending else ("pass", "삭제·전송·실행 도구 없음.")
        return ("watch", f"본인 확인 없이 열린 삭제·전송·실행 도구 {len(open_x)}개.") if open_x else ("pass", "삭제·전송·실행 도구는 본인 확인 대상.")
    if pid in {"POL-O-06", "POL-O-07", "POL-O-08"}:
        if f.get("remote"):
            return status, reason
        if not gate:
            return "watch", "공급망 검사 결과 없음."
        if critical.get("count") and not critical.get("covered"):
            return "fail", f"치명적 발견 {critical['count']}건 · 위험 수용 없음."
        if critical.get("count"):
            until = str((critical.get("acceptance") or {}).get("expires_at") or "")[:10]
            return "watch", f"치명적 발견 {critical['count']}건 · 위험 수용 중{f' · {until}까지' if until else ''}."
        if pid == "POL-O-06" and not (gate.get("provenance") or {}).get("verified"):
            return "watch", "배포 파일과 검증한 소스의 대조 기록 없음."
        incomplete = [s["scanner"] for s in gate.get("scanners") or [] if s.get("status") != "DONE"]
        return ("watch", f"검사 미완료: {', '.join(incomplete)}.") if incomplete else ("pass", "공급망 검사 완료 · 치명적 발견 없음.")
    if pid == "POL-R-02" and f.get("valid_until"):
        expired = f["valid_until"] <= datetime.now(UTC).isoformat()
        return ("fail", "승인 기한 만료.") if expired else ("pass", f"승인 기한 {f['valid_until'][:10]}.")
    if pid in {"POL-R-16", "POL-R-17", "POL-R-18"} and f.get("remote"):
        secure = str(f.get("endpoint") or "").startswith("https://")
        return ("pass", "HTTPS로만 연결.") if secure else ("fail", "암호화되지 않은 주소.")
    if pid in {"POL-O-01", "POL-O-09", "POL-O-15"} and f.get("status"):
        return ("fail", "승인한 도구 정의와 지금 정의가 다름 · 변경 검토 필요.") if f["status"] == "DRIFT" else ("pass", "승인한 도구 정의와 일치.")
    if pid == "POL-O-19" and f.get("status") == "DISABLED":
        return "pass", "현재 긴급 중지됨."
    if pid.startswith("POL-D-") and f.get("lifecycle", "OPERATING") == "OPERATING":
        return "na", "종료할 때 적용됩니다."
    if pid.startswith("POL-E-") and status == "pass":
        hits = f.get("hits", {}).get(pid)
        if hits and hits["blocked"]:
            return "pass", f"최근 30일 판정 {hits['n']}건 · 차단 {hits['blocked']}건."
        if hits:
            return "pass", f"최근 30일 판정 {hits['n']}건."
    return status, reason


def build(policies: dict[str, dict], facts: dict) -> dict:
    catalog = {p["id"]: p for p in organization_policy.catalog().get("policies") or []}
    rows = []
    for pid in sorted(policies):
        status, reason = _evaluate(pid, policies[pid], facts)
        p = catalog.get(pid) or {}
        outside = policies[pid].get("outside")
        rows.append({"policy_id": pid, "title": p.get("title"), "title_en": p.get("title_en"), "stage": p.get("stage"),
                     "risk": (p.get("risk") or {}).get("level"), "status": status, "reason": reason,
                     **({"reason_en": policies[pid].get("outside_en")} if outside and reason == outside else {}),
                     "coverage": policies[pid]["coverage"], "feature": policies[pid]["feature_name"],
                     "feature_en": policies[pid].get("feature_name_en")})
    counted = [r for r in rows if r["status"] != "na"]
    count = {s: sum(1 for r in counted if r["status"] == s) for s in STATUS_POINTS}
    score = round(100 * sum(STATUS_POINTS[r["status"]] for r in counted) / len(counted)) if counted else None
    failed_weight = max((LEVEL_WEIGHT.get(r["risk"], 1) for r in counted if r["status"] == "fail"), default=0)
    level = "high" if failed_weight >= 3 else "medium" if failed_weight else "low"
    return {"score": score, "level": level, "counts": {**count, "na": len(rows) - len(counted)}, "total": len(counted), "rows": rows}


async def _intake(intake_id) -> dict | None:
    return await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s::uuid", (str(intake_id),)) if intake_id else None


async def server_card(server_id: str, *, record: bool = True) -> dict | None:
    spec = registry.server(server_id) or {}
    server = await db.fetch_one("SELECT id, status, lifecycle, endpoint FROM mcp_servers WHERE id=%s", (server_id,))
    if not server or not spec.get("intake_id"):
        return None
    intake = await _intake(spec["intake_id"])
    remote = (intake or {}).get("intake_kind") == "remote-endpoint" or (not spec.get("local") and str(server["endpoint"] or "").startswith("http"))
    snapshot = await db.fetch_one("SELECT findings FROM catalog_snapshots WHERE server_id=%s ORDER BY id DESC LIMIT 1", (server_id,))
    hit_rows = await db.fetch_all(
        """SELECT policy_id, count(*) AS n, count(*) FILTER (WHERE decision='Block') AS blocked FROM decisions
            WHERE server_id=%s AND created_at >= now()-interval '30 days' GROUP BY policy_id""", (server_id,))
    catalog = {p["id"]: p for p in organization_policy.catalog().get("policies") or []}
    hits: dict[str, dict] = {}
    for row in hit_rows:
        for pid, p in catalog.items():
            if row["policy_id"] == pid or row["policy_id"] in (p.get("runtime_rule_ids") or []):
                h = hits.setdefault(pid, {"n": 0, "blocked": 0})
                h["n"] += int(row["n"]); h["blocked"] += int(row["blocked"])
    facts = {"remote": remote, "status": server["status"], "lifecycle": server["lifecycle"], "endpoint": server["endpoint"],
             "tools": spec.get("tools") or {}, "tool_reviews": spec.get("tool_reviews") or {}, "valid_until": spec.get("valid_until"),
             "supplier_grade": ((((intake or {}).get("evidence") or {}).get("supplier_reputation")) or {}).get("grade"), "approved": True,
             "gate": await review.intake_gate(intake) if intake and not remote else None, "hits": hits,
             "poisoned": [f2 for f in ((snapshot or {}).get("findings") or []) if f.get("type") == "unsafe-description" for f2 in (f.get("tools") or {})]}
    card = build(applicable(organization_policy.features(), remote=remote, actions=list(facts["tools"].values())), facts)
    if record and card["score"] is not None:
        await db.execute(
            """INSERT INTO mcp_scorecard_daily(server_id, day, score, passed, watch, failed, level) VALUES (%s, current_date, %s,%s,%s,%s,%s)
               ON CONFLICT (server_id, day) DO UPDATE SET score=EXCLUDED.score, passed=EXCLUDED.passed, watch=EXCLUDED.watch,
                 failed=EXCLUDED.failed, level=EXCLUDED.level, recorded_at=now()""",
            (server_id, card["score"], card["counts"]["pass"], card["counts"]["watch"], card["counts"]["fail"], card["level"]))
    return {"server_id": server_id, **card}


async def history(server_id: str, days: int = 30) -> list[dict]:
    rows = await db.fetch_all(
        """SELECT day, score, passed, watch, failed, level FROM mcp_scorecard_daily
            WHERE server_id=%s AND day > current_date - %s ORDER BY day""", (server_id, days))
    return [{**r, "day": r["day"].isoformat()} for r in rows]


async def intake_card(intake_id: str) -> dict | None:
    """The intake checklist: the intake-stage policies, with what the review has found so far."""
    intake = await _intake(intake_id)
    if not intake:
        return None
    remote = intake["intake_kind"] == "remote-endpoint"
    evidence = intake.get("evidence") or {}
    proposal = evidence.get("approval_proposal") or {}
    proposed = proposal.get("tools") or {}
    contract = (evidence.get("intake_contract") or {}).get("tools") or []
    tools = (proposal.get("catalog") or {}).get("tools") or contract
    every = applicable(organization_policy.features(), remote=remote, actions=list(proposed.values()))
    catalog = {p["id"]: p for p in organization_policy.catalog().get("policies") or []}
    policies = {pid: e for pid, e in every.items() if (catalog.get(pid) or {}).get("stage") == "도입 검토" or pid in INTAKE_EXTRA}
    facts = {"remote": remote, "endpoint": intake.get("endpoint_url"), "supplier_grade": (evidence.get("supplier_reputation") or {}).get("grade"),
             "approved": intake["status"] == "APPROVED", "proposed": proposed,
             "gate": await review.intake_gate(intake) if not remote else None,
             "poisoned": [t["name"] for t in tools if isinstance(t, dict) and poisoning.findings(t)]}
    return {"intake_id": str(intake["id"]), **build(policies, facts)}


async def all_cards() -> list[dict]:
    out = []
    for server_id, spec in sorted(registry.runtime().get("servers", {}).items()):
        if not spec.get("intake_id"):
            continue
        card = await server_card(server_id)
        if card:
            out.append({k: v for k, v in card.items() if k != "rows"})
    return out


async def record_daily() -> None:
    """Called from the catalog watch; one pass every ten minutes keeps today's row current."""
    global _recorded_at
    if time.monotonic() - _recorded_at < 600:
        return
    _recorded_at = time.monotonic()
    await all_cards()
