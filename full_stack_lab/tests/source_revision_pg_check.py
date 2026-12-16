"""Stage 2 of MCP revisions: a registered source server's new upstream commit becomes a candidate of the same server ID.

Runs under run_local_suite.py --pg. No network: the upstream advertisement, GitHub's compare and the observing PC are
replaced. The checks cover the advertisement parser, the candidate a check opens (scanned as its own intake request by
the original applicant, kept out of the intake list and the normal approval), no duplicate or older candidate, the
candidate after its scan, an employee's request for the same repository, reject, the independence rule on adopt, what
promote keeps for a rollback, and the probe that runs a candidate under its own ID before the server switches.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from psycopg.types.json import Jsonb

from app import db, local_jobs, registry, source_revisions, upstream, upstream_watch
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("MCP 판 갱신 2단계: 소스 서버 후보 판")
SID = "time-sr000001"
REPO = "https://github.com/example/time-mcp"
A, B, C, D = ("a" * 40), ("b" * 40), ("c" * 40), ("d" * 40)


def pkt(text: str) -> bytes:
    data = text.encode()
    return f"{len(data) + 4:04x}".encode() + data


ADVERT = (pkt("# service=git-upload-pack\n") + b"0000"
          + pkt(f"{A} HEAD\0multi_ack symref=HEAD:refs/heads/main agent=git/2\n") + pkt(f"{A} refs/heads/main\n")
          + pkt(f"{C} refs/tags/v1.2.0\n") + pkt(f"{'e' * 40} refs/tags/v1.10.0\n") + pkt(f"{B} refs/tags/v1.10.0^{{}}\n")
          + pkt(f"{D} refs/tags/v2.0.0-rc1\n") + b"0000")


async def refused(coro, status: int) -> bool:
    try:
        await coro
    except HTTPException as exc:
        return exc.status_code == status
    return False


async def fixtures() -> str:
    intake = uuid.uuid4()
    await db.execute(
        """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, repository_path, requested_transport, purpose,
                                           status, intake_kind, commit_sha, risk_input, requested_tools, evidence, registered_server_id,
                                           reviewed_by, reviewed_at)
           VALUES (%s,'emp-sr','Time',%s,'','stdio','회의 시간 계산','APPROVED','repository',%s,%s,%s,%s,%s,'root',now())""",
        (intake, REPO, A, Jsonb({"data_class": "nonimportant"}), Jsonb([]), Jsonb({"supplier_reputation": {"grade": "trusted"}}), SID))
    await db.execute(
        """INSERT INTO mcp_servers(id, display_name, transport, endpoint, source_url, source_ref, supplier, status, status_reason,
                                   deployment, lifecycle, version)
           VALUES (%s,'Time','stdio',%s,%s,%s,'github.com','READY','lab','local','OPERATING',%s)""",
        (SID, local_jobs.PREFIX + SID, REPO, f"github.com/example/time-mcp@{A}", A))
    await db.execute(
        """INSERT INTO local_approvals(server_id, intake_id, observer_device, manifest_sha256, signature_generation, expires_at, observed)
           VALUES (%s,%s,'dev-sr',%s,3,%s,true)""", (SID, intake, "f" * 64, datetime.now(UTC) + timedelta(days=60)))
    return str(intake)


async def main() -> int:
    await apply_schema()
    parsed = upstream_watch.parse_advertisement(ADVERT)
    CHECKS.ok("광고에서 HEAD·기본 브랜치·태그를 읽음", parsed["head"] == A and parsed["branch"] == "main" and set(parsed["tags"]) >= {"v1.2.0", "v1.10.0"})
    CHECKS.ok("태그는 가장 높은 안정 판, 주석 태그는 가리키는 커밋", upstream_watch.newest_tag(parsed["tags"]) == (B, "v1.10.0"))
    CHECKS.ok("기본 브랜치 감시는 HEAD", upstream_watch.pick_target(parsed, "head") == (A, "main"))

    original = await fixtures()
    target = await upstream_watch.server(SID)
    with patch.object(upstream_watch, "ls_remote", AsyncMock(return_value=parsed)), \
            patch.object(upstream_watch, "compare", AsyncMock(return_value=("ahead", 3))):
        first = await upstream_watch.check_server(target)
        again = await upstream_watch.check_server(target)
    CHECKS.ok("새 태그가 있으면 같은 서버 ID의 후보 판(2번)을 만들고 재검사에 넣음", first["created"] == 2, first=first)
    CHECKS.ok("같은 커밋은 판을 다시 만들지 않음", again["created"] is None, again=again)
    shadow = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE revision_server_id=%s", (SID,))
    CHECKS.ok("재검사 신청은 원래 신청자·목적·관찰 PC를 이어받고 그 커밋을 고정",
              shadow["submitted_by"] == "emp-sr" and shadow["purpose"] == "회의 시간 계산" and shadow["status"] == "VALIDATION_QUEUED"
              and shadow["evidence"]["revalidation_commit"] == B and shadow["local_observer_device"] == "dev-sr")
    revision = await db.fetch_one("SELECT * FROM mcp_server_revisions WHERE server_id=%s AND rev=2", (SID,))
    baseline = await db.fetch_one("SELECT * FROM mcp_server_revisions WHERE server_id=%s AND rev=1", (SID,))
    CHECKS.ok("운영 판은 1번(baseline), 후보는 재검사 중", baseline["status"] == "current" and baseline["origin"] == "baseline"
              and str(baseline["scan_intake_id"]) == original and revision["status"] == "scanning" and revision["from_commit"] == A)

    with patch.object(upstream_watch, "ls_remote", AsyncMock(return_value={**parsed, "tags": {"v9.0.0": C}})), \
            patch.object(upstream_watch, "compare", AsyncMock(return_value=("behind", 0))):
        older = await upstream_watch.check_server(target)
    CHECKS.ok("운영 커밋보다 오래된 태그는 후보로 올리지 않음", older["created"] is None and older["message"] == "새 커밋 없음", older=older)
    with patch.object(upstream_watch, "ls_remote", AsyncMock(return_value=parsed)),             patch.object(upstream_watch, "compare", AsyncMock(return_value=("diverged", 1))):
        diverged = await upstream_watch.check_server({**target, "server_id": SID})
    CHECKS.ok("갈라진 릴리스 브랜치의 태그도 후보로 올리지 않음(:443 실측 2026.8.31)", diverged["created"] is None, diverged=diverged)

    async def history(_repo, _base, head):
        return {"1" * 40: ("ahead", 2), "2" * 40: ("ahead", 9)}.get(head, ("behind", 0))
    with patch.object(upstream_watch, "compare", side_effect=history):
        picked = await upstream_watch.newest_ahead(REPO, A, {"2026.1.14": "1" * 40, "2025.12.1": "3" * 40, "v2.4.2": "2" * 40})
    CHECKS.ok("달력 판본에서 의미 판본으로 바뀐 저장소: 번호가 아니라 운영 커밋보다 가장 앞선 판을 고름", picked == ("2" * 40, "v2.4.2"), picked=picked)
    with patch.object(upstream_watch, "ls_remote", AsyncMock(return_value={**parsed, "tags": {"v1.11.0": C}})),             patch.object(upstream_watch, "compare", AsyncMock(return_value=("ahead", 5))):
        crowded = await upstream_watch.check_server(target)
    CHECKS.ok("열린 판 갱신은 서버당 하나: 검토 중인 판이 있으면 더 새 커밋은 기다림",
              crowded["created"] is None and "2번" in crowded["message"], crowded=crowded)

    from app import agent_service
    listed = await agent_service.intake_rows({"principal": "root-sr", "user_id": "root", "roles": ["admin"]})
    CHECKS.ok("재검사 신청은 도입 신청 목록에 나오지 않음", all(str(r["id"]) != str(shadow["id"]) for r in listed))
    CHECKS.ok("재검사 신청은 일반 도입 승인으로 처리할 수 없음",
              await refused(agent_service.approval_row(shadow["id"], {"principal": "root-sr", "user_id": "root"}), 409))

    await db.execute("UPDATE mcp_intake_requests SET status='VALIDATED', commit_sha=%s, validated_at=now() WHERE id=%s", (B, shadow["id"]))
    waiting = await upstream_watch.pending()
    CHECKS.ok("검사가 끝난 판은 후보가 되어 처리할 일에 오름",
              [(i["server_id"], i["rev"], i["from_commit"], i["to_commit"]) for i in waiting["items"]] == [(SID, 2, A, B)]
              and waiting["items"][0]["compare_url"] == f"{REPO}/compare/{A}...{B}", waiting=waiting)

    with patch.object(upstream_watch, "ls_remote", AsyncMock(return_value=parsed)):
        asked = await upstream_watch.request_revision(target, "emp-other")
        latest = await upstream_watch.request_revision(target, "emp-other", ref=A)
    CHECKS.ok("직원이 같은 저장소를 신청하면 판 갱신 요청(이미 연 판)으로 답함",
              asked["kind"] == "revision-request" and asked["rev"] == 2 and asked["server_id"] == SID, asked=asked)
    CHECKS.ok("운영 판과 같은 커밋 요청은 최신 판이라고 답함", latest["rev"] is None and "최신" in latest["message"], latest=latest)

    CHECKS.ok("검토 대기가 아닌 판은 채택할 수 없음", await refused(source_revisions.adopt(
        SID, 1, "운영 판 채택", {}, {"principal": "root-sr", "user_id": "root"}, None), 409))

    await source_revisions.reject(SID, 2, "검사 범위 밖 변경이 많음", {"principal": "root-sr"})
    rejected = await db.fetch_one("SELECT r.status, i.status AS intake FROM mcp_server_revisions r JOIN mcp_intake_requests i "
                                  "ON i.id=r.scan_intake_id WHERE r.server_id=%s AND r.rev=2", (SID,))
    with patch.object(upstream_watch, "ls_remote", AsyncMock(return_value=parsed)), \
            patch.object(upstream_watch, "compare", AsyncMock(return_value=("ahead", 3))):
        after = await upstream_watch.check_server(target)
    CHECKS.ok("거부한 판은 거부·재검사 신청도 거부, 감시가 다시 올리지 않음",
              rejected == {"status": "rejected", "intake": "REJECTED"} and after["created"] is None, rejected=rejected, after=after)

    with patch.object(upstream_watch, "ls_remote", AsyncMock(return_value={**parsed, "tags": {"v3.0.0": D}})), \
            patch.object(upstream_watch, "compare", AsyncMock(return_value=("ahead", 3))):
        third = await upstream_watch.check_server(target)
    await db.execute("UPDATE mcp_server_revisions SET status='candidate', requested_by='emp-ind' WHERE server_id=%s AND rev=%s",
                     (SID, third["created"]))
    CHECKS.ok("판 갱신을 요청한 본인은 채택할 수 없음(root 단독 운영 예외 밖)", await refused(source_revisions.adopt(
        SID, third["created"], "본인 채택 시도", {}, {"principal": "emp-ind", "user_id": "emp-ind"}, None), 403))
    await source_revisions.promote(SID, third["created"], "root-sr", "새 판 채택", 4, "revision-adopt", "approved", None,
                                   {"rev": third["created"]}, tools={"added": ["now"], "removed": [], "changed": [], "server_version": "2.0"},
                                   replaced_version="1.0")
    rows = {r["rev"]: r for r in await db.fetch_all("SELECT * FROM mcp_server_revisions WHERE server_id=%s", (SID,))}
    CHECKS.ok("채택하면 운영 판이 이전 판(7일 보존, 그때 판본 기록)이 되고 새 판이 운영 판",
              rows[third["created"]]["status"] == "current" and rows[1]["status"] == "previous"
              and timedelta(days=6) < rows[1]["keep_until"] - datetime.now(UTC) <= timedelta(days=7)
              and rows[1]["tools"] == {"server_version": "1.0"} and rows[third["created"]]["tools"]["added"] == ["now"])
    CHECKS.ok("되돌릴 때 쓸 이전 판의 서버 판본", await source_revisions.previous_version(SID, 1) == "1.0")

    probe_row = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE revision_server_id=%s AND commit_sha IS NULL LIMIT 1", (SID,))
    await db.execute("UPDATE mcp_intake_requests SET evidence=evidence || %s WHERE id=%s",
                     (Jsonb({"revision_probe": {"manifest": {"server_id": "x"}, "signature": "s"}}), probe_row["id"]))
    runtime = {"servers": {SID: {"local": {"observer_device": "dev-sr"}}},
               "contracts": {SID: {"tools": {"get_time": registry.tool_hashes({"description": "지금 시각", "input_schema": {"type": "object"}}),
                                             "old_tool": registry.tool_hashes({"description": "옛 도구", "input_schema": {"type": "object"}})}}}}
    seen = {"tools": [{"name": "get_time", "description": "지금 시각을 알려 줍니다", "input_schema": {"type": "object"}},
                      {"name": "convert", "description": "시간대 변환", "input_schema": {"type": "object"}}], "version": "2.1"}
    with patch.object(registry, "runtime", return_value=runtime), \
            patch.object(local_jobs, "applicant_device", AsyncMock(return_value="dev-now")) as rebound, \
            patch.object(local_jobs, "local_block", side_effect=lambda m, s, d, sid: {"manifest": m, "server": sid, "device": d}), \
            patch.object(local_jobs, "approve_manifest", AsyncMock()) as approved, \
            patch.object(upstream, "discover", AsyncMock(return_value=seen)) as discovered:
        observed = await source_revisions.probe(SID, str(probe_row["id"]))
    CHECKS.ok("채택 전 관찰은 서버 ID가 아니라 후보 자신의 ID로", discovered.await_args.args[0] != local_jobs.PREFIX + SID
              and approved.await_args.args[0]["server"] != SID)
    CHECKS.ok("관찰은 신청자의 지금 활성 PC로(재설치로 바뀐 기기에 다시 묶음)",
              rebound.await_args.args[0] == "emp-sr" and approved.await_args.args[0]["device"] == "dev-now")
    CHECKS.ok("관찰 결과로 바뀐·새·사라진 도구와 서버 판본을 냄",
              set(observed["definitions"]) == {"convert", "get_time"} and
              {k: observed[k] for k in ("version", "tools")} == {"version": "2.1", "tools": {"added": ["convert"], "removed": ["old_tool"], "changed": ["get_time"]}}, observed=observed)
    with patch.object(registry, "runtime", return_value=runtime), \
            patch.object(local_jobs, "applicant_device", AsyncMock(return_value="dev-now")), \
            patch.object(local_jobs, "local_block", side_effect=lambda m, s, d, sid: {"manifest": m}), \
            patch.object(local_jobs, "approve_manifest", AsyncMock()), \
            patch.object(upstream, "discover", AsyncMock(side_effect=RuntimeError("prepare failed"))):
        try:
            await source_revisions.probe(SID, str(probe_row["id"]))
            kept = False
        except ValueError as exc:
            kept = "운영 판을 그대로" in str(exc)
    CHECKS.ok("관찰 PC에서 새 판이 시작되지 않으면 전환하지 않음", kept)

    events = {r["kind"] for r in await db.fetch_all("SELECT kind FROM approval_events WHERE target_id=%s", (SID,))}
    CHECKS.ok("감사 원장에 후보·거부·채택 기록", {"revision-candidate", "revision-reject", "revision-adopt"} <= events, events=sorted(events))
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
