"""상류 감시: 승인된 소스(PC 실행) MCP의 새 태그·커밋을 같은 서버 ID의 후보 판으로 올린다.

새 커밋은 검사용 도입 신청(revision_server_id가 채워진 행)으로 도입 검증 워커에 맡기고, 검사가 끝나면
통과한 것만 후보 판(candidate)이 된다. 운영 판(current)은 그동안 PC에 그대로 내려간다.
이 모듈은 DB와 공개 저장소 조회만 한다. 서명·내부 저장소 게시·등록부 교체는 source_revisions.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
from psycopg.types.json import Jsonb

from . import db, review

LOG = logging.getLogger(__name__)
INTERVAL_SECONDS = float(os.getenv("MINT_UPSTREAM_WATCH_HOURS", "6")) * 3600
LOOP_SECONDS = 60
KEEP_DAYS = 7
SHA = re.compile(r"[0-9a-f]{40}")
SEMVER = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?$")  # 사전 배포 표기(-rc1 등)가 붙은 태그는 고르지 않는다
OPEN = ("scanning", "candidate", "current", "previous")
GRADE_TEXT = {"trusted": "평판 높음", "review": "평판 검토 필요", "failed": "악성 패키지 기록 있음",
              "unknown": "확인하지 못한 평판 항목 있음"}


# ── 공개 저장소 조회 (git ls-remote와 같은 smart HTTP 광고, API 한도 없음) ─────────────────────

def parse_advertisement(data: bytes) -> dict:
    refs: dict[str, str] = {}
    symref = None
    i = 0
    while i + 4 <= len(data):
        size = int(data[i:i + 4], 16)
        if size == 0:
            i += 4
            continue
        line = data[i + 4:i + size].decode("utf-8", "replace")
        i += size
        if line.startswith("#"):
            continue
        body, _, caps = line.partition("\0")
        sha, _, ref = body.rstrip("\n").partition(" ")
        if not SHA.fullmatch(sha):
            continue
        refs[ref] = sha
        if found := re.search(r"symref=HEAD:refs/heads/(\S+)", caps):
            symref = found.group(1)
    tags: dict[str, str] = {}
    for ref, sha in refs.items():
        if ref.startswith("refs/tags/"):
            name = ref[10:]
            if name.endswith("^{}"):
                tags[name[:-3]] = sha  # 주석 태그는 가리키는 커밋을 쓴다
            else:
                tags.setdefault(name, sha)
    heads = {ref[11:]: sha for ref, sha in refs.items() if ref.startswith("refs/heads/")}
    return {"head": refs.get("HEAD"), "branch": symref, "heads": heads, "tags": tags}


async def ls_remote(repository_url: str) -> dict:
    if not repository_url.startswith("https://github.com/"):
        raise ValueError("GitHub 저장소만 확인합니다.")
    async with httpx.AsyncClient(timeout=20, follow_redirects=True, max_redirects=3) as client:
        response = await client.get(repository_url.rstrip("/") + ".git/info/refs", params={"service": "git-upload-pack"},
                                    headers={"User-Agent": "git/2.45.0"})
    response.raise_for_status()
    return parse_advertisement(response.content)


def newest_tag(tags: dict) -> tuple[str, str] | None:
    found = [(tuple(int(p or 0) for p in m.groups()), name) for name in tags if (m := SEMVER.match(name))]
    return (tags[max(found)[1]], max(found)[1]) if found else None


def pick_target(info: dict, mode: str) -> tuple[str, str] | None:
    """(커밋, 표시 이름). tags는 가장 새 안정 태그, head는 기본 브랜치의 끝."""
    if mode == "head":
        return (info["head"], info.get("branch") or "HEAD") if info.get("head") else None
    return newest_tag(info["tags"])


def resolve_ref(info: dict, ref: str) -> tuple[str, str] | None:
    if SHA.fullmatch(ref):
        return ref, ref[:12]
    for group in ("tags", "heads"):
        if ref in info[group]:
            return info[group][ref], ref
    return None


async def compare(repository_url: str, base: str, head: str) -> tuple[str, int]:
    """(ahead · behind · identical · diverged, commits ahead) from GitHub's compare; ("unknown", 0) when it does not
    answer (rate limit, network)."""
    path = repository_url.removeprefix("https://github.com/").strip("/")
    try:
        async with httpx.AsyncClient(timeout=15, headers={"Accept": "application/vnd.github+json"}) as client:
            response = await client.get(f"https://api.github.com/repos/{path}/compare/{base}...{head}")
        if response.status_code == 200:
            body = response.json()
            return str(body.get("status") or "unknown"), int(body.get("ahead_by") or 0)
    except (httpx.HTTPError, ValueError, TypeError):
        pass
    return "unknown", 0


async def order(repository_url: str, base: str, head: str) -> str:
    return (await compare(repository_url, base, head))[0]


def tag_candidates(tags: dict, per_scheme: int = 2) -> list[tuple[str, str]]:
    """The highest stable tags of each numbering scheme (calendar 2026.1.14, semantic 2.4.2): a project that moved from
    one to the other has its newest release in the scheme with the smaller numbers."""
    schemes: dict[bool, list] = {}
    for name in tags:
        if found := SEMVER.match(name):
            numbers = tuple(int(p or 0) for p in found.groups())
            schemes.setdefault(numbers[0] >= 1900, []).append((numbers, name))
    return [(tags[name], name) for group in schemes.values() for _, name in sorted(group, reverse=True)[:per_scheme]]


async def newest_ahead(repository_url: str, current: str, tags: dict) -> tuple[str, str] | None:
    """The release furthest ahead of the running commit (the most recent by history, whatever its number). Without
    GitHub's answer it is the highest version, and the check before proposing stays the same."""
    best, known = None, False
    for sha, name in tag_candidates(tags):
        status, ahead = (("identical", 0) if sha == current else await compare(repository_url, current, sha))
        known = known or status != "unknown"
        if status == "ahead" and (best is None or ahead > best[0]):
            best = (ahead, sha, name)
    if best:
        return best[1], best[2]
    return None if known else newest_tag(tags)


def compare_url(repository_url: str, old: str | None, new: str) -> str | None:
    if old and repository_url.startswith("https://github.com/"):
        return f"{repository_url.rstrip('/')}/compare/{old}...{new}"
    return None


# ── 감시 대상과 설정 ───────────────────────────────────────────────────────────────────────

async def global_mode() -> str:
    row = await db.fetch_one("SELECT value FROM gateway_settings WHERE key='upstream_watch_mode'")
    value = (row or {}).get("value") or os.getenv("MINT_UPSTREAM_WATCH_MODE", "tags")
    return value if value in ("tags", "head") else "tags"


async def mode_of(server_id: str) -> str:
    """서버별 값이 있으면 그것을, 없으면 전역 설정을 쓴다."""
    row = await db.fetch_one("SELECT mode FROM upstream_watch_state WHERE server_id=%s", (server_id,))
    return (row or {}).get("mode") or await global_mode()


async def set_mode(server_id: str, mode: str, actor: str) -> dict:
    if mode not in ("tags", "head"):
        raise ValueError("감시 방식은 tags 또는 head입니다.")
    if not await server(server_id):
        raise LookupError(server_id)
    before = await mode_of(server_id)
    await db.execute(
        """INSERT INTO upstream_watch_state(server_id, mode) VALUES (%s,%s)
           ON CONFLICT (server_id) DO UPDATE SET mode=EXCLUDED.mode""", (server_id, mode))
    await review.record_event("revision-watch", "recorded", "server", server_id, actor,
                              scope={"mode": mode, "previous_mode": before})
    return {"ok": True, "mode": mode}


SOURCE_SERVERS = """SELECT a.server_id, a.intake_id, a.observer_device, a.expires_at, a.signature_generation,
                           s.display_name, i.commit_sha, i.submitted_by, i.repository_url, i.repository_path,
                           i.risk_input, i.requested_tools, i.evidence, i.purpose, i.exit_terms, i.requested_transport
                      FROM local_approvals a JOIN mcp_servers s ON s.id=a.server_id
                      JOIN mcp_intake_requests i ON i.id=a.intake_id
                     WHERE NOT a.revoked AND a.observed AND s.status<>'DISABLED'
                       AND COALESCE(s.lifecycle,'OPERATING')='OPERATING'
                       AND i.intake_kind='repository' AND i.status='APPROVED' AND i.commit_sha IS NOT NULL"""


async def server(server_id: str) -> dict | None:
    return await db.fetch_one(SOURCE_SERVERS + " AND a.server_id=%s", (server_id,))


async def existing_server(repository_url: str, repository_path: str) -> dict | None:
    """이 저장소·경로로 이미 승인되어 운영 중인 소스 서버. 직원의 같은 신청은 새 서버가 아니라 판 갱신 요청이 된다."""
    return await db.fetch_one(
        SOURCE_SERVERS + " AND lower(i.repository_url)=lower(%s) AND i.repository_path=%s ORDER BY a.server_id LIMIT 1",
        (repository_url, repository_path or ""))


async def seed(target: dict) -> None:
    """운영 중인 서버의 지금 판을 1번 판으로 둔다(이미 판 기록이 있으면 그대로)."""
    await db.execute(
        """INSERT INTO mcp_server_revisions(server_id, rev, status, origin, commit_sha, ref, scan_intake_id, requested_by, generation)
           SELECT %s,1,'current','baseline',%s,%s,%s,%s,%s
            WHERE NOT EXISTS (SELECT 1 FROM mcp_server_revisions WHERE server_id=%s)""",
        (target["server_id"], target["commit_sha"], target["commit_sha"][:12], target["intake_id"], target["submitted_by"],
         target["signature_generation"], target["server_id"]))


# ── 후보 판 만들기 ─────────────────────────────────────────────────────────────────────────

async def open_revision(target: dict, commit: str, ref: str, *, origin: str, requested_by: str | None) -> dict:
    """같은 커밋의 판이 없을 때만 만든다. 이미 있으면 그 판을 돌려준다(retry: 사람이 직접 연 경우 실패·거부된 판도 다시 연다)."""
    server_id = target["server_id"]
    async with db.transaction() as connection:
        await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("revision:" + server_id,))
        await seed(target)
        rows = await db.fetch_all("SELECT rev, status, commit_sha FROM mcp_server_revisions WHERE server_id=%s ORDER BY rev DESC",
                                  (server_id,), connection=connection)
        current = next(r for r in rows if r["status"] == "current")
        if commit == current["commit_sha"]:
            return {"created": None, "rev": current["rev"], "same": True}
        same = [r for r in rows if r["commit_sha"] == commit]
        blocking = [r for r in same if r["status"] in OPEN or (origin == "watch" and r["status"] in ("failed", "rejected", "expired"))]
        if blocking:
            return {"created": None, "rev": blocking[0]["rev"], "status": blocking[0]["status"]}
        waiting = [r for r in rows if r["status"] in ("scanning", "candidate")]
        if waiting:
            return {"created": None, "rev": waiting[0]["rev"], "status": waiting[0]["status"], "open": True}
        shadow, rev = uuid4(), rows[0]["rev"] + 1
        evidence = {"revalidation_commit": commit}
        if (target["evidence"] or {}).get("supplier_reputation"):
            evidence["supplier_reputation"] = target["evidence"]["supplier_reputation"]
        # The running revision's applicant stays the applicant: the candidate is observed on their PC and the rule that
        # nobody approves their own request keeps applying. Who asked for this revision is the revision's requested_by.
        applicant = target["submitted_by"]
        await connection.execute(
            """INSERT INTO mcp_intake_requests(id, submitted_by, display_name, repository_url, repository_path, requested_transport,
                   purpose, status, intake_kind, risk_input, requested_tools, exit_terms, evidence, revision_server_id,
                   local_observer_device)
               VALUES (%s,%s,%s,%s,%s,%s,%s,'VALIDATION_QUEUED','repository',%s,%s,%s,%s,%s,%s)""",
            (shadow, applicant, target["display_name"], target["repository_url"], target["repository_path"],
             target.get("requested_transport") or "stdio", target.get("purpose") or f"판 갱신 검사 {commit[:12]}",
             Jsonb(target["risk_input"] or {}), Jsonb(target["requested_tools"] or []), Jsonb(target.get("exit_terms") or {}),
             Jsonb(evidence), server_id, target["observer_device"]))
        await connection.execute(
            """INSERT INTO mcp_server_revisions(server_id, rev, status, origin, commit_sha, from_commit, ref, compare_url,
                   scan_intake_id, scan, requested_by)
               VALUES (%s,%s,'scanning',%s,%s,%s,%s,%s,%s,%s,%s)""",
            (server_id, rev, origin, commit, current["commit_sha"], ref, compare_url(target["repository_url"], current["commit_sha"], commit),
             shadow, Jsonb({"status": "running", "summary": "재검사 중", "critical": [], "diff": {"added": [], "removed": []}}),
             requested_by))
        await review.record_event("revision-candidate", "recorded", "server", server_id, requested_by or "system", applicant=applicant,
                                  scope={"rev": rev, "commit_sha": commit, "ref": ref, "origin": origin,
                                         "from_commit": current["commit_sha"]}, connection=connection)
    return {"created": rev, "rev": rev, "status": "scanning", "ref": ref}


async def check_server(target: dict, *, origin: str = "watch", actor: str | None = None) -> dict:
    """상류를 한 번 보고 새 커밋이 있으면 후보 판을 만든다. 결과 문구는 서버별 감시 상태에도 남는다."""
    server_id = target["server_id"]
    try:
        mode = await mode_of(server_id)
        info = await ls_remote(target["repository_url"])
        picked = (await newest_ahead(target["repository_url"], target["commit_sha"], info["tags"]) if mode == "tags" and info["tags"]
                  else pick_target(info, mode))
        if not picked:
            result = {"created": None, "status": "none", "message": "새 커밋 없음" if mode == "tags" and info["tags"]
                      else "확인할 태그가 없습니다." if mode == "tags" else "기본 브랜치를 찾지 못했습니다."}
        elif picked[0] != target["commit_sha"] and (state := await order(target["repository_url"], target["commit_sha"], picked[0])) != "ahead":
            # Only a commit after the running one is a newer revision. A release tag on a branch that diverged from it
            # (monorepos tag release branches) is not, and without GitHub's answer the check waits for the next round.
            result = {"created": None, "status": "none",
                      "message": "GitHub 비교를 받지 못해 다음 확인 때 다시 봅니다" if state == "unknown" else "새 커밋 없음"}
        else:
            made = await open_revision(target, *picked, origin=origin, requested_by=actor)
            if made.get("same"):
                result = {"created": None, "status": "none", "message": "새 커밋 없음"}
            elif made["created"]:
                result = {"created": made["created"], "status": "scanning", "message": f"새 커밋 {picked[1]}을 재검사합니다"}
            elif made.get("open"):
                result = {"created": None, "status": "none", "message": f"열린 판 갱신 {made['rev']}번을 먼저 처리하세요"}
            else:
                result = {"created": None, "status": "none", "message": f"{picked[1]}은 이미 {made['rev']}번 판으로 다루고 있습니다"}
    except (httpx.HTTPError, ValueError) as exc:
        result = {"created": None, "status": "none", "message": f"확인 실패: {type(exc).__name__}"}
    await db.execute(
        """INSERT INTO upstream_watch_state(server_id, last_checked_at, last_result) VALUES (%s,now(),%s)
           ON CONFLICT (server_id) DO UPDATE SET last_checked_at=now(), last_result=EXCLUDED.last_result""",
        (server_id, result["message"]))
    return result


async def request_revision(target: dict, requested_by: str, ref: str | None = None) -> dict:
    """직원의 같은 저장소 신청: 그 서버의 판 갱신 요청. 요청한 커밋(없으면 가장 새 태그, 태그가 없으면 기본 브랜치 끝)을 검사한다."""
    base = {"kind": "revision-request", "server_id": target["server_id"], "display_name": target["display_name"]}
    try:
        info = await ls_remote(target["repository_url"])
    except (httpx.HTTPError, ValueError) as exc:
        raise RuntimeError(f"상류 저장소를 확인하지 못했습니다: {type(exc).__name__}") from exc
    picked = ((resolve_ref(info, ref) if ref else None)
              or (await newest_ahead(target["repository_url"], target["commit_sha"], info["tags"]) if info["tags"] else None)
              or pick_target(info, "head"))
    if not picked:
        raise RuntimeError("검사할 커밋을 찾지 못했습니다.")
    made = await open_revision(target, *picked, origin="request", requested_by=requested_by)
    if made.get("same"):
        return {**base, "rev": None, "message": "이미 최신 승인 판을 쓰고 있습니다."}
    return {**base, "rev": made["rev"], "message": "이미 승인된 서버입니다. 새 판 검토를 관리자에게 요청했습니다."}


# ── 검사 결과 거두기 ───────────────────────────────────────────────────────────────────────

async def counts_of(intake: dict) -> dict:
    reports = await review.intake_reports(intake)
    return {name: sum(int(r[f"{name}_count"] or 0) for r in reports) for name in ("critical", "high", "medium")}


async def findings_of(intake: dict) -> dict:
    found = {}
    for report in await review.intake_reports(intake):
        for item in (report["summary"] or {}).get("findings", []):
            if not item.get("out_of_scope"):
                found.setdefault(str(item.get("id")), {"key": str(item.get("id")), "title": str(item.get("title") or "")[:200],
                                                       "severity": item.get("severity")})
    return found


async def snapshot(shadow: dict, baseline: dict | None) -> tuple[str, dict, dict]:
    """(판 상태, scan, reputation). 검사를 끝내지 못했거나 악성 패키지가 있으면 failed."""
    evidence = shadow["evidence"] or {}
    grade = (evidence.get("reputation_summary") or {}).get("grade")
    reputation = {"level": grade or "unknown", "summary": GRADE_TEXT.get(grade, GRADE_TEXT["unknown"])}
    if shadow["status"] in ("FAILED", "REJECTED") or grade == "failed":
        note = "악성 패키지 기록이 있어 후보에서 뺐습니다." if grade == "failed" else (shadow.get("review_note") or "재검사를 끝내지 못했습니다.")
        return "failed", {"status": "failed", "summary": note[:300], "critical": [], "diff": {"added": [], "removed": []}}, reputation
    now_found = await findings_of(shadow)
    before = await findings_of(baseline) if baseline else {}
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    rank = lambda f: (order.get(f["severity"], 3), f["key"])  # noqa: E731
    added = sorted((f for k, f in now_found.items() if k not in before), key=rank)[:100]
    removed = sorted((f for k, f in before.items() if k not in now_found), key=rank)[:100]
    critical = [{"key": f["key"], "title": f["title"]} for f in sorted(now_found.values(), key=rank) if f["severity"] == "CRITICAL"]
    counts = await counts_of(shadow)
    summary = (f"치명적 {counts['critical']} · 높음 {counts['high']} · 보통 {counts['medium']}"
               f" · 이전 판보다 새 발견 {len(added)}건, 해소 {len(removed)}건")
    return "candidate", {"status": "passed", "summary": summary, "critical": critical, "counts": counts,
                         "diff": {"added": added, "removed": removed}}, reputation


async def settle() -> None:
    """검사가 끝난 판을 후보(또는 실패)로 옮기고, 보존 기간이 지난 이전 판을 만료시킨다."""
    await db.execute("UPDATE mcp_server_revisions SET status='expired' WHERE status='previous' AND keep_until<now()")
    for rev in await db.fetch_all(
            """SELECT r.server_id, r.rev, r.scan_intake_id FROM mcp_server_revisions r
                 JOIN mcp_intake_requests i ON i.id=r.scan_intake_id
                WHERE r.status='scanning' AND i.status IN ('VALIDATED','HOLD','FAILED','REJECTED')"""):
        shadow = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s", (rev["scan_intake_id"],))
        current = await db.fetch_one(
            """SELECT i.* FROM mcp_server_revisions c JOIN mcp_intake_requests i ON i.id=c.scan_intake_id
                WHERE c.server_id=%s AND c.status='current'""", (rev["server_id"],))
        status, scan, reputation = await snapshot(shadow, current)
        await db.execute("UPDATE mcp_server_revisions SET status=%s, scan=%s, reputation=%s WHERE server_id=%s AND rev=%s AND status='scanning'",
                         (status, Jsonb(scan), Jsonb(reputation), rev["server_id"], rev["rev"]))


async def check_due() -> None:
    for target in await db.fetch_all(SOURCE_SERVERS):
        state = await db.fetch_one("SELECT last_checked_at FROM upstream_watch_state WHERE server_id=%s", (target["server_id"],))
        last = (state or {}).get("last_checked_at")
        if last is None or datetime.now(UTC) - last >= timedelta(seconds=INTERVAL_SECONDS):
            await seed(target)
            await check_server(target)


async def watch() -> None:
    while True:
        try:
            await settle()
            await check_due()
        except Exception:
            LOG.exception("upstream watch failed")
        await asyncio.sleep(LOOP_SECONDS)


# ── 화면용 조회 ────────────────────────────────────────────────────────────────────────────

def _item(row: dict) -> dict:
    return {"rev": row["rev"], "status": row["status"], "origin": row["origin"], "commit_sha": row["commit_sha"], "ref": row["ref"],
            "compare_url": row["compare_url"], "created_at": row["created_at"].isoformat(), "requested_by": row["requested_by"],
            "decided_by": row["decided_by"], "decided_at": row["decided_at"].isoformat() if row["decided_at"] else None,
            "decision_reason": row["decision_reason"], "keep_until": row["keep_until"].isoformat() if row["keep_until"] else None,
            "scan": row["scan"], "reputation": row["reputation"], "tools": row["tools"]}


async def pending() -> dict:
    await settle()
    rows = await db.fetch_all(
        """SELECT r.*, s.display_name FROM mcp_server_revisions r JOIN mcp_servers s ON s.id=r.server_id
            WHERE r.status='candidate' ORDER BY r.created_at DESC""")
    return {"items": [{"server_id": r["server_id"], "display_name": r["display_name"], "rev": r["rev"], "from_commit": r["from_commit"],
                       "to_commit": r["commit_sha"], "ref": r["ref"], "compare_url": r["compare_url"], "origin": r["origin"],
                       "requested_by": r["requested_by"], "created_at": r["created_at"].isoformat(),
                       "critical": len((r["scan"] or {}).get("critical") or [])} for r in rows]}


async def server_view(server_id: str) -> dict:
    target = await server(server_id)
    if not target:
        raise LookupError(server_id)
    await seed(target)
    await settle()
    state = await db.fetch_one("SELECT last_checked_at, last_result FROM upstream_watch_state WHERE server_id=%s", (server_id,)) or {}
    rows = await db.fetch_all("SELECT * FROM mcp_server_revisions WHERE server_id=%s ORDER BY rev DESC", (server_id,))
    last = state.get("last_checked_at")
    return {"server_id": server_id, "display_name": target["display_name"], "repo_url": target["repository_url"],
            "watch": {"mode": await mode_of(server_id), "last_checked_at": last.isoformat() if last else None,
                      "last_result": state.get("last_result") or "아직 확인하지 않았습니다"},
            "revisions": [_item(r) for r in rows]}
