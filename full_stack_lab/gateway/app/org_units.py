"""Organisation units: who belongs where, which approved servers each unit may use, and per-unit stops.

A unit is flat (no parents) and every account belongs to at most one. Permission is decided by the unit's id;
its name is for display, and records keep the id and name they had when written. An approval made for units
holds their ids (server_org_audiences, mirrored in the registry as allowed_org_ids); the registry's principal
list for such a server is worked out from the current members whenever membership changes, and the final
dispatch check and local runs read the current membership from the database, so a move takes effect on the
next call even before the registry has been rewritten.
"""
from __future__ import annotations

import re
import uuid

from . import db, review

NAME = re.compile(r"\S(?:.{0,78}\S)?")
# The SQL form of " ".join(name.split()): trimmed, inner runs of white space as one space.
SPACED = "regexp_replace(btrim({}), '\\s+', ' ', 'g')"


def clean(name: str) -> str:
    value = " ".join((name or "").split())
    if not NAME.fullmatch(value) or len(value) < 2:
        raise ValueError("조직 이름은 2~80자로 적으세요.")
    return value


async def migrate_departments(actor: str = "install", extra_names: list[str] | None = None) -> int:
    """Earlier installs kept a free-text department per account. Each distinct name becomes a unit once, and its
    accounts and open invitations point at it; so do names that only earlier approvals hold (extra_names, from the
    registry). Re-running changes nothing. Both the console and the gateway run it before reading unit approvals."""
    created = 0
    async with db.transaction() as connection:
        await connection.execute("SELECT pg_advisory_xact_lock(hashtext('org-units-migrate'))")
        names = {" ".join(n.split()) for n in (extra_names or []) if n and n.strip()} | {" ".join(r["name"].split()) for r in await (await connection.execute(
            """SELECT department AS name FROM principals WHERE NULLIF(btrim(department), '') IS NOT NULL AND org_unit_id IS NULL
               UNION SELECT department FROM account_invitations
                WHERE NULLIF(btrim(department), '') IS NOT NULL AND org_unit_id IS NULL
                  AND consumed_at IS NULL AND revoked_at IS NULL""")).fetchall()}
        for name in sorted(n for n in names if 2 <= len(n) <= 80):
            row = await (await connection.execute(
                "SELECT id FROM org_units WHERE lower(name)=lower(%s) AND status='active'", (name,))).fetchone()
            if not row:
                row = await (await connection.execute(
                    "INSERT INTO org_units(name, created_by) VALUES (%s, %s) RETURNING id", (name, actor))).fetchone()
                created += 1
            await connection.execute(
                f"""UPDATE principals SET org_unit_id=%s, department=%s
                     WHERE org_unit_id IS NULL AND lower({SPACED.format('department')})=lower(%s)""", (row["id"], name, name))
            await connection.execute(
                f"""UPDATE account_invitations SET org_unit_id=%s
                     WHERE org_unit_id IS NULL AND lower({SPACED.format('department')})=lower(%s)""", (row["id"], name))
    return created


async def units(include_retired: bool = False) -> list[dict]:
    rows = await db.fetch_all(
        """SELECT u.id, u.name, u.status, u.created_by, u.created_at, u.updated_at,
                  (SELECT count(*) FROM principals p WHERE p.org_unit_id=u.id AND p.status='active') AS members,
                  (SELECT count(*) FROM principals p WHERE p.org_unit_id=u.id AND p.status NOT IN ('active','deleted')) AS inactive_members,
                  (SELECT count(*) FROM server_org_audiences g WHERE g.org_unit_id=u.id) AS org_servers,
                  (SELECT count(*) FROM org_server_suspensions s WHERE s.org_unit_id=u.id AND s.resumed_at IS NULL) AS suspended_servers,
                  (SELECT count(*) FROM endpoint_agents e JOIN principals p ON p.token=e.owner_token
                     WHERE p.org_unit_id=u.id AND e.status='active' AND e.device_epoch IS NOT NULL) AS devices
             FROM org_units u WHERE %s OR u.status='active' ORDER BY u.status, lower(u.name)""", (include_retired,))
    return [{**r, "id": str(r["id"])} for r in rows]


async def unit(org_id: str, connection=None) -> dict | None:
    return await db.fetch_one("SELECT * FROM org_units WHERE id=%s::uuid", (org_id,), connection=connection)


async def create(name: str, actor: str) -> dict:
    name = clean(name)
    async with db.transaction() as connection:
        if await (await connection.execute(
                "SELECT 1 FROM org_units WHERE lower(name)=lower(%s) AND status='active'", (name,))).fetchone():
            raise ValueError("같은 이름의 조직이 있습니다.")
        row = await (await connection.execute(
            "INSERT INTO org_units(name, created_by) VALUES (%s, %s) RETURNING *", (name, actor))).fetchone()
        await review.record_event("org-unit-create", "recorded", "org-unit", str(row["id"]), actor,
                                  scope={"name": name}, connection=connection)
    return {**row, "id": str(row["id"])}


async def rename(org_id: str, name: str, actor: str) -> dict:
    """A new name for the same unit: its id, members and approvals stay. Accounts show the new name; records keep
    the name they were written with."""
    name = clean(name)
    async with db.transaction() as connection:
        row = await (await connection.execute(
            "SELECT * FROM org_units WHERE id=%s::uuid AND status='active' FOR UPDATE", (org_id,))).fetchone()
        if not row:
            raise LookupError("활성 조직이 아닙니다.")
        if await (await connection.execute(
                "SELECT 1 FROM org_units WHERE lower(name)=lower(%s) AND status='active' AND id<>%s::uuid", (name, org_id))).fetchone():
            raise ValueError("같은 이름의 조직이 있습니다.")
        # Policy rules match principal.department by name: a rename would silently stop them matching.
        used = await (await connection.execute(
            """SELECT DISTINCT r->>'name' AS rule FROM policy_editor_state e,
                      jsonb_array_elements(COALESCE(e.active->'rules','[]'::jsonb) || COALESCE(e.draft->'rules','[]'::jsonb)) r,
                      jsonb_array_elements(r->'when') c
                WHERE c->>'field'='principal.department' AND lower(c->>'value')=lower(%s)""", (row["name"],))).fetchall()
        if used:
            raise ValueError("정책 규칙이 이 조직 이름을 조건으로 씁니다: " + ", ".join(r["rule"] for r in used)
                             + ". 정책 편집에서 조건을 바꾼 뒤 이름을 변경하세요.")
        await connection.execute("UPDATE org_units SET name=%s, updated_at=now() WHERE id=%s::uuid", (name, org_id))
        await connection.execute("UPDATE principals SET department=%s WHERE org_unit_id=%s::uuid", (name, org_id))
        await connection.execute(
            "UPDATE account_invitations SET department=%s WHERE org_unit_id=%s::uuid AND consumed_at IS NULL", (name, org_id))
        await review.record_event("org-unit-rename", "recorded", "org-unit", org_id, actor,
                                  scope={"from": row["name"], "to": name}, connection=connection)
    return {"id": org_id, "name": name}


async def retire(org_id: str, actor: str) -> dict:
    """A unit nobody and nothing refers to any more. Its records stay; the unit is kept as retired."""
    async with db.transaction() as connection:
        row = await (await connection.execute(
            "SELECT * FROM org_units WHERE id=%s::uuid AND status='active' FOR UPDATE", (org_id,))).fetchone()
        if not row:
            raise LookupError("활성 조직이 아닙니다.")
        refs = await (await connection.execute(
            """SELECT (SELECT count(*) FROM principals WHERE org_unit_id=%s::uuid AND status<>'deleted') AS members,
                      (SELECT count(*) FROM account_invitations WHERE org_unit_id=%s::uuid AND consumed_at IS NULL
                          AND revoked_at IS NULL AND expires_at>now()) AS invitations,
                      (SELECT count(*) FROM server_org_audiences WHERE org_unit_id=%s::uuid) AS approvals,
                      (SELECT count(*) FROM org_server_suspensions WHERE org_unit_id=%s::uuid AND resumed_at IS NULL) AS stops,
                      (SELECT count(*) FROM mcp_intake_requests WHERE registered_server_id IS NULL
                          AND status NOT IN ('REJECTED','WITHDRAWN','FAILED')
                          AND (evidence->'one_click_pending'->'scope'->'audience_org_ids' ? %s
                               OR (status='APPROVED' AND evidence->'audience_org_ids' ? %s))) AS pending""",
            (org_id, org_id, org_id, org_id, org_id, org_id))).fetchone()
        blocking = [label for key, label in (("members", "구성원"), ("invitations", "사용 전 초대"), ("approvals", "조직 지정 승인"),
                                             ("stops", "이용 제한"), ("pending", "승인 진행 중인 도입 신청")) if refs[key]]
        if blocking:
            raise ValueError("이 조직을 참조하는 항목이 있어 삭제할 수 없습니다: " + ", ".join(blocking))
        await connection.execute("UPDATE org_units SET status='retired', updated_at=now() WHERE id=%s::uuid", (org_id,))
        await review.record_event("org-unit-retire", "recorded", "org-unit", org_id, actor,
                                  scope={"name": row["name"]}, connection=connection)
    return {"id": org_id, "status": "retired"}


async def members_of(org_ids: list[str], connection=None) -> list[str]:
    """Active accounts of these units, as principal tokens."""
    if not org_ids:
        return []
    rows = await db.fetch_all(
        """SELECT p.token FROM principals p JOIN org_units u ON u.id=p.org_unit_id AND u.status='active'
            WHERE p.status='active' AND p.org_unit_id = ANY(%s::uuid[])""", (org_ids,), connection=connection)
    return sorted(r["token"] for r in rows)


async def resolve(org_ids: list[str] | None = None, names: list[str] | None = None, connection=None) -> list[dict]:
    """Active units named by id or (earlier clients) by name. Every one must exist; a unit with no members is a valid
    audience (its members are whoever joins)."""
    ids = sorted({str(uuid.UUID(str(i))) for i in (org_ids or [])})
    wanted_names = [] if ids else sorted({" ".join(n.split()) for n in (names or []) if n and n.strip()})
    rows = await db.fetch_all(
        f"""SELECT id, name FROM org_units WHERE status='active'
             AND (id = ANY(%s::uuid[]) OR lower(name) = ANY(%s::text[])){" FOR SHARE" if connection else ""}""",
        (ids, [n.lower() for n in wanted_names]), connection=connection)
    found = {str(r["id"]): r["name"] for r in rows}
    missing = [i for i in ids if i not in found] + [n for n in wanted_names if n.lower() not in {v.lower() for v in found.values()}]
    if missing:
        raise ValueError("활성 조직이 아닌 항목: " + ", ".join(missing))
    if not found:
        raise ValueError("사용 대상 조직을 한 곳 이상 고르세요.")
    return [{"id": k, "name": v} for k, v in sorted(found.items(), key=lambda kv: kv[1])]


async def by_ids(org_ids: list[str]) -> list[dict]:
    """Units by id whatever their status (a retired unit keeps its id and name and adds nobody)."""
    if not org_ids:
        return []
    rows = await db.fetch_all("SELECT id, name, status FROM org_units WHERE id = ANY(%s::uuid[])",
                              ([str(i) for i in org_ids],))
    return [{**r, "id": str(r["id"])} for r in rows]


async def by_names(names: list[str]) -> list[dict]:
    """Active units for names that earlier approvals stored (migrate_departments has created them)."""
    wanted = sorted({" ".join(n.split()).lower() for n in names if n and n.strip()})
    if not wanted:
        return []
    rows = await db.fetch_all("SELECT id, name FROM org_units WHERE status='active' AND lower(name) = ANY(%s::text[])", (wanted,))
    return [{**r, "id": str(r["id"])} for r in rows]


async def move(user_ids: list[str], org_id: str | None, actor: str) -> dict:
    """Put accounts in a unit (or in none). Each account's move is its own record with the unit it left and the
    unit it joined, ids and names as they are now. Returns who moved and from where, for the caller to revoke what
    the old unit gave them (sessions, pending approvals, local runs) once the registry has been refreshed."""
    if not user_ids:
        raise ValueError("이동할 사용자를 고르세요.")
    moved = []
    async with db.transaction() as connection:
        # Lock order shared with dispatch, local runs and unit stops: each person's advisory lock (token order),
        # then the unit row, then the account rows.
        tokens = [r["token"] for r in await (await connection.execute(
            "SELECT token FROM principals WHERE user_id = ANY(%s::text[]) AND status <> 'deleted' ORDER BY token",
            (sorted(set(user_ids)),))).fetchall()]
        for token in tokens:
            await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (token,))
        target = None
        if org_id:
            target = await (await connection.execute(
                "SELECT id, name FROM org_units WHERE id=%s::uuid AND status='active' FOR SHARE", (org_id,))).fetchone()
            if not target:
                raise LookupError("활성 조직이 아닙니다.")
        rows = await (await connection.execute(
            """SELECT p.token, p.user_id, p.role, p.org_unit_id, u.name AS org_name FROM principals p
                 LEFT JOIN org_units u ON u.id=p.org_unit_id
                WHERE p.token = ANY(%s::text[]) AND p.status <> 'deleted' ORDER BY p.token FOR UPDATE OF p""",
            (tokens,))).fetchall()
        missing = sorted(set(user_ids) - {r["user_id"] for r in rows})
        if missing:
            raise LookupError("관리대장에 없는 사용자: " + ", ".join(missing))
        for row in rows:
            before = str(row["org_unit_id"]) if row["org_unit_id"] else None
            after = str(target["id"]) if target else None
            if before == after:
                continue
            await connection.execute("UPDATE principals SET org_unit_id=%s, department=%s WHERE token=%s",
                                     (target["id"] if target else None, target["name"] if target else None, row["token"]))
            await review.record_event("account-org", "recorded", "account", row["user_id"], actor, applicant=row["token"],
                                      scope={"from_id": before, "from_name": row["org_name"],
                                             "to_id": after, "to_name": target["name"] if target else None},
                                      connection=connection)
            await connection.execute(
                "INSERT INTO org_revocations(token, from_org, to_org, created_by) VALUES (%s, %s::uuid, %s::uuid, %s)",
                (row["token"], before, after, actor))
            moved.append({"token": row["token"], "user_id": row["user_id"], "from": before, "to": after})
    return {"moved": moved, "unchanged": len(user_ids) - len(moved)}


async def denied_servers(token: str, connection=None) -> set[str]:
    """Servers this person may not use now, from the database: approved for units other than theirs, stopped for
    their unit, or stopped for them. The registry's lists follow within a refresh; this does not wait for it."""
    rows = await db.fetch_all(
        """SELECT DISTINCT g.server_id FROM server_org_audiences g
            WHERE NOT EXISTS (SELECT 1 FROM server_org_audiences h JOIN principals p ON p.org_unit_id=h.org_unit_id
                               WHERE h.server_id=g.server_id AND p.token=%s)
           UNION SELECT s.server_id FROM org_server_suspensions s JOIN principals p ON p.org_unit_id=s.org_unit_id
            WHERE p.token=%s AND s.resumed_at IS NULL
           UNION SELECT x.server_id FROM user_server_suspensions x
            WHERE x.user_token=%s AND x.resumed_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > now())""",
        (token, token, token), connection=connection)
    return {r["server_id"] for r in rows}


async def stopped_for(token: str) -> list[dict]:
    """Servers stopped for this person (their unit's stop or their own) that they would otherwise use: shown to
    them as stopped instead of silently missing."""
    return await db.fetch_all(
        """SELECT s.server_id, m.display_name, 'org' AS stop FROM org_server_suspensions s
             JOIN principals p ON p.org_unit_id=s.org_unit_id JOIN mcp_servers m ON m.id=s.server_id
            WHERE p.token=%s AND s.resumed_at IS NULL
              AND (NOT EXISTS (SELECT 1 FROM server_org_audiences g WHERE g.server_id=s.server_id)
                   OR EXISTS (SELECT 1 FROM server_org_audiences g WHERE g.server_id=s.server_id AND g.org_unit_id=p.org_unit_id))
           UNION
           SELECT x.server_id, m.display_name, 'user' FROM user_server_suspensions x JOIN mcp_servers m ON m.id=x.server_id
            WHERE x.user_token=%s AND x.resumed_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > now())
            ORDER BY 1""", (token, token))


async def withheld_by_server(connection=None) -> dict[str, list[str]]:
    """Per server, the active people a stop now applies to (their unit's or their own)."""
    rows = await db.fetch_all(
        """SELECT s.server_id, p.token FROM org_server_suspensions s
             JOIN principals p ON p.org_unit_id=s.org_unit_id AND p.status='active' WHERE s.resumed_at IS NULL
           UNION SELECT x.server_id, x.user_token FROM user_server_suspensions x
            WHERE x.resumed_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > now())""", connection=connection)
    found: dict[str, set[str]] = {}
    for r in rows:
        found.setdefault(r["server_id"], set()).add(r["token"])
    return {k: sorted(v) for k, v in found.items()}


async def suspended_servers(org_id: str) -> list[dict]:
    rows = await db.fetch_all(
        """SELECT s.id, s.server_id, s.reason, s.suspended_by, s.suspended_at FROM org_server_suspensions s
            WHERE s.org_unit_id=%s::uuid AND s.resumed_at IS NULL ORDER BY s.server_id""", (org_id,))
    return [{**r, "suspended_at": r["suspended_at"].isoformat()} for r in rows]
