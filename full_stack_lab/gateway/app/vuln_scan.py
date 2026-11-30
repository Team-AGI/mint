"""POL-O-07: periodic vulnerability check of the packages that operating MCP servers run with.

The package list is the SBOM stored at intake. Each package is looked up in OSV; each finding records
severity, exploitation (CISA KEV), external exposure, affected versions and the time of the check.
A server whose lookup failed, whose package list is missing or partial, or whose finding lacks a required
field is stored as "unconfirmed" and the run is not counted complete. Nothing here stops a server: a
critical or high finding raises an alert, and containment stays with the existing stop path.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
from urllib.parse import urlsplit

import httpx

from . import db, sbom_impact
from .alert_store import emit_alert

LOG = logging.getLogger(__name__)
INTERVAL = int(os.getenv("VULN_SCAN_INTERVAL_SECONDS", "86400"))
OSV_URL = os.getenv("OSV_API_URL", "https://api.osv.dev").rstrip("/")
KEV_URL = os.getenv("KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
SERVER_CONCURRENCY = 3
DETAIL_CONCURRENCY = 8
BATCH = 500
LABEL = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
SKIPPED_TYPES = {"file", "operating-system"}
INTERNAL_SUFFIXES = (".internal", ".local", ".lan", ".localhost", ".test", ".svc", ".cluster.local")


def exposure(server: dict) -> bool | None:
    """External exposure rule: provider-hosted or publicly addressed remote servers are exposed;
    PC-local (stdio) and company-internal addresses are not; no usable address is unknown."""
    if server.get("deployment") == "provider":
        return True
    # A server the employee's PC runs (stdio, or the Gateway's local:<id> address for it) has no network address.
    if server.get("transport") == "stdio" or server.get("deployment") == "local" or str(server.get("endpoint") or "").startswith("local:"):
        return False
    host = urlsplit(server.get("endpoint") or "").hostname
    if not host:
        return None
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return "." in host and not host.endswith(INTERNAL_SUFFIXES)


def _cvss3(vector: str) -> float | None:
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        scope = m["S"]
        pr = {"N": .85, "L": .62 if scope == "U" else .68, "H": .27 if scope == "U" else .5}[m["PR"]]
        weight = {"H": .56, "L": .22, "N": 0}
        iss = 1 - (1 - weight[m["C"]]) * (1 - weight[m["I"]]) * (1 - weight[m["A"]])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15
        if impact <= 0:
            return 0.0
        raw = impact + 8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]] * {"L": .77, "H": .44}[m["AC"]] * pr * {"N": .85, "R": .62}[m["UI"]]
        scaled = round(min(raw if scope == "U" else 1.08 * raw, 10) * 100000)
        return scaled / 100000 if scaled % 10000 == 0 else (scaled // 10000 + 1) / 10
    except (KeyError, ValueError):
        return None


def severity_of(vuln: dict) -> str | None:
    label = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if label in LABEL:
        return LABEL[label]
    for item in vuln.get("severity") or []:
        if item.get("type") == "CVSS_V3" and (score := _cvss3(str(item.get("score") or ""))) is not None:
            return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return None


def affected_text(vuln: dict, package: str, version: str) -> str:
    parts = []
    for item in vuln.get("affected") or []:
        if str((item.get("package") or {}).get("name") or "").casefold() not in ("", package.casefold()):
            continue
        for rng in item.get("ranges") or []:
            start = None
            for event in rng.get("events") or []:
                if "introduced" in event:
                    start = event["introduced"]
                elif "fixed" in event or "last_affected" in event:
                    end = event.get("fixed") or event["last_affected"]
                    parts.append(f"{start or '0'} 이상 {end} {'미만' if 'fixed' in event else '이하'}")
                    start = None
            if start is not None:
                parts.append(f"{start} 이상 (수정 판본 없음)")
    # OSV matched the installed version, so it is itself an affected version when no range is published.
    return "; ".join(dict.fromkeys(parts)) or f"설치 판본 {version}"


async def fetch_kev(client) -> set | None:
    try:
        response = await client.get(KEV_URL)
        response.raise_for_status()
        ids = {str(v["cveID"]) for v in response.json()["vulnerabilities"]}
        return ids or None
    except Exception as exc:
        LOG.info("KEV unavailable: %s", type(exc).__name__)
        return None


def _queries(inventory: list) -> tuple[list, list, int]:
    components, queries, skipped = [], [], 0
    for item in inventory:
        if not isinstance(item, dict) or item.get("type") in SKIPPED_TYPES:
            continue
        purl = str(item.get("purl") or "")
        if not purl or not item.get("name"):
            skipped += 1
            continue
        components.append(item)
        queries.append({"package": {"purl": purl}} if "@" in purl
                       else {"package": {"purl": purl}, "version": str(item.get("version") or "")})
    return components, queries, skipped


async def _post(client, path: str, body: dict) -> dict:
    response = await client.post(f"{OSV_URL}{path}", json=body)
    response.raise_for_status()
    return response.json()


async def _details(client, vuln_id: str, cache: dict, gate) -> dict | None:
    if vuln_id not in cache:
        async with gate:
            try:
                response = await client.get(f"{OSV_URL}/v1/vulns/{vuln_id}")
                response.raise_for_status()
                cache[vuln_id] = response.json()
            except Exception:
                cache[vuln_id] = None
    return cache[vuln_id]


async def check_server(row: dict, client, kev: set | None, cache: dict, gate) -> tuple[dict, list]:
    exposed = exposure(row)
    check = {"server_id": row["server_id"], "status": "unconfirmed", "reason": None, "components": 0, "exposed": exposed,
             "failed": False}
    inventory = row.get("inventory")
    if (row.get("sbom_status") != "IMPORTED" or row.get("scan_status") != "DONE"
            or row.get("source_match") is not True or not isinstance(inventory, list)):
        check["reason"] = ("공급자가 운영하는 서버라 패키지 목록을 확인할 수 없습니다." if row.get("deployment") == "provider"
                           else "도입 때 저장한 패키지 목록이 없습니다.")
        return check, []
    components, queries, skipped = _queries(inventory)
    check["components"] = len(components)
    reasons, found = [], []
    try:
        results = []
        for start in range(0, len(queries), BATCH):
            results += (await _post(client, "/v1/querybatch", {"queries": queries[start:start + BATCH]}))["results"]
        if len(results) != len(queries):
            raise ValueError("incomplete OSV answer")
    except Exception as exc:
        LOG.info("OSV lookup failed server=%s error=%s", row["server_id"], type(exc).__name__)
        check.update(failed=True, reason="외부 취약점 정보 조회 불가")
        return check, []
    if any(r.get("next_page_token") for r in results):
        reasons.append("조회 결과가 여러 쪽이라 일부만 확인함")
    await asyncio.gather(*(_details(client, i, cache, gate) for i in {v["id"] for r in results for v in r.get("vulns") or []}))
    for component, result in zip(components, results):
        for vuln in result.get("vulns") or []:
            detail = cache[vuln["id"]]
            aliases = sorted(set((detail or {}).get("aliases") or []))
            version = str(component.get("version") or "")
            exploited = None if kev is None or detail is None else bool(kev & {vuln["id"], *aliases})
            finding = {"server_id": row["server_id"], "package": str(component["name"]), "version": version,
                       "vuln_id": vuln["id"], "aliases": aliases, "exposed": exposed, "exploited": exploited,
                       "severity": severity_of(detail) if detail else None,
                       "affected_versions": affected_text(detail, str(component["name"]), version) if detail else None}
            finding["missing"] = [k for k in ("severity", "exploited", "exposed", "affected_versions") if finding[k] is None]
            finding["confirmed"] = not finding["missing"]
            found.append(finding)
    if skipped:
        reasons.append(f"패키지 식별자가 없는 구성요소 {skipped}개를 점검하지 못함")
    if row.get("truncated"):
        reasons.append("저장된 패키지 목록이 일부만 보관됨")
    if (open_items := sum(not f["confirmed"] for f in found)):
        reasons.append(f"필수 정보가 비어 있는 항목 {open_items}개")
    if exposed is None:
        reasons.append("외부 노출 여부를 판단할 수 없음")  # a required field: not complete without it (QA-SA-016)
    if not reasons:
        check["status"] = "checked"
    check["reason"] = " · ".join(reasons) or None
    return check, found


async def run_scan(client=None) -> int:
    """One full check of every operating server. Returns the run id."""
    own = client is None
    client = client or httpx.AsyncClient(timeout=20)
    run_id = (await db.fetch_one("INSERT INTO vuln_scan_runs DEFAULT VALUES RETURNING id"))["id"]
    try:
        kev = await fetch_kev(client)
        rows = [r for r in await sbom_impact.inventories() if r["lifecycle"] == "OPERATING"]
        cache, gate, slots = {}, asyncio.Semaphore(DETAIL_CONCURRENCY), asyncio.Semaphore(SERVER_CONCURRENCY)

        async def one(row):
            async with slots:
                try:
                    return await check_server(row, client, kev, cache, gate)
                except Exception as exc:
                    LOG.warning("Vulnerability check failed server=%s error=%s", row["server_id"], type(exc).__name__)
                    return ({"server_id": row["server_id"], "status": "unconfirmed", "reason": "점검 중 오류가 발생했습니다.",
                             "components": 0, "exposed": exposure(row), "failed": True}, [])
        results = await asyncio.gather(*(one(r) for r in rows))
    finally:
        if own:
            await client.aclose()
    findings = [f for _, found in results for f in found]
    async with db.transaction() as connection:
        for check, _ in results:
            await connection.execute(
                """INSERT INTO vuln_server_checks(run_id,server_id,status,reason,components,exposed) VALUES (%s,%s,%s,%s,%s,%s)""",
                (run_id, check["server_id"], check["status"], check["reason"], check["components"], check["exposed"]))
        for f in findings:
            await connection.execute(
                """INSERT INTO vuln_findings(run_id,server_id,package,version,vuln_id,aliases,severity,exploited,exposed,
                          affected_versions,confirmed,missing) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (run_id, f["server_id"], f["package"], f["version"], f["vuln_id"], f["aliases"], f["severity"], f["exploited"],
                 f["exposed"], f["affected_versions"], f["confirmed"], f["missing"]))
        unconfirmed = sum(c["status"] != "checked" for c, _ in results)
        await connection.execute(
            """UPDATE vuln_scan_runs SET finished_at=now(),targets=%s,failed=%s,unconfirmed=%s,complete=%s,kev_ok=%s WHERE id=%s""",
            (len(results), sum(c["failed"] for c, _ in results), unconfirmed, unconfirmed == 0 and kev is not None,
             kev is not None, run_id))
    for f in findings:
        if f["severity"] in ("critical", "high") or f["exploited"]:
            await emit_alert("package-vulnerability", "vuln-scan", f"{f['server_id']}:{f['vuln_id']}",
                             {"server_id": f["server_id"], "package": f["package"], "version": f["version"], "vuln_id": f["vuln_id"],
                              "severity": f["severity"], "exploited": f["exploited"], "exposed": f["exposed"],
                              "policy_id": "POL-O-07"})
    return run_id


async def latest() -> dict:
    run = await db.fetch_one("SELECT * FROM vuln_scan_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1")
    servers = await db.fetch_all(
        """SELECT s.id AS server_id, s.display_name, c.run_id, c.status, c.reason, c.components, c.exposed, c.checked_at
             FROM mcp_servers s LEFT JOIN LATERAL (SELECT * FROM vuln_server_checks WHERE server_id=s.id ORDER BY run_id DESC LIMIT 1) c ON true
            WHERE s.lifecycle='OPERATING' ORDER BY s.id""")
    for server in servers:
        if server["run_id"] is None:
            server.update(status="unconfirmed", reason="아직 점검하지 않았습니다.", findings=[])
            continue
        server["findings"] = await db.fetch_all(
            """SELECT package,version,vuln_id,aliases,severity,exploited,exposed,affected_versions,checked_at,confirmed,missing
                 FROM vuln_findings WHERE run_id=%s AND server_id=%s
                ORDER BY array_position(ARRAY['critical','high','medium','low'],severity),id LIMIT 200""",
            (server["run_id"], server["server_id"]))
    return {"run": run, "interval_seconds": INTERVAL, "servers": servers}


async def watch() -> None:
    if INTERVAL <= 0:
        return
    while True:
        try:
            due = await db.fetch_one(
                "SELECT coalesce(max(started_at)<now()-make_interval(secs=>%s),true) AS due FROM vuln_scan_runs", (INTERVAL,))
            if due["due"]:
                await run_scan()
        except Exception as exc:
            LOG.warning("Vulnerability check unavailable: %s", type(exc).__name__)
        await asyncio.sleep(min(300, INTERVAL))
