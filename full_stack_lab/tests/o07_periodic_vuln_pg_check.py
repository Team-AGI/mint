"""POL-O-07: periodic vulnerability check of operating servers' packages.

OSV and the CISA KEV list are replaced by an in-process fake HTTP transport; no external service is called.
"""
from __future__ import annotations

import asyncio
import json
import uuid

import httpx
from app import db, vuln_scan
from termination_lab_support import Checks, add_server, apply_schema, run

CHECKS = Checks("POL-O-07 periodic vulnerability check")
PURL = "pkg:pypi/{}@{}"
CRIT_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
HIGH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


class World:
    """What the fake OSV and KEV answer, and how often they were asked."""

    def __init__(self) -> None:
        self.vulns, self.details = {}, {}
        self.kev, self.kev_down, self.offline, self.boom = {"CVE-2099-0001"}, False, False, None
        self.inflight = self.max_inflight = 0

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if self.offline:
            raise httpx.ConnectError("offline", request=request)
        url = str(request.url)
        if "known_exploited" in url:
            if self.kev_down:
                return httpx.Response(503)
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": c} for c in sorted(self.kev)]})
        if url.endswith("/v1/querybatch"):
            purls = [q["package"]["purl"] for q in json.loads(request.content)["queries"]]
            if self.boom and any(self.boom in p for p in purls):
                return httpx.Response(500)
            return httpx.Response(200, json={"results": [{"vulns": [{"id": i} for i in self.vulns.get(p, [])]} if self.vulns.get(p) else {} for p in purls]})
        vuln_id = url.rsplit("/", 1)[1]
        self.inflight += 1
        self.max_inflight = max(self.max_inflight, self.inflight)
        await asyncio.sleep(0.02)
        self.inflight -= 1
        return httpx.Response(200, json=self.details[vuln_id]) if vuln_id in self.details else httpx.Response(404)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


def detail(vuln_id, aliases=(), label=None, vector=None, fixed="9.9.9", package="x"):
    value = {"id": vuln_id, "aliases": list(aliases),
             "affected": [{"package": {"name": package, "ecosystem": "PyPI"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}
    if label:
        value["database_specific"] = {"severity": label}
    if vector:
        value["severity"] = [{"type": "CVSS_V3", "score": vector}]
    return value


async def sbom_server(server_id, components, *, transport="streamable-http", endpoint="https://mcp.public-example.com/mcp",
                      deployment="internal", truncated=False) -> None:
    await add_server(server_id, endpoint)
    await db.execute("UPDATE mcp_servers SET transport=%s,deployment=%s,version='abc' WHERE id=%s", (transport, deployment, server_id))
    if components is None:
        return
    ref = f"src:{server_id}"
    await db.execute(
        """INSERT INTO mcp_intake_requests(id,submitted_by,display_name,repository_url,requested_transport,purpose,
                  registered_server_id,source_ref,commit_sha,evidence) VALUES (%s,'lab',%s,'https://example.test/r','stdio','lab',%s,%s,'abc',%s)""",
        (uuid.uuid4(), server_id, server_id, ref, json.dumps({"scanners": {"syft": {"status": "DONE"}}})))
    await db.execute(
        """INSERT INTO supply_chain_reports(scanner,source_ref,report_path,status,summary) VALUES ('Syft',%s,'x','IMPORTED',%s)""",
        (ref, json.dumps({"inventory": components, "truncated": truncated})))


def comp(name, version, purl=True):
    return {"name": name, "version": version, "type": "library", **({"purl": PURL.format(name, version)} if purl else {})}


async def check(server_id, run_id):
    return await db.fetch_one("SELECT * FROM vuln_server_checks WHERE run_id=%s AND server_id=%s", (run_id, server_id))


async def findings(server_id, run_id):
    return {f["vuln_id"]: f for f in await db.fetch_all(
        "SELECT * FROM vuln_findings WHERE run_id=%s AND server_id=%s", (run_id, server_id))}


async def scenarios() -> None:
    CHECKS.ok("exposure rule", [vuln_scan.exposure(s) for s in (
        {"deployment": "provider", "transport": "streamable-http", "endpoint": "https://x.example.com"},
        {"deployment": "internal", "transport": "stdio"},
        {"deployment": "internal", "transport": "streamable-http", "endpoint": "https://mcp.public-example.com/mcp"},
        {"deployment": "internal", "transport": "streamable-http", "endpoint": "http://mcp-lab:8000/mcp"},
        {"deployment": "internal", "transport": "streamable-http", "endpoint": "http://10.1.2.3:8000/mcp"},
        {"deployment": "internal", "transport": "streamable-http", "endpoint": "https://8.8.8.8/mcp"},
        {"deployment": "internal", "transport": "streamable-http", "endpoint": "http://gw.corp.internal/mcp"},
        {"deployment": "internal", "transport": "streamable-http", "endpoint": ""})] == [True, False, True, False, False, True, False, None])
    CHECKS.ok("severity from CVSS vector and label",
              [vuln_scan.severity_of(v) for v in ({"severity": [{"type": "CVSS_V3", "score": CRIT_VECTOR}]},
                                                  {"severity": [{"type": "CVSS_V3", "score": HIGH_VECTOR}]},
                                                  {"database_specific": {"severity": "MODERATE"}}, {})] == ["critical", "high", "medium", None])

    await db.execute("UPDATE mcp_servers SET lifecycle='RETIRED' WHERE id NOT LIKE 'o07-%'")
    world = World()
    # Public remote server with a critical (actively exploited) and a high finding, and one clean package.
    await sbom_server("o07-public", [comp("requests", "2.0.0"), comp("pyyaml", "5.0"), comp("safe", "1.0.0")])
    world.vulns = {PURL.format("requests", "2.0.0"): ["GHSA-crit"], PURL.format("pyyaml", "5.0"): ["GHSA-high"]}
    world.details = {"GHSA-crit": detail("GHSA-crit", ["CVE-2099-0001"], label="CRITICAL", fixed="2.31.0", package="requests"),
                     "GHSA-high": detail("GHSA-high", ["CVE-2099-0002"], vector=HIGH_VECTOR, fixed="5.4", package="pyyaml")}
    # PC-local server with a medium finding.
    await sbom_server("o07-local", [comp("left-pad", "1.0.0")], transport="stdio", endpoint="")
    world.vulns[PURL.format("left-pad", "1.0.0")] = ["GHSA-med"]
    world.details["GHSA-med"] = detail("GHSA-med", ["CVE-2099-0003"], label="MODERATE", package="left-pad")
    await db.execute("UPDATE mcp_servers SET endpoint=NULL WHERE id='o07-local'")

    run1 = await vuln_scan.run_scan(world.client())
    pub, loc = await findings("o07-public", run1), await findings("o07-local", run1)
    crit, high = pub["GHSA-crit"], pub["GHSA-high"]
    CHECKS.ok("critical finding records all required facts",
              crit["severity"] == "critical" and crit["exploited"] is True and crit["exposed"] is True
              and crit["affected_versions"] == "0 이상 2.31.0 미만" and crit["checked_at"] is not None and crit["confirmed"] is True
              and crit["version"] == "2.0.0" and crit["package"] == "requests", finding=crit)
    CHECKS.ok("high finding: CVSS-derived, not in KEV", high["severity"] == "high" and high["exploited"] is False and high["confirmed"])
    CHECKS.ok("local server finding is not exposed", loc["GHSA-med"]["exposed"] is False and loc["GHSA-med"]["severity"] == "medium" and loc["GHSA-med"]["confirmed"])
    CHECKS.ok("clean package produces no finding", not any(f["package"] == "safe" for f in pub.values()))
    CHECKS.ok("servers with full information are checked",
              (await check("o07-public", run1))["status"] == "checked" and (await check("o07-local", run1))["status"] == "checked")

    alerts = await db.fetch_all("SELECT kind,evidence FROM ops_alerts WHERE origin='vuln-scan' ORDER BY id")
    CHECKS.ok("critical and high findings raise alerts, medium does not",
              sorted(a["evidence"]["vuln_id"] for a in alerts) == ["GHSA-crit", "GHSA-high"] and all(a["kind"] == "package-vulnerability" for a in alerts), alerts=alerts)
    states = await db.fetch_all("SELECT id,status FROM mcp_servers WHERE id LIKE 'o07-%'")
    suspended = await db.fetch_one("SELECT count(*) AS n FROM ops_suspensions")
    CHECKS.ok("no server is stopped automatically", all(s["status"] == "READY" for s in states) and suspended["n"] == 0)
    row = await db.fetch_one("SELECT * FROM vuln_scan_runs WHERE id=%s", (run1,))
    CHECKS.ok("run is complete when every target is confirmed", row["complete"] is True and row["kev_ok"] is True and row["targets"] == 2
              and row["failed"] == 0 and row["unconfirmed"] == 0 and row["finished_at"] is not None, run=row)

    # Servers that cannot be confirmed.
    await sbom_server("o07-nolist", None)
    await sbom_server("o07-provider", None, deployment="provider")
    await sbom_server("o07-nopurl", [comp("requests", "2.0.0"), comp("vendored", "0.1", purl=False)])
    await sbom_server("o07-fail", [comp("boom", "1.0.0")])
    world.boom = "boom"
    await sbom_server("o07-nosev", [comp("mystery", "1.0.0")])
    world.vulns[PURL.format("mystery", "1.0.0")] = ["GHSA-nosev"]
    world.details["GHSA-nosev"] = detail("GHSA-nosev", [], package="mystery")
    run2 = await vuln_scan.run_scan(world.client())
    row = await db.fetch_one("SELECT * FROM vuln_scan_runs WHERE id=%s", (run2,))
    c = {sid: await check(sid, run2) for sid in ("o07-nolist", "o07-provider", "o07-nopurl", "o07-fail", "o07-nosev", "o07-public")}
    CHECKS.ok("missing package list is unconfirmed", c["o07-nolist"]["status"] == "unconfirmed" and "패키지 목록" in c["o07-nolist"]["reason"])
    CHECKS.ok("provider-hosted server is unconfirmed with its own reason", c["o07-provider"]["status"] == "unconfirmed" and "공급자" in c["o07-provider"]["reason"])
    CHECKS.ok("component without package identity makes the server unconfirmed but keeps findings",
              c["o07-nopurl"]["status"] == "unconfirmed" and "식별자" in c["o07-nopurl"]["reason"] and "GHSA-crit" in await findings("o07-nopurl", run2))
    CHECKS.ok("failed lookup is unconfirmed, counted as failed, and stores no findings",
              c["o07-fail"]["status"] == "unconfirmed" and c["o07-fail"]["reason"] == "외부 취약점 정보 조회 불가" and not await findings("o07-fail", run2) and row["failed"] == 1)
    nosev = (await findings("o07-nosev", run2))["GHSA-nosev"]
    CHECKS.ok("finding without severity is stored unconfirmed with the missing field named",
              nosev["confirmed"] is False and nosev["missing"] == ["severity"] and c["o07-nosev"]["status"] == "unconfirmed")
    CHECKS.ok("one unconfirmed target keeps the run from completing", row["complete"] is False and row["unconfirmed"] == 5 and row["targets"] == 7, run=row)
    CHECKS.ok("confirmed servers stay checked next to unconfirmed ones", c["o07-public"]["status"] == "checked")

    # Exploitation list unavailable.
    world.kev_down, world.boom = True, None
    run3 = await vuln_scan.run_scan(world.client())
    pub3, row = await findings("o07-public", run3), await db.fetch_one("SELECT * FROM vuln_scan_runs WHERE id=%s", (run3,))
    CHECKS.ok("KEV unavailable: exploitation is unconfirmed and run not complete",
              all(f["exploited"] is None and "exploited" in f["missing"] and not f["confirmed"] for f in pub3.values())
              and row["kev_ok"] is False and row["complete"] is False and (await check("o07-public", run3))["status"] == "unconfirmed")

    # Offline installation: everything with a package list is unconfirmed, nothing raises.
    world.offline = True
    run4 = await vuln_scan.run_scan(world.client())
    row = await db.fetch_one("SELECT * FROM vuln_scan_runs WHERE id=%s", (run4,))
    reasons = {r["server_id"]: r["reason"] for r in await db.fetch_all("SELECT server_id,reason FROM vuln_server_checks WHERE run_id=%s", (run4,))}
    CHECKS.ok("offline: every server with a package list says lookup is impossible",
              all(reasons[s] == "외부 취약점 정보 조회 불가" for s in ("o07-public", "o07-local", "o07-nopurl", "o07-fail", "o07-nosev"))
              and row["complete"] is False and row["finished_at"] is not None, reasons=reasons)

    # Everything confirmed again once the servers that cannot be checked are retired.
    world.offline = world.kev_down = False
    await db.execute("UPDATE mcp_servers SET lifecycle='RETIRED' WHERE id IN ('o07-nolist','o07-provider','o07-nopurl','o07-fail','o07-nosev')")
    run5 = await vuln_scan.run_scan(world.client())
    CHECKS.ok("recovered lookup completes the run", (await db.fetch_one("SELECT complete FROM vuln_scan_runs WHERE id=%s", (run5,)))["complete"] is True)

    # Console projection and concurrency bound.
    view = await vuln_scan.latest()
    by = {s["server_id"]: s for s in view["servers"]}
    CHECKS.ok("console projection: latest run, per-server status and findings",
              view["run"]["id"] == run5 and by["o07-public"]["status"] == "checked" and len(by["o07-public"]["findings"]) == 2
              and by["o07-public"]["findings"][0]["severity"] == "critical" and by["o07-public"]["exposed"] is True)
    many = [comp(f"lib{i}", "1.0.0") for i in range(30)]
    await sbom_server("o07-many", many)
    for i in range(30):
        world.vulns[PURL.format(f"lib{i}", "1.0.0")] = [f"GHSA-many-{i}"]
        world.details[f"GHSA-many-{i}"] = detail(f"GHSA-many-{i}", [], label="LOW", package=f"lib{i}")
    world.max_inflight = 0
    await vuln_scan.run_scan(world.client())
    CHECKS.ok("detail lookups run in parallel but stay within the limit", 1 < world.max_inflight <= vuln_scan.DETAIL_CONCURRENCY, max=world.max_inflight)

    # A server added later is shown as not yet checked.
    await sbom_server("o07-new", None)
    fresh = {s["server_id"]: s for s in (await vuln_scan.latest())["servers"]}
    CHECKS.ok("server never checked shows unconfirmed", fresh["o07-new"]["status"] == "unconfirmed" and "점검하지 않았습니다" in fresh["o07-new"]["reason"])


async def main() -> int:
    await apply_schema()
    await CHECKS.case("scenarios", scenarios())
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
