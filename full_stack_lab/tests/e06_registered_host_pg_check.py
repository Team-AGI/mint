"""POL-E-06: a server registered at the Gateway is not also reachable through the employee's own connector.

Runs under run_local_suite.py --pg. A remote server is registered the way the console does it (servers.json with
an intake), an employee's PC reports the same host as a claude.ai connector, and the managed settings the Gateway
renders must deny that host and connector name, while an unrelated connector and the Gateway itself stay open.
"""
from __future__ import annotations

import asyncio
import os

from app import connectors, db, integrations, registry
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("등록 서버 직접 연결 차단(POL-E-06)")
CLOUDFLARE = "https://bindings.mcp.cloudflare.com/mcp"


async def main() -> int:
    await apply_schema()
    gateway = connectors.gateway_host()
    doc = registry.runtime()
    doc["servers"].update({
        "cloudflare-bindings": {"endpoint": CLOUDFLARE, "display_name": "Cloudflare", "intake_id": "e06-intake"},
        "same-host": {"endpoint": os.environ["IDP_ISSUER"] + "/other/mcp", "display_name": "self", "intake_id": "e06-self"},
    })
    registry.save_runtime(doc)
    for name, target in (("claude.ai Cloudflare Developer Platform", "https://bindings.mcp.cloudflare.com"),
                         ("claude.ai Notion", "https://mcp.notion.com")):
        await db.execute("""INSERT INTO harness_items(principal, workstation, harness, kind, name, item_key, target)
                            VALUES ('e06-user', 'pc1', 'claude', 'connector', %s, %s, %s)""",
                         (name, connectors.key_of("claude", "connector", name, target), target))

    CHECKS.ok("등록 서버 호스트만 대상", connectors.registered_hosts() == {"bindings.mcp.cloudflare.com"},
              hosts=sorted(connectors.registered_hosts()), gateway=gateway)
    denied = (await connectors.managed_controls())["claude_servers_denied"]
    CHECKS.ok("관리형 설정이 등록 서버의 직접 연결을 막음",
              {"serverUrl": "*://bindings.mcp.cloudflare.com:*/*"} in denied
              and {"serverName": "claude.ai Cloudflare Developer Platform"} in denied, denied=denied)
    CHECKS.ok("등록 안 된 커넥터와 게이트웨이 자신은 열림",
              not any("notion" in str(d) or gateway in str(d) for d in denied), denied=denied)
    states = {g["key"]: g for g in await connectors.groups()}
    cloudflare = states["claude:host:bindings.mcp.cloudflare.com"]
    CHECKS.ok("콘솔에 차단·사유 표시", cloudflare["state"] == "denied" and cloudflare["note"] == connectors.GATEWAY_ONLY)
    CHECKS.ok("다른 커넥터는 기본 승인 유지", states["claude:host:mcp.notion.com"]["state"] == "default")
    approvals = {i["item_key"]: i["approval"]["state"] for i in (await integrations.snapshot())["items"] if i.get("item_key")}
    CHECKS.ok("연결 통제 현황도 같은 판정", approvals.get("claude:host:bindings.mcp.cloudflare.com") == "denied"
              and approvals.get("claude:host:mcp.notion.com") == "default", approvals=approvals)
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
