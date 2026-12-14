"""POL-E-18 through core.execute_call: a shared server account opens an internal document only for a requester who may."""
from __future__ import annotations


import os
import uuid
from unittest.mock import patch

import httpx
from app import db, org_units, requester_acl
from read_scope_support import Lab, add_person
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("POL-E-18 requester document permission")
GITEA = {"deployment": "provider", "data_class": "nonimportant",
         "server_held_credentials": [{"id": "bot", "system": "corp-git", "verify": "gitea-token"}]}
REPO_SCHEMA = {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}, "org": {"type": "string"}}}
DOC_SCHEMA = {"type": "object", "properties": {"doc_id": {"type": "string"}, "q": {"type": "string"}}}


async def main() -> int:
    await apply_schema()
    os.environ["GITEA_ADMIN_PASSWORD"] = "lab"
    for name in ("emp-a", "emp-b", "emp-c"):
        await add_person(name, f"{name}@lab.test")
    lab = Lab()
    lab.add("gitea", GITEA, {"get_file_contents": "r", "issue_write": "w", "list_org_repos": "r", "get_me": "r"},
            {"get_file_contents": REPO_SCHEMA, "issue_write": REPO_SCHEMA, "list_org_repos": REPO_SCHEMA})
    lab.add("github", {"deployment": "provider", "endpoint": "https://api.githubcopilot.com/mcp"}, {"read_doc": "r"},
            {"read_doc": DOC_SCHEMA})
    lab.add("deepwiki", {"deployment": "provider", "data_class": "public"}, {"read_doc": "r"}, {"read_doc": DOC_SCHEMA})
    lab.add("wiki-named", {"deployment": "provider", "allowed_principals": ["emp-a"], "server_held_credentials": [{"id": "k"}]},
            {"read_doc": "r"}, {"read_doc": DOC_SCHEMA})
    lab.add("wiki-open", {"deployment": "provider", "allowed_principals": ["*"], "server_held_credentials": [{"id": "k"}]},
            {"read_doc": "r"}, {"read_doc": DOC_SCHEMA})
    unit = await org_units.create(f"lab-unit-{uuid.uuid4().hex[:6]}", "lab")
    await org_units.move(["emp-a"], unit["id"], "lab")
    await db.execute("INSERT INTO server_org_audiences(server_id, org_unit_id) VALUES ('wiki-org', %s::uuid)", (unit["id"],))
    lab.add("wiki-org", {"deployment": "provider", "allowed_principals": ["emp-a"], "allowed_org_ids": [unit["id"]],
                         "allowed_departments": [unit["name"]], "server_held_credentials": [{"id": "k"}]},
            {"read_doc": "r"}, {"read_doc": DOC_SCHEMA})
    levels = {("emp-a@lab.test", "mint/payment-service"): "read", ("emp-b@lab.test", "mint/payment-service"): "none",
              ("emp-c@lab.test", "mint/payment-service"): "write", ("emp-a@lab.test", "mint/infra-secrets"): None}
    asked: list[tuple[str, str]] = []

    async def permission(principal, repository):
        asked.append((principal["email"], repository))
        return levels.get((principal["email"], repository), "none")

    with lab.patches(), patch.object(requester_acl, "gitea_permission", permission):
        async def run_call(token, server, tool, args):
            before = lab.calls_to(server)
            result = await lab.call(token, server, tool, args)
            return result, lab.calls_to(server) - before

        async def refused(why, token, server, tool, args, text=None):
            result, sent = await run_call(token, server, tool, args)
            CHECKS.ok(why, result["decision"] == "Block" and result["policy_id"] == "POL-E-18" and sent == 0
                      and not result["upstream_executed"] and (text is None or text in result["reason"]),
                      policy=result["policy_id"], reason=result["reason"])

        async def allowed(why, token, server, tool, args):
            result, sent = await run_call(token, server, tool, args)
            CHECKS.ok(why, result["decision"] == "Allow" and sent == 1, policy=result["policy_id"], reason=result["reason"])

        same = {"owner": "mint", "repo": "payment-service"}
        await allowed("requester with read permission gets the file", "emp-a", "gitea", "get_file_contents", same)
        await refused("same account, same document, requester without permission", "emp-b", "gitea", "get_file_contents", same,
                      "접근 권한이 없어")
        await allowed("write permission also reads", "emp-c", "gitea", "get_file_contents", same)
        await refused("read permission does not allow a change", "emp-a", "gitea", "issue_write", same, "접근 권한이 없어")
        await allowed("write permission allows a change", "emp-c", "gitea", "issue_write", same)
        await refused("permission cannot be looked up", "emp-a", "gitea", "get_file_contents",
                      {"owner": "mint", "repo": "infra-secrets"}, "확인하지 못해")
        await refused("document id missing (no repository named)", "emp-a", "gitea", "get_file_contents", {}, "대상 문서를 지정")
        await refused("document id missing (owner only)", "emp-a", "gitea", "get_file_contents", {"owner": "mint"}, "대상 문서를 지정")
        await refused("listing every repository names no document", "emp-a", "gitea", "list_org_repos", {"org": "mint"},
                      "대상 문서를 지정")
        asked.clear()
        await allowed("public repository needs no lookup", "emp-b", "gitea", "get_file_contents", {"owner": "mint", "repo": "handbook"})
        await allowed("server metadata is not a document", "emp-b", "gitea", "get_me", {})
        CHECKS.ok("nothing asked for public material", asked == [], asked=asked)
        await allowed("own-account server is judged by the provider", "emp-b", "github", "read_doc", {"doc_id": "d1"})
        await allowed("own-account server may be called without a document id", "emp-b", "github", "read_doc", {"q": "x"})
        await allowed("public reference server is not affected", "emp-b", "deepwiki", "read_doc", {"doc_id": "d1"})
        await allowed("public reference server without a document id", "emp-b", "deepwiki", "read_doc", {"q": "x"})
        CHECKS.ok("no lookup for those servers", asked == [], asked=asked)

        await allowed("reviewer-named requester opens a shared-account document", "emp-a", "wiki-named", "read_doc", {"doc_id": "d1"})
        await refused("shared-account document without an id", "emp-a", "wiki-named", "read_doc", {"q": "x"}, "대상 문서를 지정")
        await refused("audience open to everyone proves no individual permission", "emp-a", "wiki-open", "read_doc",
                      {"doc_id": "d1"}, "확인하지 못해")
        await refused("membership of an approved organisation unit proves no individual permission", "emp-a", "wiki-org", "read_doc",
                      {"doc_id": "d1"}, "확인하지 못해")
        result, sent = await run_call("emp-b", "wiki-org", "read_doc", {"doc_id": "d1"})
        CHECKS.ok("a person outside the approved unit is refused at the call check", result["decision"] == "Block"
                  and result["policy_id"] == "MCP-REGISTRY-003" and sent == 0, policy=result["policy_id"])
        await org_units.move(["emp-b"], unit["id"], "lab")
        result, sent = await run_call("emp-b", "wiki-org", "read_doc", {"doc_id": "d1"})
        CHECKS.ok("after joining the unit the call reaches the document check", result["policy_id"] == "POL-E-18" and sent == 0,
                  policy=result["policy_id"])
        await org_units.move(["emp-b"], None, "lab")
        result, sent = await run_call("emp-b", "wiki-org", "read_doc", {"doc_id": "d1"})
        CHECKS.ok("leaving the unit is refused on the next call, before any registry refresh",
                  result["policy_id"] == "MCP-REGISTRY-003" and sent == 0, policy=result["policy_id"])

    # The lookup itself, against a double of the Git service's permission endpoint.
    seen: list[str] = []

    def serve(status: int, body: dict | None = None):
        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.path)
            return httpx.Response(status, json=body or {})
        return handler

    real = httpx.AsyncClient

    async def lookup(handler, email="emp-a@lab.test"):
        with patch.object(requester_acl.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw)):
            return await requester_acl.gitea_permission({"email": email}, "mint/payment-service")

    CHECKS.ok("permission is read for the requester's own Git user",
              await lookup(serve(200, {"permission": "write"})) == "write"
              and seen == ["/api/v1/repos/mint/payment-service/collaborators/emp-a/permission"], seen=seen)
    CHECKS.ok("unknown repository or user is no permission", await lookup(serve(404)) == "none")
    CHECKS.ok("service error is not an answer", await lookup(serve(500)) is None)
    CHECKS.ok("account without a Git user cannot be asked", await lookup(serve(200, {"permission": "admin"}), "x@mint.local") is None)
    CHECKS.ok("reserved Git names get the alias", requester_acl.gitea_login("User@lab.test") == "user-mcpgw")
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
