"""POL-E-09 through core.execute_call: a file path outside the approved folders never reaches the server."""
from __future__ import annotations

from app import file_scope
from read_scope_support import Lab, add_person, local_spec
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("POL-E-09 approved folder scope")
READ_SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
MULTI_SCHEMA = {"type": "object", "properties": {"paths": {"type": "array"}}, "required": ["paths"]}


async def main() -> int:
    await apply_schema()
    await add_person("emp-a", "emp-a@lab.test")
    await add_person("partner-demo", "partner-demo@lab.test")
    await add_person("nobody", "nobody@lab.test")
    lab = Lab()
    tools = {"read_file": "r", "read_multiple_files": "r", "list_allowed_directories": "r"}
    lab.add("docs-local", local_spec(["mcp-docs", "notes/team"]), tools,
            {"read_file": READ_SCHEMA, "read_multiple_files": MULTI_SCHEMA})
    lab.add("process-local", local_spec(None, source=True), tools, {"read_file": READ_SCHEMA})
    lab.add("filesystem", {"deployment": "internal"}, tools, {"read_file": READ_SCHEMA})
    lab.add("wiki-remote", {"deployment": "provider", "data_class": "public"}, {"read_wiki": "r", "get_file_contents": "r"},
            {"get_file_contents": READ_SCHEMA})
    with lab.patches():
        async def blocked(token, server, tool, args, why: str) -> None:
            before = lab.calls_to(server)
            result = await lab.call(token, server, tool, args)
            CHECKS.ok(why, result["decision"] == "Block" and result["policy_id"] == "POL-E-09"
                      and lab.calls_to(server) == before and not result["upstream_executed"],
                      decision=result["decision"], policy=result["policy_id"], reason=result.get("reason"))

        async def refused(token, server, tool, args, why: str) -> None:
            # The pinned input schema may refuse first (P-INPUT-SCHEMA-001); either way nothing is sent.
            before = lab.calls_to(server)
            result = await lab.call(token, server, tool, args)
            CHECKS.ok(why, result["decision"] == "Block" and lab.calls_to(server) == before, policy=result["policy_id"])

        async def passes(token, server, tool, args, why: str) -> None:
            before = lab.calls_to(server)
            result = await lab.call(token, server, tool, args)
            CHECKS.ok(why, result["decision"] == "Allow" and lab.calls_to(server) == before + 1,
                      decision=result["decision"], policy=result["policy_id"], reason=result.get("reason"))

        # Local server: the approved folders are its reviewed mounts.
        await passes("emp-a", "docs-local", "read_file", {"path": "/workspace/mcp-docs/a.txt"}, "file inside a mount passes")
        await passes("emp-a", "docs-local", "read_file", {"path": "/workspace/mcp-docs"}, "the mount itself passes")
        await passes("emp-a", "docs-local", "read_file", {"path": "/workspace/notes/team/x/y.md"}, "second mount passes")
        await passes("emp-a", "docs-local", "read_multiple_files",
                     {"paths": ["/workspace/mcp-docs/a", "/workspace/notes/team/b"]}, "every path of a list inside passes")
        await passes("emp-a", "docs-local", "list_allowed_directories", {}, "tool without a path passes")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/workspace/other/a.txt"}, "folder outside the mounts")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/workspace/mcp-docs2/a.txt"}, "sibling with the same prefix")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/workspace/notes/a.txt"}, "parent of a mount")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/workspace/MCP-DOCS/a.txt"}, "posix paths are case sensitive")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/workspace/mcp-docs/../secret"}, "parent traversal")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/workspace/mcp-docs/%2e%2e/secret"}, "encoded traversal")
        await blocked("emp-a", "docs-local", "read_file", {"path": "mcp-docs/a.txt"}, "relative path")
        await blocked("emp-a", "docs-local", "read_file", {"path": "~/a.txt"}, "home shortcut")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/workspace/mcp-docs/*.txt"}, "wildcard")
        await blocked("emp-a", "docs-local", "read_file", {"path": "\\\\server\\share\\a.txt"}, "UNC path")
        await blocked("emp-a", "docs-local", "read_file", {"path": "//server/share/a.txt"}, "UNC path with slashes")
        await blocked("emp-a", "docs-local", "read_file", {"path": "C:\\Users\\a\\x.txt"}, "windows path against posix mount")
        await blocked("emp-a", "docs-local", "read_file", {"path": "/dev/zero"}, "device path")
        await refused("emp-a", "docs-local", "read_file", {"path": None}, "path that is not text")
        await blocked("emp-a", "docs-local", "read_file", {"path": ""}, "empty path")
        await refused("emp-a", "docs-local", "read_file", {}, "required path missing")
        await blocked("emp-a", "docs-local", "read_multiple_files",
                      {"paths": ["/workspace/mcp-docs/a", "/etc/passwd"]}, "one path of a list outside")
        await blocked("emp-a", "process-local", "read_file", {"path": "/workspace/mcp-docs/a.txt"},
                      "server without an approved folder")

        # Built-in server: the folders come from the reviewed capability grant.
        await passes("partner-demo", "filesystem", "read_file", {"path": "/shared/public/readme.txt"}, "grant folder passes")
        await blocked("partner-demo", "filesystem", "read_file", {"path": "/shared/confidential/hr/x"}, "folder outside the grant")
        await blocked("partner-demo", "filesystem", "read_file", {"path": "/shared/public/../team/x"}, "traversal out of the grant")
        await blocked("nobody", "filesystem", "read_file", {"path": "/shared/public/readme.txt"}, "person with no grant")

        # Not a file on a disk the gateway governs: a provider's repository-relative `path`.
        await passes("emp-a", "wiki-remote", "get_file_contents", {"path": "README.md"}, "remote provider path is not a file path")

    spec, person = lab.servers["docs-local"], {"token": "emp-a"}
    cls = file_scope.classify.classify("docs-local", "read_file", {})
    row = {"input_schema": READ_SCHEMA}
    with lab.patches():
        CHECKS.ok("gate refuses a missing required path itself",
                  "지정되지 않아" in (file_scope.check(spec, person, cls, row, {}) or ""))
        CHECKS.ok("gate refuses a path that is not text itself",
                  file_scope.check(spec, person, cls, row, {"path": 5}) is not None)
    windows = file_scope.canonical("C:\\Work\\Docs\\")
    CHECKS.ok("windows case and slash differences are the same folder",
              file_scope.inside(file_scope.canonical("c:/work/DOCS/a.txt"), windows) is True)
    CHECKS.ok("windows sibling prefix is outside", file_scope.inside(file_scope.canonical("C:\\Work\\Docs2\\a"), windows) is False)
    CHECKS.ok("windows trailing dot and space are refused", file_scope.canonical("C:\\Work\\Docs.\\a") is None)
    CHECKS.ok("NUL in a path is refused", file_scope.canonical("/workspace/a\x00b") is None)
    CHECKS.ok("device namespace is refused", file_scope.canonical("\\\\.\\C:\\x") is None and file_scope.canonical("\\\\?\\C:\\x") is None)
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
