"""Argument-name rules found by the marketplace survey: whole-word execute arguments, camelCase address arguments."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))

from app.classify import ADDRESS_ARG
from app.intake_proposal import action


def tool(*args, **annotations):
    return {"name": "do_thing", "annotations": annotations, "input_schema": {"properties": {a: {"type": "string"} for a in args}}}


EXEC = [("command",), ("cmd",), ("shellCommand",), ("script",), ("scripts",), ("exec_args",), ("executor",), ("javascript",), ("run-command",)]
NOT_EXEC = [("description",), ("transcript",), ("subscription",), ("cmdline_hint", "description")]
for args in EXEC:
    assert action(tool(*args)) == "x", args
for args in NOT_EXEC[:3]:
    assert action(tool(*args)) != "x", args
assert action(tool("description", destructiveHint=True)) == "x"

ADDRESS = ["url", "urls", "URL", "target_url", "callback-uri", "imageUrl", "webhookURL", "redirect_uri", "link", "apiEndpoint", "hrefs"]
NOT_ADDRESS = ["curl", "unlink", "hyperlink", "uri_scheme", "urlencoded", "description"]
for key in ADDRESS:
    assert ADDRESS_ARG.search(key), key
for key in NOT_ADDRESS:
    assert not ADDRESS_ARG.search(key), key

print(f'{{"title": "argument classification", "checks": {len(EXEC) + 3 + len(ADDRESS) + len(NOT_ADDRESS)}}}')

# Tool names without declared hints: local analysis reads, deletion ranks with send/run, the rest writes.
from app.core import suggested_action  # noqa: E402

NAMED = {"decompile_function": "r", "disassemble": "r", "gen_callgraph": "r", "search_strings": "r", "list_exports": "r",
         "analyzeBinary": "r", "rename_function": "w", "import_binary": "w", "set_comment": "w", "save": "w",
         "delete_project_binary": "x", "removeItem": "x", "generate_image": "w"}
for tool_name, expected in NAMED.items():
    assert suggested_action(None, tool_name) == expected, (tool_name, suggested_action(None, tool_name))
assert suggested_action({"readOnlyHint": False, "destructiveHint": False}, "decompile_function") == "w"
print(f'{{"title": "tool name classification", "checks": {len(NAMED) + 1}}}')

# Noun-first view names read; a write word anywhere keeps them writes. A question to a knowledge server reads.
VIEWS = {"directory_tree": "r", "project_metadata": "r", "ask_wiki_question": "r", "create_directory": "w", "update_status": "w",
         "move_file": "w", "send_summary": "w"}
for tool_name, expected in VIEWS.items():
    assert suggested_action(None, tool_name) == expected, (tool_name, suggested_action(None, tool_name))
print(f'{{"title": "view-name classification", "checks": {len(VIEWS)}}}')

# A local tool that declares nothing is not an external transfer; an address, a send name or a declared hint is.
from app.intake_proposal import reaches_outside  # noqa: E402

PATH = {"type": "object", "properties": {"binary_name": {"type": "string"}}}
URL = {"type": "object", "properties": {"url": {"type": "string"}}}
OUTSIDE = [({"name": "decompile_function", "input_schema": PATH}, False), ({"name": "fetch_page", "input_schema": URL}, True),
           ({"name": "send_email", "input_schema": PATH}, True), ({"name": "x", "input_schema": PATH, "annotations": {"openWorldHint": True}}, True),
           ({"name": "fetch_page", "input_schema": URL, "annotations": {"openWorldHint": False}}, False)]
for case, expected in OUTSIDE:
    assert reaches_outside(case) is expected, (case["name"], expected)
print(f'{{"title": "external transfer of local tools", "checks": {len(OUTSIDE)}}}')
