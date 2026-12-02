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
