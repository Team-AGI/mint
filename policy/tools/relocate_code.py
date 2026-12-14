"""Keep the code shown on each policy's detail screen in step with the source.

Each policy in organization_policies.json cites the code that enforces or defines it (file, start, end, code). The
citation is the exact text of those lines, so any edit above it in the same file moves it. This tool finds each cited
text again in the current file and rewrites start, end and refs; the cited text itself is not changed by a move.

With --recite, a citation whose text changed in between is cited again from the same first line to the same last line
(nearest the old place, at most 40 lines longer or shorter), provided the rule it cites is still named in it; its refs
become the lines that name the rule. Anything else is listed for a person to re-cite.

usage: python policy/tools/relocate_code.py [--check | --recite]
  --check   exit 1 if any citation is out of place, without writing
  --recite  also re-cite changed citations as above
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "full_stack_lab" / "gateway" / "app" / "organization_policies.json"


def find_block(lines: list[str], code: str, near: int) -> int | None:
    """1-based start of the cited text in the file, nearest to the old start when it occurs more than once."""
    want = code.split("\n")
    hits = [i for i, line in enumerate(lines) if line == want[0] and lines[i:i + len(want)] == want]
    if not hits:
        return None
    return min(hits, key=lambda i: abs(i + 1 - near)) + 1


def recite(lines: list[str], block: dict) -> bool:
    """Cite again between the same first and last line; a python citation must still name its rule inside."""
    want = block["code"].split("\n")
    length = len(want)
    best = None
    for i, line in enumerate(lines):
        if line != want[0]:
            continue
        for j in range(i, min(len(lines), i + length + 40)):
            if lines[j] == want[-1]:
                if j - i + 1 >= max(1, length - 40):
                    score = abs(i + 1 - block["start"]) + abs((j - i + 1) - length)
                    if best is None or score < best[0]:
                        best = (score, i, j)
                break
    if best is None:
        return False
    _, i, j = best
    rule = block.get("rule") or ""
    refs = [n + 1 for n in range(i, j + 1) if rule and f'"{rule}"' in lines[n]]
    if block["kind"] == "python" and not refs:
        return False
    block.update(start=i + 1, end=j + 1, code="\n".join(lines[i:j + 1]))
    if block["kind"] == "python":
        block["refs"] = refs
    return True


def main() -> int:
    check = "--check" in sys.argv
    again = "--recite" in sys.argv
    data = json.loads(DATA.read_text(encoding="utf-8"))
    files: dict[str, list[str]] = {}
    moved, recited, lost = 0, 0, []
    for policy in data["policies"]:
        for block in policy.get("rego") or []:
            path = ROOT / block["file"]
            lines = files.setdefault(block["file"], path.read_text(encoding="utf-8").split("\n") if path.is_file() else [])
            if "\n".join(lines[block["start"] - 1:block["end"]]) == block["code"]:
                continue
            start = find_block(lines, block["code"], block["start"])
            if start is not None:
                delta = start - block["start"]
                block["start"] += delta
                block["end"] += delta
                if block.get("refs"):
                    block["refs"] = [n + delta for n in block["refs"]]
                moved += 1
            elif again and recite(lines, block):
                recited += 1
            else:
                lost.append(f'{policy["id"]} {block["file"]}:{block["start"]} {block.get("function") or block.get("rule") or ""}')
    print(json.dumps({"moved": moved, "recited": recited, "lost": lost}, ensure_ascii=False, indent=1))
    if check:
        return 1 if moved or recited or lost else 0
    if moved or recited:
        DATA.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 1 if lost else 0


if __name__ == "__main__":
    raise SystemExit(main())
