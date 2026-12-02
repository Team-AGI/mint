"""Add policy detail fields to organization_policies.json.

Usage (repository root):
    python policy/tools/build_policy_detail.py --xlsm <D3-1 policy workbook.xlsm> [--check]

Sources:
    workbook sheets "보안 정책" and "정책 실행 규칙" -> risk, checkpoint, exception_text
    workbook basis sheets + policy/source/policy_basis_map.json -> basis (items are verified against the sheets)
    policy/pac/*.rego, full_stack_lab/opa/policy.rego, pac15.rego -> rego blocks with line ranges
    full_stack_lab/gateway/app/*.py -> python enforcement code: the function that holds the reference (AST), or for functions
        over PYTHON_WHOLE lines the outermost statement of at most PYTHON_STATEMENT lines around each reference
    policy/pac/catalog.rego -> catalog category and enforcer
    policy/source/policy_texts_en.json -> *_en fields

The workbook itself is not stored in the repository; its SHA-256 is recorded as detail_source_sha256.
--check rebuilds in memory and exits 1 when the committed JSON differs.
"""
import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "full_stack_lab" / "gateway" / "app"
CATALOG_JSON = APP / "organization_policies.json"
LEDGER = ROOT / "full_stack_lab" / "opa" / "policy_ledger.json"
MAP_FILE = ROOT / "policy" / "source" / "policy_basis_map.json"
TEXT_FILE = ROOT / "policy" / "source" / "policy_texts_en.json"
OPA_FILES = [ROOT / "full_stack_lab" / "opa" / "policy.rego", ROOT / "full_stack_lab" / "opa" / "pac15.rego"]

SHEETS = {
    "MCP Specification": "MCP Specification",
    "MCP Security Best Practices": "MCP Security Best Practices",
    "OWASP MCP Top 10": "OWASP MCP Top 10",
    "OWASP MCP Security Cheat Sheet": " OWASP MCP Security Cheat Seet",
    "ISO/IEC 42001:2023": "ISOIEC 420012023",
    "NIST AI RMF 1.0": "NIST AI RMF 1.0",
    "개인정보 보호법": "개인정보보호법",
    "인공지능기본법": "인공지능기본법",
    "ISMS-P": "ISMS-P",
}
BEST_PRACTICES_URL = "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices"
CHEAT_SHEET_URL = "https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html"
OWASP_URL = "https://owasp.org/projects/mcp-top-10"
# Python modules that only report or display decisions; they never decide.
PYTHON_WHOLE = 100
PYTHON_STATEMENT = 60
PYTHON_SKIP = {"organization_policy.py", "activity.py", "audit.py", "audit_minimize.py", "main.py", "outcomes.py", "replay.py"}
TEXT_FIELDS = ["title", "content", "condition", "required_evidence", "pass_condition", "block_condition", "checkpoint", "exception_text"]


def cells(ws):
    rows = [["" if c is None else str(c) for c in row] for row in ws.iter_rows(values_only=True)]
    return [row for row in rows if any(x.strip() for x in row)]


def num(text):
    try:
        return int(float(text))
    except ValueError:
        return None


def slug(text):
    return re.sub(r"\s+", "-", re.sub(r"[^\w\s-]", "", text.lower()).strip())


def basis_items(sheets):
    """source -> {canonical item name: url}"""
    out = {}
    rows = sheets["MCP Specification"][2:]
    url = next(r[4] for r in rows if r[4].startswith("http")).split()[0]
    part = re.compile(r" \(\d+/\d+\)$")
    out["MCP Specification"] = {f"{r[1]} — {part.sub('', r[2]).strip()}": url for r in rows if r[1] and r[2]}
    out["MCP Security Best Practices"] = {r[1]: f"{BEST_PRACTICES_URL}#{slug(r[1])}" for r in sheets["MCP Security Best Practices"][2:] if r[1]}
    out["OWASP MCP Top 10"] = {r[1]: OWASP_URL for r in sheets["OWASP MCP Top 10"][2:] if r[1]}
    out["OWASP MCP Security Cheat Sheet"] = {f"{r[0]} — {r[1]}": CHEAT_SHEET_URL for r in sheets["OWASP MCP Security Cheat Sheet"][2:] if r[1]}
    out["ISO/IEC 42001:2023"] = {r[2]: "https://www.iso.org/standard/42001" for r in sheets["ISO/IEC 42001:2023"][2:] if re.match(r"A\.\d+(\.\d+)+ ", r[2])}
    out["NIST AI RMF 1.0"] = {r[2]: "https://doi.org/10.6028/NIST.AI.100-1" for r in sheets["NIST AI RMF 1.0"][2:] if re.fullmatch(r"(GOVERN|MAP|MEASURE|MANAGE) \d+\.\d+", r[2])}
    for name, link in (("개인정보 보호법", "https://www.law.go.kr/LSW/lsInfoP.do?efYd=20260911&lsiSeq=283839"), ("인공지능기본법", "https://www.law.go.kr/lsInfoP.do?lsId=014820")):
        out[name] = {r[2].split(" — ")[0]: link for r in sheets[name][2:] if re.match(r"제\d+조", r[2])}
    out["ISMS-P"] = {r[2].split(" · ")[0]: "https://www.pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS217&mCode=G010030000&nttId=9862"
                     for r in sheets["ISMS-P"][2:] if re.match(r"\d+\.\d+\.\d+ ", r[2])}
    return out


def strip_code(line):
    line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    line = re.sub(r"`[^`]*`", "``", line)
    return line.split("#", 1)[0]


def statements(lines):
    """Top-level Rego statements as (start, end, text, head); start includes directly adjacent comment lines (1-based, inclusive)."""
    out, i, n = [], 0, len(lines)
    while i < n:
        if not lines[i].strip():
            i += 1
            continue
        start = i
        while i < n and lines[i].lstrip().startswith("#"):
            i += 1
        if i >= n or not lines[i].strip():
            continue
        head, depth, j = lines[i].strip(), 0, i
        while j < n:
            code = strip_code(lines[j])
            depth += sum(code.count(c) for c in "{[(") - sum(code.count(c) for c in "}])")
            if depth <= 0 and not (j + 1 < n and lines[j + 1].lstrip().startswith("else")):
                break
            j += 1
        out.append((start + 1, j + 1, "\n".join(lines[start:j + 1]), head))
        i = j + 1
    return out


def rel(path):
    return path.relative_to(ROOT).as_posix()


def definition_blocks():
    """policy id -> [(file, start, end, code)] from METADATA custom.pol_id blocks and lib.finding literals."""
    found = {}
    for path in sorted((ROOT / "policy" / "pac").glob("*.rego")):
        if path.name in ("catalog.rego", "evidence_test.rego", "lib.rego"):
            continue
        for start, end, text, _ in statements(path.read_text(encoding="utf-8").split("\n")):
            ids = set(re.findall(r"pol_id:\s*(POL-[A-Z]-\d\d)", text))
            if "# METADATA" not in text:
                ids |= set(re.findall(r'finding\("(POL-[A-Z]-\d\d)"', text))
            for pid in ids:
                found.setdefault(pid, []).append({"kind": "definition", "file": rel(path), "start": start, "end": end, "code": text})
    return found


def runtime_blocks():
    """rule id -> [block] from candidate["<id>"] statements and PAC-nn sections of the OPA bundle."""
    found = {}
    for path in OPA_FILES:
        for start, end, text, head in statements(path.read_text(encoding="utf-8").split("\n")):
            rule = re.match(r'candidate\["([^"]+)"\]', head)
            ids = {rule.group(1)} if rule else set()
            pac = re.match(r'pac(\d\d)\b', head) or re.match(r'deny contains "PAC-(\d\d)"', head)
            if pac:
                ids.add(f"PAC-{pac.group(1)}")
            for rid in ids:
                found.setdefault(rid, []).append({"kind": "gateway", "rule": rid, "file": rel(path), "start": start, "end": end, "code": text})
    return found


def python_refs(ids):
    out = {}
    for path in sorted(APP.glob("*.py")):
        if path.name in PYTHON_SKIP:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
            for rid in ids:
                if f'"{rid}"' in line:
                    out.setdefault(rid, {}).setdefault(rel(path), []).append(number)
    return out


def nested(body, line):
    """Statements that contain `line`, outermost first."""
    for node in body:
        if node.lineno <= line <= node.end_lineno:
            yield node
            for attr in ("body", "orelse", "finalbody", "handlers"):
                yield from nested(getattr(node, attr, None) or [], line)


def python_blocks(path, refs):
    """Code blocks of one Python module that hold the given reference lines."""
    source = (ROOT / path).read_text(encoding="utf-8")
    lines = source.split("\n")
    tree = ast.parse(source)
    span = lambda node: node.end_lineno - node.lineno + 1
    found = {}
    for line in refs:
        chain = list(nested(tree.body, line))
        funcs = [n for n in chain if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        func = funcs[-1] if funcs else None
        if func and span(func) <= PYTHON_WHOLE:
            node = func
        else:
            inner = chain[chain.index(func) + 1:] if func else chain
            node = next((n for n in inner if span(n) <= PYTHON_STATEMENT), inner[-1] if inner else None)
        if node is None:
            continue
        start = min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))])
        found.setdefault((start, node.end_lineno), {"function": func.name if func else "", "refs": []})["refs"].append(line)
    spans = sorted(found, key=lambda k: (k[0], -k[1]))
    kept = []
    for start, end in spans:
        if kept and start >= kept[-1][0] and end <= kept[-1][1]:
            found[kept[-1]]["refs"] += found[(start, end)]["refs"]
            continue
        kept.append((start, end))
    return [{"function": found[k]["function"], "file": path, "start": k[0], "end": k[1], "refs": sorted(set(found[k]["refs"])),
             "code": "\n".join(lines[k[0] - 1:k[1]])} for k in kept]


def catalog_rows():
    rows = {}
    for match in re.finditer(r'^\t"(POL-[A-Z]-\d\d)": (\{.*\}),?\s*$', (ROOT / "policy" / "pac" / "catalog.rego").read_text(encoding="utf-8"), re.MULTILINE):
        rows[match.group(1)] = json.loads(match.group(2))
    return rows


def build(xlsm):
    from openpyxl import load_workbook

    sha = hashlib.sha256(Path(xlsm).read_bytes()).hexdigest()
    wb = load_workbook(xlsm, read_only=True, data_only=True)
    sheets = {title: cells(wb[sheet]) for title, sheet in SHEETS.items()}
    sheets["보안 정책"] = cells(wb["보안 정책"])
    sheets["정책 실행 규칙"] = cells(wb["정책 실행 규칙"])
    policy_rows = {r[0]: r for r in sheets["보안 정책"] if r[0].startswith("POL-")}
    rule_rows = {r[0]: r for r in sheets["정책 실행 규칙"] if r[0].startswith("POL-")}
    items = basis_items(sheets)

    data = json.loads(CATALOG_JSON.read_text(encoding="utf-8"))
    basis_map = json.loads(MAP_FILE.read_text(encoding="utf-8"))
    texts = json.loads(TEXT_FILE.read_text(encoding="utf-8"))
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))["policy_ledger"]
    definitions, runtime, catalog = definition_blocks(), runtime_blocks(), catalog_rows()
    wanted = {pid for p in data["policies"] for pid in [p["id"], *p["runtime_rule_ids"]]}
    python = python_refs(wanted)
    errors = []

    for p in data["policies"]:
        pid = p["id"]
        s, e = policy_rows[pid], rule_rows[pid]
        for key, value in (("content", s[4]), ("condition", s[3]), ("required_evidence", s[5]), ("pass_condition", e[4]), ("block_condition", e[5])):
            if p[key].strip() != value.strip():
                errors.append(f"{pid}: {key} differs from the workbook")
        p["risk"] = {"cia": s[7], "impact": num(s[8]), "likelihood": num(s[9]), "score": num(s[10]), "level": s[11],
                     "precedence": num(s[12]), "level_score": num(s[13]), "priority_score": float(s[14]), "priority": s[15],
                     "sr": s[6], "rsk": e[7]}
        p["checkpoint"] = e[2]
        p["exception_text"] = e[6]
        p["catalog"] = {"category": catalog[pid]["category"], "enforced_by": catalog[pid]["enforced_by"]}
        basis = []
        for entry in basis_map.get(pid, []):
            url = items.get(entry["source"], {}).get(entry["item"])
            if not url or not entry.get("reason", "").strip():
                errors.append(f"{pid}: basis item not found in the workbook or without a reason: {entry['source']} / {entry['item']}")
                continue
            if entry["url"] != url:
                errors.append(f"{pid}: url of {entry['item']} differs from the workbook")
            basis.append({"source": entry["source"], "item": entry["item"], "url": url})
            for key in ("source", "item"):
                if re.search(r"[가-힣]", entry[key]):
                    english = texts["basis"].get(entry[key])
                    if not english:
                        errors.append(f"{pid}: English name missing for {entry[key]}")
                    basis[-1][f"{key}_en"] = english or ""
        p["basis"] = basis
        rego = []
        for rid in dict.fromkeys([*p["runtime_rule_ids"], pid]):
            if rid in python and not (rid in runtime and ledger.get(rid, {}).get("enforced_by") == "opa"):
                for path, lines in python[rid].items():
                    rego += [{"kind": "python", "rule": rid, **block} for block in python_blocks(path, lines)]
        for rid in p["runtime_rule_ids"]:
            rego += runtime.get(rid, [])
        rego += definitions.get(pid, [])
        p["rego"] = rego
        translated = texts["policies"].get(pid, {})
        for key in TEXT_FIELDS + (["limitation"] if p.get("limitation") else []):
            if not translated.get(key):
                errors.append(f"{pid}: English text missing for {key}")
            p[f"{key}_en"] = translated.get(key, "")
        english_group = texts["groups"].get(p["group"])
        if not english_group:
            errors.append(f"{p['group']}: English group title missing")
        p["group_title_en"] = english_group or ""
    data["detail_source_sha256"] = sha
    unknown = set(basis_map) - {p["id"] for p in data["policies"]}
    if unknown:
        errors.append(f"basis map has unknown policies: {sorted(unknown)}")
    return data, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--xlsm", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data, errors = build(args.xlsm)
    if errors:
        print("\n".join(errors))
        return 1
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    if args.check:
        same = CATALOG_JSON.read_text(encoding="utf-8") == text
        print("up to date" if same else "organization_policies.json differs from a fresh build")
        return 0 if same else 1
    with open(CATALOG_JSON, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    covered = sum(1 for p in data["policies"] if p["rego"])
    print(f"wrote {len(data['policies'])} policies; code for {covered}; basis for {sum(1 for p in data['policies'] if p['basis'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
