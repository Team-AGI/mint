"""정책 Rego 변형 시험: 규칙 조건을 한 줄씩 망가뜨려 시험이 실패하는지 본다.

변형 하나마다 policy/pac 사본의 한 줄만 바꾸고 `opa test`를 돌린다.
- 시험 실패(FAIL) → 잡힘(killed): 시험이 그 조건을 실제로 검증한다.
- 시험 통과 → 살아남음(survived): 그 조건이 없어도 시험이 모른다. 사람이 볼 곳.
- 컴파일 오류 → 무효(invalid): 변수 바인딩 줄을 지운 경우 등. 점수에서 뺀다.

변형 종류: DEL(조건 줄 삭제), NOT(`not` 제거 또는 추가), CMP(`==`↔`!=`).
정책 귀속: 규칙 머리의 "POL-…" 문자열, 바로 위 METADATA custom.pol_id, 그리고 같은 파일에서
그 정책 규칙이 부르는 도우미 규칙(한 단계).

사용: python3 policy/tools/mutate_check.py [--opa ~/bin/opa] [--jobs 8] [--out policy/verification/mutation.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAC = ROOT / "policy" / "pac"
TARGETS = ["intake.rego", "connect.rego", "call.rego", "resource.rego", "ops.rego", "evidence.rego"]
POL_RE = re.compile(r"POL-[A-Z]-\d{2}")
HELPER_SKIP = {"findings", "violations", "passes", "decision", "contract_ok"}
HEAD_RE = re.compile(r"^([a-z_][a-z0-9_]*)\b.*\bif\b(.*)$")


def rule_blocks(lines: list[str]):
    """최상위 규칙을 (머리 줄 번호, 끝 줄 번호, 이름, METADATA pol_id 목록)으로 돌려준다."""
    meta: list[str] = []
    in_meta = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("# METADATA"):
            in_meta, meta = True, []
        elif in_meta and line.startswith("#"):
            meta += POL_RE.findall(line) if "pol_id" in line or line.startswith("#     - POL") or line.startswith("#   - POL") else []
        elif line and not line.startswith(("#", "\t", " ", "}", "package", "import", "default")):
            in_meta = False
            m = HEAD_RE.match(line)
            if m:
                end = i
                if line.rstrip().endswith("{"):
                    depth = 0
                    for j in range(i, len(lines)):
                        depth += lines[j].count("{") - lines[j].count("}")
                        if depth <= 0:
                            end = j
                            break
                yield i, end, m.group(1), list(meta)
            meta = []
            i = end + 1 if m else i + 1
            continue
        elif not line.startswith("#"):
            in_meta = False
        i += 1


def mutants_for_line(line: str) -> list[tuple[str, str]]:
    out = []
    s = line.strip()
    if not s or s.startswith("#") or s in {"}", "{"} or s.endswith("{") or s.startswith("some "):
        return out
    indent = line[: len(line) - len(line.lstrip())]
    out.append(("DEL", ""))
    if s.startswith("not "):
        out.append(("NOT", indent + s[4:]))
    elif ":=" not in s and not s.startswith(("every ", "some ")):
        out.append(("NOT", indent + "not " + s))
    if " == " in s:
        out.append(("CMP", line.replace(" == ", " != ", 1)))
    elif " != " in s:
        out.append(("CMP", line.replace(" != ", " == ", 1)))
    return out


def single_line_mutants(line: str) -> list[tuple[str, str]]:
    head, _, body = line.partition(" if ")
    body = body.strip()
    if not body or body.endswith("{"):
        return []
    if body.startswith("not "):
        return [("NOT", f"{head} if {body[4:]}")]
    return [("NOT", f"{head} if not {body}")]


def collect(pac: Path):
    mutants = []
    for name in TARGETS:
        lines = (pac / name).read_text(encoding="utf-8").split("\n")
        blocks = list(rule_blocks(lines))
        owners: dict[int, set[str]] = {}
        for start, end, rname, meta in blocks:
            owners[start] = set(POL_RE.findall(lines[start])) | set(meta)
        # 도우미 귀속: 정책 규칙(또는 이미 귀속된 도우미)의 본문이 이름을 부르면 그 정책에 붙인다.
        # 결과를 모으는 규칙(findings 등)과 입력 계약(contract_ok)은 정책별로 나누지 않는다.
        direct = {start for start, pols in owners.items() if pols}
        body_of = {start: "\n".join(lines[start + 1 : end + 1]) or lines[start].partition(" if ")[2]
                   for start, end, _, _ in blocks}
        changed = True
        while changed:
            changed = False
            for start, end, rname, meta in blocks:
                if start in direct or rname in HELPER_SKIP:
                    continue
                word = re.compile(rf"\b{re.escape(rname)}\b")
                for other, pols in list(owners.items()):
                    if pols and other != start and word.search(body_of[other]) and not pols <= owners[start]:
                        owners[start] |= pols
                        changed = True
        for start, end, rname, _ in blocks:
            pols = sorted(owners[start])
            if not pols:
                continue
            if end == start:
                cands = [(start, k, new) for k, new in single_line_mutants(lines[start])]
            else:
                cands = [(n, k, new) for n in range(start + 1, end) for k, new in mutants_for_line(lines[n])]
            for n, kind, new in cands:
                mutants.append({"file": name, "line": n + 1, "rule": rname, "kind": kind,
                                "policies": pols, "orig": lines[n].strip(), "new": new.strip(), "replace": new})
    return mutants


def package_of(path: Path) -> str:
    m = re.search(r"^package (\S+)", path.read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else ""


def test_files_for(pac: Path, name: str) -> list[str]:
    """바꾼 규칙 파일의 패키지를 참조하는 시험과 그 시험이 쓰는 시험 패키지만 고른다. 규칙 파일은 모두 넣는다."""
    modules = sorted(f.name for f in pac.glob("*.rego") if not f.name.endswith("_test.rego"))
    tests = {f.name: f.read_text(encoding="utf-8") for f in pac.glob("*_test.rego")}
    pkg_file = {package_of(pac / t): t for t in tests}
    pkg = package_of(pac / name)
    chosen = {t for t, text in tests.items() if re.search(rf"\bdata\.{re.escape(pkg)}\b", text)}
    for t in list(chosen):
        for ref in re.findall(r"\bdata\.([\w.]+_test)\b", tests[t]):
            if ref in pkg_file:
                chosen.add(pkg_file[ref])
    return modules + sorted(chosen)


def run_one(opa: str, workdir: Path, pac: Path, m: dict, files: list[str]) -> str:
    src = (pac / m["file"]).read_text(encoding="utf-8").split("\n")
    mutated = list(src)
    mutated[m["line"] - 1] = m["replace"]
    target = workdir / m["file"]
    target.write_text("\n".join(mutated), encoding="utf-8")
    try:
        p = subprocess.run([opa, "test", *[str(workdir / f) for f in files]], capture_output=True, text=True,
                           timeout=300, env={**os.environ, "GOMAXPROCS": os.environ.get("GOMAXPROCS", "2")})
    finally:
        target.write_text("\n".join(src), encoding="utf-8")
    out = p.stdout + p.stderr
    if p.returncode == 0:
        return "survived"
    if re.search(r"^FAIL: \d+/\d+", out, re.M):
        return "killed"
    return "invalid"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--opa", default=os.path.expanduser("~/bin/opa"))
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--pac", default=str(PAC))
    ap.add_argument("--out", default=str(ROOT / "policy" / "verification" / "mutation.json"))
    args = ap.parse_args()

    pac = Path(args.pac)
    base = subprocess.run([args.opa, "test", str(pac)], capture_output=True, text=True)
    if base.returncode != 0:
        raise SystemExit("기준 시험이 실패합니다. 변형 시험 전에 시험을 통과시키세요.\n" + base.stdout[-2000:])

    mutants = collect(pac)
    tmp = Path(tempfile.mkdtemp(prefix="mutate_"))
    dirs = []
    for k in range(args.jobs):
        d = tmp / f"w{k}"
        shutil.copytree(pac, d)
        dirs.append(d)
    # 작업자마다 사본 하나. 같은 사본을 두 변형이 동시에 쓰지 않도록 작업자 번호로 나눈다.
    buckets = [mutants[k :: args.jobs] for k in range(args.jobs)]
    files = {name: test_files_for(pac, name) for name in TARGETS}

    def work(k: int):
        for m in buckets[k]:
            m["result"] = run_one(args.opa, dirs[k], pac, m, files[m["file"]])

    with ThreadPoolExecutor(args.jobs) as ex:
        list(ex.map(work, range(args.jobs)))
    shutil.rmtree(tmp, ignore_errors=True)

    per: dict[str, dict] = {}
    for m in mutants:
        for pol in m["policies"]:
            e = per.setdefault(pol, {"killed": 0, "survived": 0, "invalid": 0, "survivors": []})
            e[m["result"]] += 1
            if m["result"] == "survived":
                e["survivors"].append(f'{m["file"]}:{m["line"]} {m["kind"]} {m["orig"]}')
    for e in per.values():
        valid = e["killed"] + e["survived"]
        e["score"] = round(e["killed"] / valid, 3) if valid else None
    total = {k: sum(1 for m in mutants if m["result"] == k) for k in ("killed", "survived", "invalid")}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps({"total": total, "policies": dict(sorted(per.items())),
                                          "survived": [m for m in mutants if m["result"] == "survived"]},
                                         ensure_ascii=False, indent=1), encoding="utf-8")
    valid = total["killed"] + total["survived"]
    print(f"변형 {len(mutants)}개: 잡힘 {total['killed']} · 살아남음 {total['survived']} · 무효 {total['invalid']}"
          f" · 점수 {total['killed'] / valid:.1%}" if valid else "변형 없음")


if __name__ == "__main__":
    main()
