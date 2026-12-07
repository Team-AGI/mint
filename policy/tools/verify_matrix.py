"""정책별 결정론적 검증표를 만든다: policy/VERIFICATION.md, policy/verification/matrix.json.

입력
- policy/pac/*.rego: 정책 규칙 위치(머리의 "POL-…" 또는 METADATA pol_id)
- policy/pac/*_test.rego: 시험 이름 test_pol_<단계>_<번호>_(block|pass)_… 를 정책별로 센다.
  이름 규칙 밖의 기존 시험은 본문에 적힌 정책 ID로 센다.
- policy/source/verification_notes/*.json: 정책별 잡는 입력·못 잡는 입력
- policy/verification/mutation.json(변형 시험 결과), mutation_before.json(보강 전 기준선, 선택)
- policy/verification/human_review.json: 사람 검토 기록
- full_stack_lab/gateway/app/organization_policies.json: 정책 원문·집행 분류·런타임 집행 위치

사용: python3 policy/tools/verify_matrix.py
"""
from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mutate_check import PAC, POL_RE, ROOT, TARGETS, rule_blocks  # noqa: E402

VER = ROOT / "policy" / "verification"
NOTES = ROOT / "policy" / "source" / "verification_notes"
ORG = ROOT / "full_stack_lab" / "gateway" / "app" / "organization_policies.json"
TEST_NAME = re.compile(r"^(test_pol_([A-Za-z])_(\d{2})_(block|pass)\w*)", re.M)
TEST_ANY = re.compile(r"^(test_\w+)", re.M)
MODE = {"auto": "게이트웨이 규칙", "feature": "제품 기능", "manual": "수동 점검", "structural": "구조적 차단"}
SUFFIX = {"intake.rego": "intake", "connect.rego": "connect", "call.rego": "call",
          "resource.rego": "resource", "ops.rego": "ops", "evidence.rego": "evidence"}


def load(path: Path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def rule_locations():
    loc = defaultdict(list)
    for name in TARGETS:
        lines = (PAC / name).read_text(encoding="utf-8").split("\n")
        for start, _end, _rname, meta in rule_blocks(lines):
            for pol in sorted(set(POL_RE.findall(lines[start])) | set(meta)):
                loc[pol].append(f"{name}:{start + 1}")
    return loc


def test_counts():
    counts = defaultdict(lambda: {"block": 0, "pass": 0, "other": 0})
    for f in sorted(PAC.glob("*_test.rego")):
        text = f.read_text(encoding="utf-8")
        named = set()
        for m in TEST_NAME.finditer(text):
            counts[f"POL-{m.group(2).upper()}-{m.group(3)}"][m.group(4)] += 1
            named.add(m.group(1))
        # 이름 규칙 밖의 시험: 본문(다음 시험 전까지)에 적힌 정책 ID로 센다.
        heads = [(m.start(), m.group(1)) for m in TEST_ANY.finditer(text)]
        for i, (pos, tname) in enumerate(heads):
            if tname in named:
                continue
            body = text[pos : heads[i + 1][0] if i + 1 < len(heads) else len(text)]
            for pol in set(POL_RE.findall(body)):
                counts[pol]["other"] += 1
    return counts


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def notes():
    """정책별 잡는 것·못 잡는 것. 여러 패키지에 규칙이 있는 정책은 패키지 이름을 붙여 모은다."""
    out, contracts = {}, {}
    for f in sorted(NOTES.glob("*.json")):
        for k, v in load(f, {}).items():
            if k == "INPUT_CONTRACT" and isinstance(v, dict):
                contracts[f.stem] = v
            elif k == "_common":
                contracts[f.stem] = {"catches": v, "misses": ""}
            elif POL_RE.fullmatch(k) and isinstance(v, dict):
                e = out.setdefault(k, {"catches": [], "misses": []})
                e["catches"] += [f"[{f.stem}] {x}" for x in as_list(v.get("catches"))]
                e["misses"] += [f"[{f.stem}] {x}" for x in as_list(v.get("misses"))]
    return out, contracts


def runtime_locations(p):
    out = []
    for r in p.get("rego") or []:
        if r.get("kind") in ("python", "gateway"):
            where = f'{r["file"]}:{r["start"]}'
            out.append(f'{r.get("function") or r.get("rule")} ({where})')
    return out


def pct(v):
    return "—" if v is None else f"{v * 100:.0f}%"


def main() -> None:
    org = {p["id"]: p for p in load(ORG, {}).get("policies", [])}
    locs, tests = rule_locations(), test_counts()
    note, contracts = notes()
    mut = load(VER / "mutation.json", {})
    before = load(VER / "mutation_before.json", {})
    review = load(VER / "human_review.json", {})
    equiv = load(VER / "equivalent_mutants.json", {})
    survivors = defaultdict(list)
    for sm in mut.get("survived", []):
        why = equiv.get(f'{sm["file"]}|{sm["orig"]}')
        for pol in sm["policies"]:
            survivors[pol].append({"where": f'{sm["file"]}:{sm["line"]} {sm["kind"]} {sm["orig"]}', "equivalent": why})

    rows = []
    for pid in sorted(org):
        p = org[pid]
        m = mut.get("policies", {}).get(pid, {})
        b = before.get("policies", {}).get(pid, {})
        t = tests.get(pid, {"block": 0, "pass": 0, "other": 0})
        rows.append({
            "id": pid, "title": p.get("title"), "stage": p.get("stage"), "content": p.get("content"),
            "mode": p.get("mode"), "mode_label": MODE.get(p.get("mode"), p.get("mode")),
            "packages": sorted({SUFFIX[x.split(":")[0]] for x in locs.get(pid, [])}),
            "rule_locations": locs.get(pid, []), "runtime_locations": runtime_locations(p),
            "tests": t, "mutation": {k: m.get(k) for k in ("killed", "survived", "invalid", "score")},
            "mutation_before": b.get("score"), "survivors": survivors.get(pid, []),
            "catches": note.get(pid, {}).get("catches", []), "misses": note.get(pid, {}).get("misses", []),
            "review": review.get(pid),
        })

    VER.mkdir(parents=True, exist_ok=True)
    (VER / "matrix.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")

    tb = sum(r["tests"]["block"] for r in rows)
    tp = sum(r["tests"]["pass"] for r in rows)
    covered = sum(1 for r in rows if r["tests"]["block"] and r["tests"]["pass"])
    no_rule = [r["id"] for r in rows if not r["rule_locations"]]
    mt, bt = mut.get("total", {}), before.get("total", {})

    n_equiv = sum(1 for sm in mut.get("survived", []) if f'{sm["file"]}|{sm["orig"]}' in equiv)

    def score(t):
        v = t.get("killed", 0) + t.get("survived", 0)
        return f'{t.get("killed", 0) / v:.1%}' if v else "—"

    out = [
        "# 정책 결정론적 검증표",
        "",
        "생성: `python3 policy/tools/verify_matrix.py`. 손으로 고치지 않는다.",
        "",
        "## 요약",
        "",
        f"- 정책 {len(rows)}개 중 Rego 규칙이 있는 정책 {len(rows) - len(no_rule)}개, "
        f"차단·통과 시험을 모두 갖춘 정책 {covered}개.",
        f"- 정책 이름 시험 {tb + tp}개(차단 {tb} · 통과 {tp}).",
        f"- 변형 시험: 보강 전 {score(bt)} → 보강 후 {score(mt)} "
        f"(보강 후 변형 {sum(mt.values()) if mt else 0}개: 잡힘 {mt.get('killed', 0)} · 살아남음 {mt.get('survived', 0)} · 무효 {mt.get('invalid', 0)}).",
        f"- 살아남은 변형 {mt.get('survived', 0)}개 가운데 동치(지워도 판정이 같은 조건) {n_equiv}개"
        + (f", 동치를 빼면 {mt.get('killed', 0) / (mt.get('killed', 0) + mt.get('survived', 0) - n_equiv):.1%}." if mt else "."),
        f"- 사람 검토 기록 {len(review)}개(모두 「AI 1차 검토, 사람 확인 대기」).",
        "",
        "## 읽는 법",
        "",
        "- **규칙 위치:** `policy/pac`의 정책 규칙. 이 Rego는 정책 원문을 판정 가능한 조건으로 옮긴 명세이며, 게이트웨이가 실행 중에 불러 쓰지는 않는다(`organization_policies.json` summary.pac_runtime_loaded=false).",
        "- **실행 위치:** 실제 호출을 막는 코드(Python 게이트웨이, 게이트웨이 OPA). 명세와 실행 코드는 따로 구현되어 있어, 이 표의 시험은 명세를 검증하고 실행 코드는 게이트웨이 통합 시험이 검증한다.",
        "- **집행 분류:** 게이트웨이 규칙(auto)·제품 기능(feature)·수동 점검(manual)·구조적 차단(structural).",
        "- **변형 점수:** 규칙 조건을 한 줄씩 지우거나(DEL), 부정하거나(NOT), 비교를 뒤집어(CMP) 시험이 실패하면 잡힘. "
        "살아남은 변형은 시험이 그 조건을 확인하지 않거나 조건이 다른 조건과 겹친다(동치). 컴파일 오류가 나는 변형은 무효로 빼고 계산한다.",
        "",
        "## 정책별 표",
        "",
        "| 정책 | 제목 | 집행 분류 | 규칙 위치 | 시험 차단/통과(기타) | 변형 점수(전→후) | 사람 검토 |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        t = r["tests"]
        rv = r["review"]["status"] if r["review"] else ""
        out.append(
            f'| {r["id"]} | {r["title"]} | {r["mode_label"]} | {"<br>".join(r["rule_locations"]) or "없음"} '
            f'| {t["block"]}/{t["pass"]}({t["other"]}) | {pct(r["mutation_before"])}→{pct(r["mutation"]["score"])} | {rv} |'
        )
    defects = load(VER / "defects.json", [])
    if defects:
        out += ["", "## 결함 후보", "", "| 정책 | 위치 | 내용 | 찾은 방법 | 상태 |", "|---|---|---|---|---|"]
        out += [f'| {", ".join(d["policies"])} | {d["rule"]} | {d["issue"]} | {d["found_by"]} | {d["status"]} |'
                for d in defects]
    out += ["", "## 패키지별 입력 계약", "",
            "모든 패키지는 판정 전에 입력 형식을 확인하고, 어긋나면 INPUT_CONTRACT로 차단한다.", ""]
    for pkg, c in sorted(contracts.items()):
        out.append(f"- **{pkg}:** {c['catches']}" + (f" 한계: {c['misses']}" if c.get("misses") else ""))
    out += ["", "## 정책별 상세", ""]
    for r in rows:
        out += [f'### {r["id"]} {r["title"]}', "", f'- 원문: {r["content"]}',
                f'- 단계: {r["stage"]} · 집행 분류: {r["mode_label"]}',
                f'- 규칙 위치: {", ".join(r["rule_locations"]) or "없음"}',
                f'- 실행 위치: {"; ".join(r["runtime_locations"]) or "없음"}']
        if r["catches"]:
            out.append("- 잡는 입력:")
            out += [f"  - {x}" for x in r["catches"]]
        if r["misses"]:
            out.append("- 못 잡는 입력:")
            out += [f"  - {x}" for x in r["misses"]]
        mm = r["mutation"]
        if mm.get("score") is not None:
            out.append(f'- 변형: 잡힘 {mm["killed"]} · 살아남음 {mm["survived"]} · 무효 {mm["invalid"]}')
            out += [f'  - 살아남음 `{s["where"]}`' + (f' — 동치: {s["equivalent"]}' if s["equivalent"] else "")
                    for s in r["survivors"]]
        if r["review"]:
            rv = r["review"]
            out.append(f'- 사람 검토: {rv["status"]} ({rv.get("date", "")})')
            out += [f"  - {x}" for x in rv.get("findings", [])]
        out.append("")
    (ROOT / "policy" / "VERIFICATION.md").write_text("\n".join(out), encoding="utf-8")
    print(f"정책 {len(rows)} · 시험 차단 {tb} 통과 {tp} · 두 종류 다 갖춘 정책 {covered} · 규칙 없는 정책 {len(no_rule)}")


if __name__ == "__main__":
    main()
