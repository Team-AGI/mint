"""Deterministic suggestions; only the recorded human approval enables them."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from urllib.parse import urlsplit


def github_repository_url(value: str) -> str:
    """Accept a repository identity, not an arbitrary URL the service might fetch."""
    parsed = urlsplit(value.strip())
    pieces = [piece for piece in parsed.path.split("/") if piece]
    if (
        parsed.scheme != "https"
        or parsed.hostname not in {"github.com", "www.github.com"}
        or parsed.username
        or parsed.password
        or parsed.port
        or parsed.query
        or parsed.fragment
        or not (len(pieces) == 2 or (len(pieces) >= 5 and pieces[2] == "tree"))
    ):
        raise ValueError("https://github.com/조직/저장소 형식의 URL만 제출할 수 있습니다.")
    owner, repository = pieces[:2]
    repository = repository.removesuffix(".git")
    if not owner or not repository or any(part in {".", ".."} for part in (owner, repository)):
        raise ValueError("유효한 GitHub 조직과 저장소 이름을 입력하세요.")
    return f"https://github.com/{owner}/{repository}"


def github_repository_path(value: str) -> str:
    """공식 서버 모음처럼 한 저장소에 여러 MCP가 있으면 `.../tree/<브랜치>/<경로>`로 그중 하나를 신청한다.

    복제·검사는 저장소 전체로 그대로 하고, 경로는 같은 저장소의 서로 다른 서버를 구분하는 신청 정보다.
    """
    pieces = [piece for piece in urlsplit(value.strip()).path.split("/") if piece]
    path = "/".join(pieces[4:]) if len(pieces) >= 5 and pieces[2] == "tree" else ""
    if path and not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*", path):
        raise ValueError("저장소 안 경로는 영문·숫자·._- 로 된 폴더 경로여야 합니다.")
    return path


def digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                                     default=str).encode()).hexdigest()


def server_id(row: dict) -> str:
    address = urlsplit(row.get("endpoint_url") or row.get("repository_url") or "")
    source = address.hostname if row.get("intake_kind") == "remote-endpoint" else address.path.strip("/")
    # A monorepo holds many servers: name each by its folder, not by the owner every one of them shares
    # (Named by owner, filesystem, memory and sequentialthinking would all show as "modelcontextprotocol-…" to the harness.)
    if row.get("intake_kind") != "remote-endpoint" and (row.get("repository_path") or "").strip("/"):
        source = row["repository_path"].strip("/").rsplit("/", 1)[-1]
    slug = re.sub(r"[^a-z0-9]+", "-", (source or "mcp").lower()).strip("-")
    slug = re.sub(r"^[^a-z]+", "", slug)[:21].rstrip("-") or "mcp"
    return f"{slug}-{str(row['id']).replace('-', '')[:8]}"


EXEC_WORD = re.compile(r"^(?:command|cmd$|script|shell|exec|javascript)")


def arg_words(name: str) -> list[str]:
    """Words of an argument name split at _, -, spaces and camelCase: `shellCommand` -> shell, command."""
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", str(name))]


def action(tool: dict) -> str:
    hints = {k.replace("_", "").lower(): v for k, v in (tool.get("annotations") or {}).items()}
    names = (tool.get("input_schema") or {}).get("properties") or {}
    # Whole words only: `description` or `transcript` is not a script argument.
    if hints.get("destructivehint") is True or any(EXEC_WORD.match(w) for n in names for w in arg_words(n)):
        return "x"
    if tool.get("suggested") in {"r", "w", "x"}:
        return tool["suggested"]
    from .core import suggested_action  # the same rule as observation, including the read-verb names
    return suggested_action(tool.get("annotations"), tool.get("name") or "")


SEND_WORDS = {"send", "post", "upload", "publish", "email", "mail", "webhook", "notify", "share", "tweet", "message", "sms"}


def reaches_outside(tool: dict) -> bool:
    """Whether a local tool can carry data off the PC: it says so (openWorldHint), it takes an address, or its name
    sends. A tool that declares nothing is not assumed to; a local binary analyser is not an external transfer."""
    hints = tool.get("annotations") or {}
    world = hints.get("openWorldHint", hints.get("open_world_hint"))
    if world is not None:
        return bool(world)
    from . import review  # review imports this module
    words = {w.lower() for w in re.split(r"[_\-\s.]|(?<=[a-z])(?=[A-Z])", str(tool.get("name") or "")) if w}
    return review.has_address_argument(tool.get("input_schema")) or bool(words & SEND_WORDS)


def risk_input(row: dict, tools: list[dict]) -> dict:
    stated = row.get("risk_input") or {}
    text = json.dumps(tools, ensure_ascii=False).lower()
    personal = "sensitive" if re.search(r"health|medical|biometric|건강|의료|민감", text) else (
        "unique_id" if re.search(r"passport|ssn|주민등록|여권", text) else (
            "general" if re.search(r"email|phone|customer|person|이메일|고객|개인", text) else "none"))
    return {"data_class": stated.get("data_class", "important"), "personal_data": personal,
            "external_transfer": row.get("intake_kind") == "remote-endpoint" or any(reaches_outside(t) for t in tools),
            "permission": max((action(t) for t in tools), key=lambda a: "rwx".index(a), default="x"),
            "users": 1, "autonomy": "autonomous"}


# A host the contract itself names: written with a scheme, or ending in a common public suffix so that file
# names (README.md, index.js) are not read as hosts.
_HOST = re.compile(r"(?<![\w@.-])(?:(https?)://)?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9])(?![\w-])", re.I)
_PUBLIC_SUFFIX = {"com", "org", "net", "io", "dev", "aws", "ai", "app", "cloud", "co", "gov", "edu", "kr", "info"}
_NOT_DESTINATION = {"json-schema.org", "www.w3.org"}


def suggested_destinations(row: dict, tool: dict) -> list[str]:
    """Hosts an address argument is meant for: a remote server's own host and hosts its contract names.

    Only a suggestion on the approval screen; the person approving confirms or edits it (with nothing
    suggested, a documentation reader's URL argument was registered to match no address at all)."""
    hosts = [urlsplit(row.get("endpoint_url") or "").hostname] if row.get("intake_kind") == "remote-endpoint" else []
    text = json.dumps({"description": tool.get("description"), "input_schema": tool.get("input_schema")}, ensure_ascii=False)
    hosts += [host for scheme, host in _HOST.findall(text) if scheme or host.rsplit(".", 1)[-1].lower() in _PUBLIC_SUFFIX]
    found = []
    for host in (h.lower() for h in hosts if h):
        if host not in found and host not in _NOT_DESTINATION:
            found.append(host)
    return found[:10]


def tool_reviews(row: dict, tools: list[dict], addressed: frozenset | set = frozenset()) -> dict:
    # Only tools with an address argument get suggested destinations; an argument name alone grants nothing.
    # The transfer grade follows the request's data grade: PAC-12 pairs destination and grade exactly, so a
    # 「내부」 server proposed at 「공개」 would block every call to its approved destination. 「중요」 never transfers.
    stated = row.get("data_class") or (row.get("risk_input") or {}).get("data_class")
    grade = stated if stated in ("public", "nonimportant") else "public"
    return {t["name"]: {"purpose": row["purpose"][:200], "asset": row["display_name"][:200],
                        "destinations": suggested_destinations(row, t) if t["name"] in addressed else [],
                        "inputs": list((t.get("input_schema") or {}).get("properties") or {}),
                        "mask": True, "grade": grade, "accepts_from": [], "consent": False}
            for t in tools}


def supplier(row: dict) -> dict:
    record = row.get("provenance") or {}
    return {**(record.get("supplier_metadata") or {}), **((row.get("evidence") or {}).get("supplier_assurance") or {})}


def source_record(row: dict, found: dict) -> dict:
    if row.get("intake_kind") != "remote-endpoint":
        return row.get("provenance") or {}
    return {"kind": "provider-hosted", "source_url": row["endpoint_url"], "version": found["version"],
            "version_immutable": False, "license": {"spdx": None, "applicable": False},
            "artifact": {"applicable": False, "reason": "해당 없음", "endpoint": row["endpoint_url"]},
            "contract_sha256": found["catalog_hash"]}


def basis(row: dict) -> str:
    return digest({**{key: row.get(key) for key in ("submitted_by", "repository_url", "endpoint_url", "commit_sha",
                   "source_ref", "purpose", "requested_tools")},
                   "data_class": (row.get("risk_input") or {}).get("data_class", "important"),
                   "artifact": (row.get("provenance") or {}).get("artifact") if row.get("intake_kind") == "repository" else None})


def scan_basis(gate: dict) -> str:
    critical = gate.get("critical") or {}
    return digest({"scanners": gate.get("scanners"), "vuln_db": (gate.get("vuln_db") or {}).get("updated_at"),
                   "critical": {"count": critical.get("count"), "ids": critical.get("ids")}})


# 공식 modelcontextprotocol/servers 이미지의 PC 격리 실행 기본값. 승인 화면이 미리 채울 뿐이며 관리자가 바꾼다.
# 서명 전 검사(local_jobs.manifest_errors)·이미지 저장소 허용은 그대로 적용돼 승인 범위는 넓어지지 않는다.
OFFICIAL_SERVERS = "https://github.com/modelcontextprotocol/servers"
_LOCAL = {"image": "", "command": [], "mounts": [], "env": {}, "reason_kind": "local_tool", "reason_text": ""}
LOCAL_RUN_PRESETS = {
    "src/filesystem": {**_LOCAL, "image": "mcp/filesystem", "command": ["/workspace/mcp-docs"],
                       "mounts": [{"path": "mcp-docs", "mode": "ro"}], "reason_kind": "local_file",
                       "reason_text": "PC 문서 폴더 읽기 전용 접근"},
    "src/memory": {**_LOCAL, "image": "mcp/memory", "mounts": [{"path": "mcp-memory", "mode": "rw"}],
                   "env": {"MEMORY_FILE_PATH": "/workspace/mcp-memory/memory.json"}, "reason_kind": "local_file",
                   "reason_text": "PC 폴더에 지식 그래프 영구 저장"},
    "src/sequentialthinking": {**_LOCAL, "image": "mcp/sequentialthinking", "reason_text": "PC 안에서 도는 단계별 사고 도구"},
}
# git·time 이미지는 인터프리터가 /root(0700) 아래 uv 설치에 있어 관리 계정(UID)으로 exec가 거부된다(Docker 29.8.1).
# 환경 변수·tmpfs로 풀 수 없고 루트 실행은 허용하지 않으므로 제안하지 않고 상태만 보인다.
ROOT_ONLY_IMAGES = {"src/git", "src/time"}
ROOT_ONLY_STATUS = "관리 계정으로 실행할 수 없는 이미지"


def local_run_preset(row: dict) -> dict:
    """공식 저장소의 알려진 경로만 제안한다. 같은 경로라도 다른 저장소의 서버에는 공식 이미지를 제안하지 않는다."""
    if not _official(row):
        return {}
    return copy.deepcopy(LOCAL_RUN_PRESETS.get((row.get("repository_path") or "").strip("/"), {}))


def _official(row: dict) -> bool:
    return (row.get("repository_url") or "").rstrip("/").removesuffix(".git").lower() == OFFICIAL_SERVERS


def local_run_status(row: dict) -> str:
    """제안을 못 하는 공식 이미지의 이유를 짧은 상태 문구로. 제안이 있거나 모르는 경로면 빈 문자열."""
    return ROOT_ONLY_STATUS if _official(row) and (row.get("repository_path") or "").strip("/") in ROOT_ONLY_IMAGES else ""


def managed_source_spec(row: dict) -> dict | None:
    """승인 한 번으로 신청자 PC에서 돌릴 실행 사양. 공급망 검사가 만든 소스·잠금·진입 파일을 그대로 쓴다.

    저장소별 예외 규칙은 두지 않는다. 진입 파일을 찾지 못한 소스는 CLIMINT 내려받기만 된다."""
    generated = (row.get("evidence") or {}).get("endpoint_source") or {}
    if (row.get("intake_kind") != "repository" or generated.get("commit") != row.get("commit_sha")
            or not generated.get("entrypoint") or (generated.get("runtime") == "python" and not generated.get("locks"))):
        return None
    return {**_LOCAL, "source": {**generated, "sha256": ((row.get("provenance") or {}).get("artifact") or {}).get("sha256")},
            "reason_text": (row.get("purpose") or "신청자 PC에서 실행")[:200]}


# What each tool of a request can do and which policy that brings in, for the reviewer from the first look.
# The same signals the approval screen uses (action, outside reach, description checks); nothing is executed.
EXEC_NAMES = {"execute", "exec", "shell", "command", "spawn", "eval", "terminal", "process", "subprocess"}
PATH_WORDS = {"path", "file", "filename", "filepath", "dir", "directory", "folder", "glob"}
SECRET_WORDS = {"token", "password", "passwd", "secret", "apikey", "credential", "credentials", "auth", "cookie", "key"}
PERSONAL = re.compile(r"health|medical|biometric|passport|ssn|email|phone|customer|건강|의료|민감|주민등록|여권|이메일|고객|개인", re.I)
RISK_ORDER = ["low", "medium", "high", "very_high"]


def tool_review(tool: dict) -> dict:
    """One tool: its action, a risk level and the findings, each with the policies it concerns. A finding marked
    violation breaks a policy as submitted (the tool cannot be approved as it is); the others are what the policy
    requires before or during use."""
    from . import poisoning
    act = action(tool)
    names = list(((tool.get("input_schema") or {}).get("properties") or {}))
    words = {w for n in names for w in arg_words(n)} | {n.lower().replace("_", "").replace("-", "") for n in names}
    hints = {k.replace("_", "").lower(): v for k, v in (tool.get("annotations") or {}).items()}
    tool_words = {w.lower() for w in re.split(r"[_\-\s.]|(?<=[a-z])(?=[A-Z])", str(tool.get("name") or "")) if w}
    found = []
    warnings = tool.get("warnings")
    if warnings is None:
        warnings = poisoning.findings(tool)
    if warnings:
        found.append({"code": "description", "label": "도구 설명에 모델 지시문", "policies": ["POL-I-04"], "violation": True,
                      "detail": list(warnings)[:3]})
    if any(EXEC_WORD.match(w) for n in names for w in arg_words(n)):
        found.append({"code": "command", "label": "명령 실행 인자", "policies": ["POL-E-13", "POL-I-08"], "violation": False})
    elif act != "r" and tool_words & EXEC_NAMES:  # a schema read from source may lack the arguments; the name says it
        found.append({"code": "command", "label": "명령·프로세스 실행", "policies": ["POL-E-13", "POL-I-08"], "violation": False})
    if hints.get("destructivehint") is True or tool_words & {"delete", "remove", "drop", "destroy", "purge", "truncate"}:
        found.append({"code": "destructive", "label": "삭제·되돌릴 수 없는 변경", "policies": ["POL-I-10", "POL-E-20"], "violation": False})
    if act == "w" or (act == "x" and not any(f["code"] in ("command", "destructive") for f in found)):
        found.append({"code": "write", "label": "쓰기" if act == "w" else "실행", "policies": ["POL-I-03"], "violation": False})
    if reaches_outside(tool):
        sends = bool(tool_words & SEND_WORDS)
        found.append({"code": "outside", "label": "외부 전송" if sends else "외부 주소 접근",
                      "policies": ["POL-E-07", "POL-E-08"] + (["POL-I-10", "POL-E-20"] if sends else []), "violation": False})
    if words & PATH_WORDS:
        found.append({"code": "path", "label": "파일 경로 인자", "policies": ["POL-E-09"], "violation": False})
    if words & SECRET_WORDS:
        found.append({"code": "secret", "label": "인증정보 입력", "policies": ["POL-E-05", "POL-E-28"], "violation": False})
    if PERSONAL.search(json.dumps({"d": tool.get("description"), "s": tool.get("input_schema")}, ensure_ascii=False)):
        found.append({"code": "personal", "label": "개인정보 처리", "policies": ["POL-E-05", "POL-I-02"], "violation": False})
    codes = {f["code"] for f in found}
    risk = ("very_high" if "description" in codes
            else "high" if act == "x" or codes & {"destructive", "command"} or ("write" in codes and "outside" in codes)
            else "medium" if codes & {"write", "outside", "path", "secret", "personal"} else "low")
    return {"name": tool.get("name"), "action": act, "risk": risk, "findings": found}


def tools_review(tools: list[dict] | None, static: bool = False) -> dict | None:
    """All tools of a request, highest risk first, with counts for a one-line summary; None before any are known.
    static: read from the source (a local MCP before its PC run), not from a running server."""
    if not tools:
        return None
    rows = sorted((tool_review(t) for t in tools if isinstance(t, dict) and t.get("name")),
                  key=lambda r: (-RISK_ORDER.index(r["risk"]), r["name"]))
    counts = {level: sum(1 for r in rows if r["risk"] == level) for level in RISK_ORDER}
    policies = sorted({p for r in rows for f in r["findings"] for p in f["policies"]})
    return {"tools": rows, "counts": counts, "violations": sum(1 for r in rows for f in r["findings"] if f["violation"]),
            "policies": policies, "top": next((r["risk"] for r in rows), "low"), "static": static}


def request_tools_review(evidence: dict) -> dict | None:
    """The request's tools as known now: read from the running server at submission (remote), from the approval
    proposal once prepared, else read from the source by the scan (local)."""
    live = (evidence.get("intake_contract") or {}).get("tools") or ((evidence.get("approval_proposal") or {}).get("catalog") or {}).get("tools")
    return tools_review(live) if live else tools_review(evidence.get("source_tools"), static=True)
