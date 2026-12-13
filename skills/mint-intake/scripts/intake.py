"""Submit and read employee requests through the installed MINT PC CLI."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from urllib.parse import unquote, urlsplit

SECRET = re.compile(
    r"\b(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}|(?:api[_ -]?key|password|passwd|access[_ -]?token|client[_ -]?secret)"
    r"\s*[:=]\s*\S+|sk-(?:[\w-]{12,})|gh[pousr]_[\w]{16,}|github_pat_[\w]+)\b",
    re.IGNORECASE,
)


def parse_address(raw):
    address = raw.strip()
    try:
        parts = urlsplit(address)
        port = parts.port
    except ValueError:
        raise ValueError("주소는 올바른 HTTPS URL이어야 합니다.") from None
    if (parts.scheme != "https" or not parts.hostname or len(address) > ADDRESS_LIMIT
            or any(not c.isprintable() or c.isspace() or c == "\\" for c in address)):
        raise ValueError("주소는 올바른 HTTPS URL이어야 합니다.")
    if parts.username is not None or parts.password is not None or "?" in address or "#" in address:
        raise ValueError("계정, 쿼리, 조각을 제외한 도입 대상 주소를 입력하세요.")
    if SECRET.search(unquote(address)):
        raise ValueError("주소에 포함된 자격 증명을 제거하세요.")
    return address, parts, port


def executable_prefix(command):
    executable = shutil.which(command)
    if not executable:
        raise ValueError(CLI_UNAVAILABLE)
    path = Path(executable).absolute()
    if os.name == "nt" and path.suffix.lower() in (".cmd", ".bat"):
        return windows_prefix(path)
    return [str(path)]


def cli_prefix(explicit):
    try:
        prefix = executable_prefix(explicit or "mint")
        submit = call(prefix, ["request", "--help"])
        listing = call(prefix, ["requests", "--help"])
    except ValueError:
        raise ValueError(CLI_UNAVAILABLE) from None
    if "--source" in submit and "--purpose" in submit and "--json" in listing:
        return prefix
    raise ValueError(CLI_UNAVAILABLE)


def call(prefix, args, write=False):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    try:
        result = subprocess.run(
            [*prefix, *args], stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="replace", timeout=120 if write else 30, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError(UNCONFIRMED if write else LIST_UNAVAILABLE) from None
    if result.returncode:
        raise ValueError(UNCONFIRMED if write else LIST_UNAVAILABLE)
    return result.stdout.strip()


def json_result(result, error):
    try:
        row = json.loads(result)
    except (ValueError, TypeError):
        raise ValueError(error) from None
    if not isinstance(row, dict):
        raise ValueError(error)
    return row


def rows_at(document, key):
    rows = document.get(key)
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(LIST_UNAVAILABLE)
    return rows


def visible(row, fields):
    return {key: row[key] for key in fields if isinstance(row.get(key), str)}


def validated_purpose(raw):
    purpose = raw.strip()
    if not MIN_PURPOSE <= len(purpose) <= MAX_PURPOSE:
        raise ValueError(f"사용 목적은 {MIN_PURPOSE}~{MAX_PURPOSE}자로 적으세요.")
    if "\0" in purpose or SECRET.search(purpose):
        raise ValueError("사용 목적에 포함된 자격 증명을 제거하세요.")
    return purpose



ADDRESS_LIMIT = 300
MIN_PURPOSE, MAX_PURPOSE = 10, 1000
CLI_UNAVAILABLE = "단독형 직원용 CLI를 찾을 수 없습니다. 설치 명령 이름이나 경로를 --cli로 지정하세요."
LIST_UNAVAILABLE = "단독형 mint requests --json에서 신청 내역을 확인하지 못했습니다. 직원 PC 연결을 확인하세요."
UNCONFIRMED = "신청 접수 여부를 확인하지 못했습니다. 다시 제출하기 전에 상태를 조회하세요."
FIELDS = ("name", "status", "created_at", "registered_server_id")


def windows_prefix(path):
    # This is the standalone product's installed launcher layout. Pass data directly to Python.
    root = path.parent.parent
    python, entry = root / "python" / "python.exe", root / "windows_status.py"
    if not python.is_file() or not entry.is_file():
        raise ValueError("단독형 MINT의 Windows 명령을 찾을 수 없습니다.")
    return [str(python), "-X", "utf8", "-B", "-I", "-S", str(entry)]


def target_name(raw):
    _, parts, port = parse_address(raw)
    segments = [part for part in parts.path.split("/") if part]
    if (parts.hostname in ("github.com", "www.github.com") and not port
            and (len(segments) == 2 or (len(segments) >= 5 and segments[2] == "tree"))):
        name = segments[1].removesuffix(".git")
        if len(segments) >= 5:
            name += "/" + "/".join(segments[4:])
        target = f"github.com/{segments[0]}/{name}"
    else:
        target = (parts.hostname + (f":{port}" if port else "") + parts.path)
    if len(target) > 80:
        target = target[:67] + "-" + sha256(target.encode()).hexdigest()[:12]
    return target


def list_requests(prefix, name):
    document = json_result(call(prefix, ["requests", "--json"]), LIST_UNAVAILABLE)
    rows = rows_at(document, "applications") + rows_at(document, "requests")
    matches, seen = [], set()
    for row in rows:
        if not isinstance(row.get("name"), str) or not isinstance(row.get("status"), str):
            raise ValueError(LIST_UNAVAILABLE)
        item = visible(row, FIELDS)
        key = (item["name"], item["status"], item.get("created_at"))
        if (name is None or item["name"] == name) and key not in seen:
            seen.add(key)
            matches.append(item)
    return matches


def submit_request(prefix, name, address, purpose):
    result = call(prefix, ["request", name, "--source=" + address, "--purpose=" + purpose], write=True)
    if result.startswith("이미 요청함"):
        return {"name": name, "state": "기존 신청"}
    if result.startswith("요청함"):
        return {"name": name, "state": "접수"}
    if urlsplit(address).hostname in ("github.com", "www.github.com"):
        if result == "이미 최신 승인 판을 쓰고 있습니다.":
            return {"name": name, "state": "최신 승인 판 사용 중", "next": "mint servers"}
        if "새 판" in result:
            return {"name": name, "state": "새 판 검토 안내", "next": "mint requests"}
    raise ValueError(UNCONFIRMED)



def main():
    parser = argparse.ArgumentParser(description="단독형 MINT 도입 신청")
    parser.add_argument("--cli", help="단독형 직원용 CLI 이름 또는 실행 파일 경로")
    modes = parser.add_subparsers(dest="action", required=True)
    submit = modes.add_parser("submit")
    submit.add_argument("--address", required=True)
    submit.add_argument("--purpose", required=True)
    status = modes.add_parser("status")
    status.add_argument("--address")
    args = parser.parse_args()
    try:
        name = target_name(args.address) if args.address is not None else None
        purpose = validated_purpose(args.purpose) if args.action == "submit" else None
        prefix = cli_prefix(args.cli)
        rows = list_requests(prefix, name)
        report = {"requests": rows}
        if args.action == "submit":
            active = [row for row in rows if row["status"] not in ("FAILED", "REJECTED", "CLOSED")]
            report = (
                {"state": "기존 신청", "requests": active}
                if active else submit_request(prefix, name, args.address.strip(), purpose)
            )
        print(json.dumps(report, ensure_ascii=False))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
