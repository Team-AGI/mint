"""POL-E-09: a file path must lie inside a folder approved for this server, checked before the call is sent.

The Gateway compares path strings only. Resolving symlinks needs the real file system, which exists
where the server runs: a local server is started by the device runner with the approved folders as its
only mounts (openat/O_NOFOLLOW pinned), so a link inside a mount cannot lead out of it. A built-in
server's folders come from the reviewed capability grant.
"""
from __future__ import annotations

import posixpath
import re

from . import classify, pac

# Argument names that carry a file location. Applied to local servers and to servers whose classifier
# reads paths; a remote provider's `path` (a repository-relative name) is not a file on a disk we govern.
PATH_KEY = {"path", "paths", "file", "files", "filepath", "filename", "dir", "directory", "folder", "source",
            "destination", "outputpath", "repopath", "cwd", "root"}
WILDCARD = re.compile(r"[*?\[]")
DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
WORKSPACE = "/workspace"  # where the device runner mounts each approved folder inside the container


def _key(name) -> str:
    return str(name).replace("_", "").replace("-", "").lower()


def path_values(arguments: dict):
    """(argument name, value) of every path-like argument, lists under `paths`/`files` included."""
    def walk(value, name):
        if isinstance(value, dict):
            for key, item in value.items():
                yield from walk(item, key)
        elif isinstance(value, list):
            for item in value:
                yield from walk(item, name)
        elif _key(name) in PATH_KEY or (isinstance(value, str) and value.lower().startswith("file:")):
            yield name, value
    yield from walk(arguments, "")


def canonical(raw) -> tuple[str, bool] | None:
    """(normalised absolute path, windows style) or None when the target cannot be established."""
    if not isinstance(raw, str) or not raw.strip() or raw != raw.strip():
        return None
    if "\x00" in raw or raw.startswith("~") or WILDCARD.search(raw) or classify.EVASIVE_PATH.search(raw):
        return None
    windows = bool(DRIVE.match(raw)) or "\\" in raw
    text = raw.replace("\\", "/") if windows else raw
    if raw.startswith(("\\\\", "//")) or (not windows and not text.startswith("/")) or (windows and not DRIVE.match(raw)):
        return None  # UNC, device (\\.\ \\?\) and relative paths
    parts = text.split("/")
    if ".." in parts or (windows and any(p != p.rstrip(" .") for p in parts)):
        return None
    if windows:
        return "/".join(p for p in parts if p not in ("", ".")).casefold(), True
    return posixpath.normpath(text), False


def inside(path: tuple[str, bool], root: tuple[str, bool]) -> bool:
    if path[1] != root[1] or root[0] in {"/", ""}:
        return False
    return path[0] == root[0] or path[0].startswith(root[0].rstrip("/") + "/")


def approved_roots(spec: dict, principal: dict, cls: classify.Classification, arguments: dict) -> list[str]:
    if spec.get("deployment") == "local":
        manifest = (spec.get("local") or {}).get("manifest") or {}
        return [f"{WORKSPACE}/{m['path']}" for m in manifest.get("mounts") or [] if isinstance(m, dict) and m.get("path")]
    grant = pac.scope(principal, cls.server, cls.tool, cls.action, [], arguments)
    return list(grant.get("path_roots") or []) if grant.get("allowed") else []


def applies(spec: dict, cls: classify.Classification) -> bool:
    return spec.get("deployment") == "local" or any(r.kind == "path" for r in cls.resources)


def check(spec: dict, principal: dict, cls: classify.Classification, tool_row: dict | None, arguments: dict) -> str | None:
    """The reason to refuse before any file is read, or None."""
    if not applies(spec, cls):
        return None
    given = list(path_values(arguments))
    schema = ((tool_row or {}).get("input_schema") or {})
    needed = [k for k in (schema.get("required") or []) if _key(k) in PATH_KEY]
    given_names = {_key(name) for name, _ in given}
    if not given and not needed:
        return None
    if any(_key(k) not in given_names for k in needed):
        return "대상 경로가 지정되지 않아 파일에 접근하지 않았습니다. 승인된 폴더 안의 절대 경로를 지정하세요."
    try:
        listed = approved_roots(spec, principal, cls, arguments)
    except Exception:  # noqa: BLE001  a grant that cannot be read approves nothing
        listed = []
    roots = [r for r in (canonical(x) for x in listed) if r]
    if not roots:
        return "승인된 폴더가 정해지지 않아 파일에 접근하지 않았습니다. 관리자에게 접근할 폴더의 승인을 요청하세요."
    for name, value in given:
        path = canonical(value)
        if path is None:
            return (f"경로 인자 {name or '(목록)'}의 대상 위치를 확인할 수 없어 파일에 접근하지 않았습니다. "
                    "상위 폴더 이동·와일드카드·네트워크 경로 없이 승인된 폴더 안의 절대 경로를 지정하세요.")
        if not any(inside(path, root) for root in roots):
            return f"경로 인자 {name or '(목록)'}가 승인된 폴더 밖이어서 파일에 접근하지 않았습니다. 승인된 폴더 안의 파일을 지정하세요."
    return None
