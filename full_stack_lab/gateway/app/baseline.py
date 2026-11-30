"""POL-O-09: a server's version and security settings against what its approval recorded."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from psycopg.types.json import Jsonb

from . import db, registry, review, upstream, user_credentials

AUTH_LABELS = {"none": "없음", "static-token": "정적 토큰", "employee-account": "직원 계정 연결"}
FIELD_LABELS = {
    "endpoint": "연결 주소", "transport": "전송 방식", "auth": "인증 방식", "oauth_issuer": "OAuth 발급자",
    "oauth_scope": "OAuth 요청 범위", "tls_verify": "TLS 검증 설정", "command": "실행 명령",
    "image": "패키지 출처·고정 버전", "source": "패키지 출처·고정 버전", "mounts": "실행 격리(마운트)",
    "env": "실행 격리(환경 변수)", "kind": "실행 위치",
}


def known(version) -> bool:
    return bool(version) and version != "unknown"


def version_pinned(spec: dict | None) -> bool:
    """A hosted server that reports a new build id on every deploy opts out with version_tracking="build"."""
    return (spec or {}).get("version_tracking") != "build"


def _origin(endpoint: str) -> str:
    url = urlsplit(endpoint)
    port = url.port or (443 if url.scheme == "https" else 80 if url.scheme == "http" else None)
    return f"{url.scheme}://{(url.hostname or '').lower()}{':' + str(port) if port else ''}{url.path.rstrip('/')}"


def profile(server_id: str) -> dict:
    """The security settings as they are now, in the form stored at approval."""
    spec = registry.server(server_id) or {}
    endpoint = spec.get("endpoint") or ""
    if spec.get("local") or endpoint.startswith("local:"):
        manifest = (spec.get("local") or {}).get("manifest") or {}
        return {"kind": "local", "command": manifest.get("command"), "image": manifest.get("image"),
                "source": manifest.get("source"), "mounts": manifest.get("mounts"),
                "env": sorted(manifest.get("env") or {})}
    service = user_credentials.service_for(spec)
    try:
        mode = "employee-account" if service else ("static-token" if upstream.credential_choice(endpoint)[1] == "operator" else "none")
    except upstream.CredentialUnavailable:
        mode = "static-token"
    return {"kind": "remote", "endpoint": _origin(endpoint), "transport": spec.get("transport") or "streamable-http",
            "auth": mode,
            "oauth_issuer": urlsplit(service["device_code_url"]).hostname if service else None,
            "oauth_scope": sorted(user_credentials.DEVICE_SCOPES.split()) if service else None,
            "tls_verify": bool(upstream.TLS_VERIFY)}


def diff(approved: dict, observed: dict) -> list[str]:
    changes = []
    labels = set()
    for key in sorted(set(approved) | set(observed)):
        if approved.get(key) == observed.get(key) or FIELD_LABELS.get(key, key) in labels:
            continue
        labels.add(FIELD_LABELS.get(key, key))
        if key == "auth":
            changes.append(f"인증 방식 변경 ({AUTH_LABELS.get(approved.get(key), approved.get(key))} → "
                           f"{AUTH_LABELS.get(observed.get(key), observed.get(key))})")
        else:
            changes.append(f"{FIELD_LABELS.get(key, key)} 변경")
    return changes


# A release number: 1.2, 1.2.3, v4.0.2, 1.2.3-rc.1. Build ids ("remote-1a2b3c4", a date stamp) are not compared:
# hosted servers answer from pods that report different builds of the same release.
_RELEASE = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def release(version) -> tuple | None:
    match = _RELEASE.fullmatch(str(version or "").strip())
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    return int(major), int(minor), int(patch or 0), pre or ""


def version_change(spec: dict | None, approved, observed) -> str | None:
    if not (version_pinned(spec) and known(approved) and known(observed)):
        return None
    before, after = release(approved), release(observed)
    # Build metadata (+...) never counts; anything that is not a release number is a build id.
    if before and after and before != after:
        return f"서버 판본 {approved} → {observed}"
    return None


async def security_changes(server_id: str, approved) -> list[str]:
    """What differs from the approval. A server with no recorded settings (approved before this control)
    takes the first observation as its baseline, on the record, and is not blocked."""
    observed = profile(server_id)
    if approved is None:
        row = await db.fetch_one(
            "UPDATE mcp_servers SET approved_security=%s WHERE id=%s AND approved_security IS NULL RETURNING id",
            (Jsonb(observed), server_id))
        if row:
            await review.record_event("baseline-adopted", "recorded", "server", server_id, "system",
                                      reason="승인 기준이 없던 서버: 첫 관측값을 승인 기준으로 채택했습니다.",
                                      scope={"security": observed})
        return []
    return diff(approved, observed)
