"""POL-E-28: what the decision ledger may keep of a call.

The ledger proves which call it was and how it was decided: request and trace IDs, server, tool,
policy ID, verdict, reason. It is append-only, so anything copied into it cannot be forgotten later.
Argument values (document bodies, tokens, mail addresses) are therefore reduced to their shape before
the row is written, and the same values are cut out of other stored text such as the reason,
summary and policy input. Free-form tool errors are replaced with a fixed category. A keyed digest
of the arguments still lets a later identical request find this row.
"""
from __future__ import annotations

import copy
import hmac
import json
import os
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .classify import SECRET_PATTERNS

# Keyed: a bare hash of a short value (an address, a number) can be guessed back by hashing candidates.
_KEY = os.getenv("FLOW_FINGERPRINT_PEPPER", "").encode()
# Shorter values ("r", "yes", "main") are too common to identify anything and would shred ordinary text.
MIN_VALUE_CHARS = 4
VALUE_MARK = "[인자값]"  # no space: a URL that held a value is still masked as one URL
SECRET_MARK = "[비밀정보]"
EMAIL = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})")
URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>]+")
# Paths in the policy input that hold argument values or values derived from them.
_ARGUMENT_PATHS = (
    ("pac", "request", "arguments"), ("pac", "request", "targets"),
    ("pac", "facts", "parameters", "canonical_arguments"), ("pac", "facts", "parameters", "derived_targets"),
    ("pac", "facts", "approval", "targets"),
)
# Argument names whose values are credentials wherever they turn up, identifiers included.
SECRET_KEY = re.compile(r"token|secret|passw|pwd|api[_-]?key|apikey|auth|credential|cookie|session|private[_-]?key", re.IGNORECASE)
# Read back by the console (residency view) and the audit of the applied transfer purpose (an approval
# record value): hosts, regions and approved purposes, not argument values.
_KEEP_PATHS = (("pac", "facts", "residency"), ("request", "transfer_purpose"))


def arguments_digest(arguments: dict) -> str:
    body = json.dumps(arguments, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(_KEY, b"audit-arguments:" + body, "sha256").hexdigest()


def shape(value: Any, depth: int = 0) -> Any:
    """Keys and value lengths, never the values."""
    if isinstance(value, str):
        return f"[{len(value)}자]"
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return "[숫자]"
    if isinstance(value, dict):
        return {k: shape(v, depth + 1) for k, v in value.items()} if depth < 4 else "[객체]"
    if isinstance(value, list):
        return [shape(v, depth + 1) for v in value[:50]] if depth < 4 else f"[{len(value)}개]"
    return "[값]"


def _mask_url(match: re.Match) -> str:
    try:
        parts = urlsplit(match.group(0))
        host = parts.hostname or ""
        netloc = host + (f":{parts.port}" if parts.port else "")
        # Query strings and fragments carry tokens and search terms; credentials in userinfo never belong here.
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except ValueError:
        return VALUE_MARK


def scrub(text: Any, values: list[str]) -> Any:
    """The text with argument values, credentials, mailbox names and URL queries taken out."""
    if not isinstance(text, str) or not text:
        return text
    for value in values:
        if value in text:
            text = text.replace(value, VALUE_MARK)
    for pattern in SECRET_PATTERNS.values():
        text = re.sub(pattern, SECRET_MARK, text)
    text = URL.sub(_mask_url, text)
    # The domain says where it went; the mailbox name is the personal part.
    return EMAIL.sub(lambda m: "***@" + m.group(1), text)


def _scrub_tree(value: Any, values: list[str]) -> Any:
    if isinstance(value, str):
        return scrub(value, values)
    if isinstance(value, dict):
        return {k: _scrub_tree(v, values) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_tree(v, values) for v in value]
    return value


def argument_values(arguments: Any) -> list[str]:
    """Every string in the arguments long enough to identify something, longest first."""
    found, pending = set(), [arguments]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if len(item.strip()) >= MIN_VALUE_CHARS:
                found.add(item)
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    # Longest first, so a value that contains another is removed whole.
    return sorted(found, key=len, reverse=True)


def secret_values(arguments: Any) -> list[str]:
    """Values held under credential-like argument names."""
    found, pending = set(), [arguments]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if isinstance(value, str) and SECRET_KEY.search(str(key)) and len(value) >= MIN_VALUE_CHARS:
                    found.add(value)
                else:
                    pending.append(value)
        elif isinstance(item, list):
            pending.extend(item)
    return sorted(found, key=len, reverse=True)


_CREDENTIAL_NAME = re.compile(r"(?:^|_)(?:token|secret|passw(?:or)?d|pwd|api_?key|auth|authorization|credentials?|cookie|"
                              r"private_?key|client_?secret|access_?key|session_?(?:id|key|token))(?:$|_)")
_ASSIGNMENT = re.compile(r"(?i)((?:authorization|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|client[_-]?secret|"
                         r"password|passwd|secret|credential|token)[\"']?\s*[:=]\s*[\"']?(?:(?:bearer|basic|token)\s+)?)"
                         r"([^\s\"'&,;}]{4,})")
_SCHEME = re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}")


def credential_name(key: Any) -> bool:
    """An argument name that holds a credential: api_key, accessToken, client-secret, password, …"""
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key)).lower().replace("-", "_")
    return bool(_CREDENTIAL_NAME.search(words))


def mask_credentials(value: Any, whole: frozenset[str] | set[str] = frozenset()) -> Any:
    """A copy with credentials replaced by SECRET_MARK, for records that keep argument values: values under
    credential names, known secret shapes, key=value assignments, Bearer/Basic tokens, and the strings in `whole`
    (found by Gitleaks, which reports a rule and no span) entirely. Everything else stays as it was."""
    if isinstance(value, dict):
        return {k: SECRET_MARK if isinstance(v, str) and v.strip() and credential_name(k) else mask_credentials(v, whole)
                for k, v in value.items()}
    if isinstance(value, list):
        return [mask_credentials(v, whole) for v in value]
    if not isinstance(value, str) or not value:
        return value
    if value in whole:
        return SECRET_MARK
    for pattern in SECRET_PATTERNS.values():
        value = re.sub(pattern, SECRET_MARK, value)
    value = _ASSIGNMENT.sub(lambda m: m.group(1) + SECRET_MARK, value)
    return _SCHEME.sub(lambda m: f"{m.group(1)} {SECRET_MARK}", value)


def string_leaves(value: Any) -> list[str]:
    found, pending = [], [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return found


def _policy_input(document: dict, values: list[str]) -> dict:
    document = copy.deepcopy(document)
    for path in _ARGUMENT_PATHS:
        node = document
        for key in path[:-1]:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict) and path[-1] in node:
            node[path[-1]] = shape(node[path[-1]])
    bindings = (((document.get("pac") or {}).get("facts") or {}).get("approval") or {}).get("parameter_bindings")
    for binding in bindings if isinstance(bindings, list) else []:
        if isinstance(binding, dict) and "allowed_values" in binding:
            binding["allowed_values"] = shape(binding["allowed_values"])
    kept = {}
    for path in _KEEP_PATHS:
        node = document
        for key in path[:-1]:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict) and path[-1] in node:
            kept[path] = (node, node.pop(path[-1]))
    document = _scrub_tree(document, values)
    for path, (_, value) in kept.items():
        node = document
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    # Replay of recorded inputs needs the real values; a minimized input is evidence, not a replay case.
    document["audit_minimized"] = True
    return document


def payload(request_payload: dict) -> dict:
    recorded = {k: v for k, v in request_payload.items() if k != "arguments"}
    if isinstance(request_payload.get("arguments"), dict):
        recorded["arguments"] = shape(request_payload["arguments"])
        recorded["arguments_digest"] = arguments_digest(request_payload["arguments"])
    return recorded


def error_summary(event: dict) -> str | None:
    """Produce a fixed audit label without copying text supplied by the tool or an exception."""
    if event.get("policy_id") == "MCP-OUTPUT-001":
        return "도구 출력 검증 실패"
    if event.get("error_kind") == "timeout":
        return "시간 초과"
    task = (event.get("outcome") or {}).get("task")
    if task in {"제공자 인증 실패", "제공자 접근 거부", "제공자 한도 초과"}:
        return task
    if task == "도구 오류":
        return "도구 오류"
    if event.get("policy_id") == "MCP-UPSTREAM-001":
        return "하위 연결 또는 응답 오류"
    if event.get("error"):
        return "요청 처리 오류"
    return None


def record(row: dict, arguments: Any) -> dict:
    """The ledger row as it may be stored. `arguments` are the call's own arguments."""
    values, secrets = argument_values(arguments), secret_values(arguments)
    row = dict(row)
    row["request_payload"] = payload(row.get("request_payload") or {})
    row["reason"] = scrub(row.get("reason"), values)
    # Which resource and where it went stay traceable: only credentials, mailbox names and URL queries go.
    for key in ("summary", "resource_id"):
        row[key] = scrub(row.get(key), secrets)
    for key in ("destinations", "conflicts", "obligations", "restrictions"):
        # Destination values are kept as masked text (domain, path) so the ledger still says where it went.
        row[key] = _scrub_tree(row.get(key), values if key != "destinations" else secrets)
    if isinstance(row.get("policy_input"), dict):
        row["policy_input"] = _policy_input(row["policy_input"], values)
    return row
