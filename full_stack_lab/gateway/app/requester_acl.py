"""POL-E-18: a document opened with a shared server account is opened only if the requester may open it.

Three kinds of server are told apart. A server that connects as the employee's own account (GitHub) judges
the requester itself; a server with no credential at all serves public material; only a server that holds
one account for everybody (the internal Git service, an operator-supplied key) needs this check, and only
for data that is not public. Whether the requester may open the document comes from the provider where it
can be asked (the internal Git service), else from an individual approval that names the requester.
"""
from __future__ import annotations

import os
from urllib.parse import quote

import httpx

from . import classify, registry, upstream, user_credentials

DOC_KEYS = {"docid", "documentid", "pageid", "fileid", "resourceid", "docref", "documentkey", "dockey", "doc", "document"}
# Mirrors agent_service.gitea_login: the employee's Gitea user name.
GITEA_RESERVED = {"api", "assets", "attachments", "avatar", "avatars", "captcha", "explore", "ghost", "gitea-actions",
                  "issues", "login", "metrics", "milestones", "notifications", "org", "pulls", "repo", "repo-avatars", "user"}
LEVEL = {"none": 0, "read": 1, "write": 2, "admin": 3, "owner": 3}
REASONS = {
    "missing": "서버 계정으로 여는 내부 문서는 대상 문서를 지정해야 요청자 권한을 확인할 수 있습니다. 문서 또는 저장소를 지정해 다시 요청하세요.",
    "denied": "이 문서에 대한 요청자 본인의 접근 권한이 없어 열지 않았습니다. 문서 소유 부서에 권한을 요청하세요.",
    "unknown": "요청자의 문서 권한을 확인하지 못해 열지 않았습니다. 잠시 후 다시 시도하거나 관리자에게 문의하세요.",
}


def _key(name) -> str:
    return str(name).replace("_", "").replace("-", "").lower()


def shared_account(spec: dict, user_token: str) -> bool:
    if spec.get("deployment") == "local" or user_credentials.service_for(spec):
        return False
    return bool(spec.get("server_held_credentials")) or (
        bool(spec.get("endpoint")) and upstream.credential_source(spec["endpoint"], user_token) == "operator")


def document(spec: dict, cls: classify.Classification, tool_row: dict | None, arguments: dict) -> tuple[bool, str | None]:
    """(is this a document call, the document it names). A call that declares a document but names none is still one."""
    declared = {_key(k) for k in (((tool_row or {}).get("input_schema") or {}).get("properties") or {})}
    given = {_key(k): v for k, v in arguments.items()}
    if cls.primary.kind == "repository":
        return True, cls.primary.id
    if is_gitea(spec) and (cls.primary.kind == "repository-list" or "repo" in declared | given.keys()):
        owner, repo = given.get("owner"), given.get("repo")
        return True, f"{owner}/{repo}".lower() if owner and repo and isinstance(owner, str) and isinstance(repo, str) else None
    if declared & DOC_KEYS or given.keys() & DOC_KEYS:
        value = next((v for k, v in given.items() if k in DOC_KEYS), None)
        return True, str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip() else None
    return False, None


def gitea_login(email: str) -> str:
    name = email.split("@", 1)[0].lower()
    return name + "-mcpgw" if name in GITEA_RESERVED else name


async def gitea_permission(principal: dict, repository: str) -> str | None:
    """The requester's own permission on the repository, or None when it cannot be asked."""
    email = principal.get("email") or ""
    if "@" not in email or email.endswith("@mint.local") or not os.getenv("GITEA_ADMIN_PASSWORD"):
        return None
    owner, _, repo = repository.partition("/")
    if not owner or not repo:
        return None
    try:
        async with httpx.AsyncClient(base_url=os.getenv("GITEA_ADMIN_URL", "http://corp-git:3000").rstrip("/"), timeout=5,
                                     trust_env=False, auth=(os.getenv("GITEA_ADMIN_USER", "corpadmin"),
                                                            os.getenv("GITEA_ADMIN_PASSWORD", ""))) as client:
            answer = await client.get(f"/api/v1/repos/{quote(owner)}/{quote(repo)}/collaborators/"
                                      f"{quote(gitea_login(email))}/permission")
        if answer.status_code == 404:
            return "none"
        answer.raise_for_status()
        return str(answer.json().get("permission") or "") if isinstance(answer.json(), dict) else None
    except (httpx.HTTPError, ValueError):
        return None


def is_gitea(spec: dict) -> bool:
    return any(c.get("verify") == "gitea-token" or c.get("system") == "corp-git" for c in spec.get("server_held_credentials") or [])


async def check(spec: dict, principal: dict, cls: classify.Classification, tool_row: dict | None, arguments: dict) -> str | None:
    """The reason to refuse before the document is opened, or None."""
    if spec.get("data_class") == "public" or not shared_account(spec, principal["token"]):
        return None
    is_document, doc_id = document(spec, cls, tool_row, arguments)
    if not is_document:
        return None
    if not doc_id or cls.primary.kind == "repository-list":
        return REASONS["missing"]
    if cls.data_class == "public":
        return None
    if is_gitea(spec):
        level = await gitea_permission(principal, doc_id)
        if level is None or level not in LEVEL:
            return REASONS["unknown"]
        return None if LEVEL[level] >= (1 if cls.action == "r" else 2) else REASONS["denied"]
    audience = registry.allowed_principals(cls.server)
    approved = registry.server(cls.server) or spec
    if approved.get("allowed_org_ids") or approved.get("allowed_departments"):
        # An approval for organisation units names nobody: membership of a unit is not a grant to the documents a
        # shared server account can open.
        return REASONS["unknown"]
    if isinstance(audience, list) and principal["token"] in audience:
        return None  # the reviewer named this person for this server
    return REASONS["unknown"]
