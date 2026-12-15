"""Console login, workspace and chat routes, and the administrator operations behind them."""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import io
import logging
import os
import re
import secrets
import ssl
import tarfile
import tempfile
import zipfile
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, quote, unquote, urlsplit
from uuid import UUID, uuid4

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask
from pydantic import Field, field_validator
from psycopg.types.json import Jsonb

from . import artifact_provenance, connections, consent, db, idp, oidc, org_units, provenance, registry, review, upstream, user_credentials
from . import alert_store, intake_proposal, local_jobs, provisional, residency, risk_tier, sbom_impact, self_confirm, supplier_assurance, supplier_reputation
from .release import build_info
from .system_metrics import SystemMetrics
from .agent_contract import (ACCOUNT_STATUS_REASON, CONSOLE_SCOPE, StrictModel, ResidencyFields, ToolReview, authenticate,
                             authenticated_user, issue_token, private_key)
from .connectors import router as connectors_router
from .contract import canonical_hash
from .destination import registration_endpoint
from .intake_proposal import github_repository_path, github_repository_url
from .integrations import router as integrations_router
from .login_throttle import _login_attempts, login_allowed, record_failed_login
from .idp import router as idp_router

LOG = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).parent / "agent_static"
INTAKE_REPORT_DIR = Path(os.getenv("INTAKE_REPORT_DIR", "/intake-reports"))
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://gateway:8080")
system_metrics_sampler = SystemMetrics(GATEWAY_URL)

INTAKE_APPROVAL_LOCK = asyncio.Lock()


async def bootstrap_passwords() -> None:
    """기본 계정의 초기 비밀번호를 한 번만 채운다.

    해시를 SQL 파일에 박아두면 `.env`의 `MOCK_SSO_PASSWORD`로 바꿀 수 없고, 매
    기동마다 덮어쓰면 관리대장이 아니라 환경변수가 정본이 된다. 그래서 비어 있는
    계정만 채운다. 바꾸려면 계정 비밀번호 변경 명령을 쓴다.
    """
    await db.execute(
        """UPDATE principals SET password_hash = crypt(%s, gen_salt('bf', 12))
           WHERE password_hash IS NULL AND email IS NOT NULL""",
        (os.getenv("MOCK_SSO_PASSWORD", "test-password"),))


async def bootstrap_field_accounts() -> None:
    if os.getenv("MCP_FIELD_MODE") != "1":
        return
    # Keep the fixture in its own volume to avoid affecting field data.
    await db.execute("UPDATE principals SET status='disabled' WHERE email LIKE '%@mint.local'")
    # A second approver is a real administrator invited by root; no extra default administrators are created.
    # Earlier installs created admin1~3 and disabled them before the console opened. Only those still exactly so
    # (disabled, password the name, nothing recorded by or for them) are removed: a disabled account with its
    # initial password was never signed in to. One that was turned back on, or changed, stays as it is.
    retired = await db.fetch_all(
        """UPDATE principals p SET status='deleted', status_changed_by='install', status_changed_at=now()
            WHERE token = ANY(%s) AND status='disabled' AND status_changed_by IS NULL
              AND user_id = token AND email = token AND display_name = token
              AND role = 'admin' AND password_hash = crypt(token, password_hash)
              AND NOT EXISTS (SELECT 1 FROM approval_events e WHERE e.actor = p.token OR e.applicant = p.token OR e.target_id = p.user_id)
              AND NOT EXISTS (SELECT 1 FROM decisions d WHERE d.user_token = p.token)
              AND NOT EXISTS (SELECT 1 FROM oauth_issued_tokens t WHERE t.user_id = p.user_id)
              AND NOT EXISTS (SELECT 1 FROM account_invitations i WHERE i.issued_by = p.token)
              AND NOT EXISTS (SELECT 1 FROM mcp_intake_requests r WHERE r.submitted_by = p.token)
              AND NOT EXISTS (SELECT 1 FROM endpoint_agents a WHERE a.owner_token = p.token)
              AND NOT EXISTS (SELECT 1 FROM signup_requests s WHERE s.reviewed_by = p.token)
          RETURNING user_id""",
        (["admin1", "admin2", "admin3"],))
    for row in retired:
        await idp.revoke_principal_tokens(row["user_id"])
    for username, role in (("root", "admin"), ("user", "employee")):
        await db.execute(
            """INSERT INTO principals(token, user_id, email, display_name, role, password_hash)
               VALUES (%s,%s,%s,%s,%s,crypt(%s, gen_salt('bf', 12)))
               ON CONFLICT DO NOTHING""",  # an existing account of that name (any token) stays as it is
            (username, username, username, username, role, username),
        )
    # Endpoints a deployment retires at every start (comma-separated ids); none unless configured.
    retired = [e.strip() for e in os.getenv("RETIRED_ENDPOINTS", "").split(",") if e.strip()]
    if retired:
        await db.execute("UPDATE endpoint_agents SET status='revoked' WHERE endpoint_id = ANY(%s::text[])", (retired,))
    # AI 게이트웨이 전용 직원은 PC 키트가 없다. 그 경로의 통제는 게이트웨이 판정이 맡는다.
    await db.execute("UPDATE principals SET managed_required=true WHERE role<>'admin' AND NOT ai_gateway_only")


@asynccontextmanager
async def lifespan(_: FastAPI):
    private_key()  # fail fast if this process is not actually the token issuer
    await db.wait_until_ready()
    await db.execute((Path(__file__).parent / "agent_tables.sql").read_text())
    await db.execute((Path(__file__).parent / "policy_editor.sql").read_text())
    await db.execute((Path(__file__).parent / "lifecycle_tables.sql").read_text())
    await db.execute((Path(__file__).parent / "v2_tables.sql").read_text())
    await db.execute((Path(__file__).parent / "oidc_tables.sql").read_text())
    await db.execute((Path(__file__).parent / "ops_tables.sql").read_text())
    await db.execute((Path(__file__).parent / "local_run_tables.sql").read_text())
    from . import litellm_sync
    await litellm_sync.initialize()
    from . import disposal
    await disposal.capture_existing()
    await disposal.reconcile()
    await bootstrap_passwords()
    await bootstrap_field_accounts()
    try:
        await org_units.migrate_departments()
    except Exception:  # the console starts; the next start tries again, and accounts keep their department text
        LOG.exception("department to organisation unit migration failed")
    try:
        await review.record_solo_mode_observation()
    except Exception:  # A ledger write that fails is logged and does not stop the console from starting.
        LOG.exception("root solo mode setting was not recorded in approval_events")
    if os.getenv("MCP_FIELD_MODE") == "1":
        await reconcile_gitea_accounts()
    publish_pending = asyncio.create_task(publish_previous_source_approvals())
    provisional_sources = asyncio.create_task(provisional_source_watch())
    from . import upstream_watch
    revisions = asyncio.create_task(upstream_watch.watch())
    try:
        yield
    finally:
        publish_pending.cancel()
        provisional_sources.cancel()
        revisions.cancel()
        await asyncio.gather(publish_pending, provisional_sources, revisions, return_exceptions=True)
        await db.close()


app = FastAPI(title="MCP Governance Console · IdP", version="2.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.include_router(idp_router)
app.include_router(connectors_router)
app.include_router(integrations_router)
oidc.install(app)


def origin_key(value: str) -> tuple:
    """Scheme, host and port with the scheme's default port filled in: a browser sends
    https://host for the configured https://host:443."""
    parts = urlsplit(value.strip().rstrip("/"))
    try:
        port = parts.port
    except ValueError:
        return ("", "", 0)
    return (parts.scheme, (parts.hostname or "").lower(), port or {"http": 80, "https": 443}.get(parts.scheme, 0))


@app.middleware("http")
async def browser_boundary(request: Request, call_next):
    origin = request.headers.get("origin")
    allowed_origins = {origin_key(str(request.base_url)), origin_key(os.getenv("IDP_ISSUER", ""))} - {("", "", 0)}
    if request.method not in {"GET", "HEAD", "OPTIONS"} and origin and origin_key(origin) not in allowed_origins:
        return JSONResponse({"detail": "다른 출처의 요청은 허용하지 않습니다."}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    # 정적 자원은 비밀이 없다: 매번 재검증하되(ETag) 바뀌지 않았으면 304로 5MB를 다시 받지 않는다.
    response.headers["Cache-Control"] = "no-cache" if request.url.path.startswith("/static/") else "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    return response


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse("/login")


@app.get("/login", include_in_schema=False)
async def login_page():
    return FileResponse(STATIC_DIR / "login.html")


@app.get("/signup", include_in_schema=False)
async def signup_page():
    return FileResponse(STATIC_DIR / "signup.html")


@app.get("/workspace", include_in_schema=False)
async def workspace_page():
    return FileResponse(STATIC_DIR / "console.html")


class Login(StrictModel):
    email: str = Field(max_length=150)
    password: str = Field(max_length=150)


class Signup(StrictModel):
    username: str = Field(min_length=3, max_length=32)
    display_name: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=8, max_length=150)
    invitation_token: str = Field(default="", max_length=150)


DELETED_USERNAME = "삭제된 아이디입니다. 관리자에게 복구를 요청하세요."


def valid_username(value: str) -> str:
    username = value.strip().lower()
    # 같은 아이디가 내부 Gitea의 사용자 이름이 된다. Gitea는 기호 연속·기호로 끝나는 이름을 받지 않는다.
    if not (3 <= len(username) <= 32 and re.fullmatch(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*", username)):
        raise HTTPException(422, "아이디는 영문자로 시작하는 영문·숫자 3~32자이고, 기호(._-)는 영문·숫자 사이에만 쓸 수 있습니다.")
    if username.endswith(GITEA_ALIAS_SUFFIX):
        raise HTTPException(422, "이 아이디는 쓸 수 없습니다.")
    return username


@app.post("/auth/signup")
async def request_signup(request: Signup, http_request: Request):
    username = valid_username(request.username)
    caller = http_request.client.host if http_request.client else "unknown"
    key = f"signup|{caller}"
    if not login_allowed(key):
        raise HTTPException(429, "가입 신청이 너무 많습니다. 잠시 후 다시 시도하세요.")
    record_failed_login(key)
    if existing := await db.fetch_one("SELECT status FROM principals WHERE lower(email)=%s", (username,)):
        raise HTTPException(409, DELETED_USERNAME if existing["status"] == "deleted" else "이미 사용 중인 아이디입니다.")
    if request.invitation_token:
        async with db.transaction() as connection:
            digest = hashlib.sha256(request.invitation_token.encode()).hexdigest()
            # The unit row before the invitation row: the order a rename takes them in.
            target = await (await connection.execute(
                "SELECT org_unit_id FROM account_invitations WHERE token_sha256=%s AND username=%s", (digest, username))).fetchone()
            if target and target["org_unit_id"] and not await (await connection.execute(
                    "SELECT 1 FROM org_units WHERE id=%s AND status='active' FOR SHARE", (target["org_unit_id"],))).fetchone():
                raise HTTPException(409, "초대한 조직이 없어졌습니다. 관리자에게 새 초대를 요청하세요.")
            invitation = await (await connection.execute(
                """UPDATE account_invitations SET consumed_at=now()
                   WHERE token_sha256=%s AND username=%s AND consumed_at IS NULL AND revoked_at IS NULL
                     AND expires_at > now() RETURNING id,department,org_unit_id,role,issued_by""",
                (hashlib.sha256(request.invitation_token.encode()).hexdigest(), username))).fetchone()
            if not invitation:
                raise HTTPException(409, "초대가 만료·회수·사용되었거나 지정한 아이디와 다릅니다.")
            admin = invitation["role"] == "admin"
            if (target and target["org_unit_id"]) != invitation["org_unit_id"]:
                raise HTTPException(409, "초대가 바뀌었습니다. 관리자에게 새 초대를 요청하세요.")
            if not admin and not invitation["org_unit_id"] and not invitation["department"]:
                raise HTTPException(409, "조직이 지정되지 않은 초대입니다. 관리자에게 새 초대를 요청하세요.")
            if admin and len(request.password) < 12:
                raise HTTPException(422, "관리자 비밀번호는 12자 이상이어야 합니다.")
            created = await (await connection.execute(
                """INSERT INTO principals(token,user_id,email,display_name,role,department,org_unit_id,password_hash,managed_required)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,crypt(%s,gen_salt('bf',12)),%s)
                   ON CONFLICT DO NOTHING RETURNING user_id""",
                (f"{'adm' if admin else 'emp'}-{username}", username, username, request.display_name.strip(),
                 "admin" if admin else "employee", invitation["department"] or None, invitation["org_unit_id"],
                 request.password, not admin))).fetchone()
            if not created:
                raise HTTPException(409, "이미 사용 중인 아이디입니다.")
            await connection.execute(
                """INSERT INTO signup_requests(id,username,display_name,password_hash,status,reviewed_at,reviewed_by)
                   SELECT %s,%s,%s,password_hash,'approved',now(),%s FROM principals WHERE user_id=%s
                   ON CONFLICT (username) DO UPDATE SET status='approved',reviewed_at=now(),reviewed_by=EXCLUDED.reviewed_by""",
                (invitation["id"], username, request.display_name.strip(), invitation["issued_by"], username))
        # A consumed one-time invitation is not the guessing this ceiling exists for, so
        # fifty colleagues behind one office address can all accept theirs.
        if _login_attempts.get(key):
            _login_attempts[key].pop()
        return {"status": "approved", "message": "등록을 완료했습니다. 로그인하세요."}
    # 거절된 아이디는 다시 신청할 수 있어야 한다. 승인·대기 중인 신청은 그대로 둔다.
    row = await db.fetch_one(
        """INSERT INTO signup_requests(id,username,display_name,password_hash)
           VALUES (%s,%s,%s,crypt(%s, gen_salt('bf', 12)))
           ON CONFLICT (username) DO UPDATE SET display_name=EXCLUDED.display_name,
               password_hash=EXCLUDED.password_hash, status='pending', requested_at=now(),
               reviewed_at=NULL, reviewed_by=NULL
           WHERE signup_requests.status='rejected' RETURNING id""",
        (uuid4(), username, request.display_name.strip(), request.password),
    )
    if not row:
        raise HTTPException(409, "이미 접수된 아이디입니다.")
    return {"status": "pending", "message": "가입 요청을 접수했습니다. 관리자 승인 후 로그인할 수 있습니다."}


class ImpactInput(StrictModel):
    data_class: Literal["public", "nonimportant", "important"]
    personal_data: Literal["none", "general", "unique_id", "sensitive"]
    external_transfer: bool
    permission: Literal["r", "w", "x"]
    users: int = Field(ge=1, le=risk_tier.MAX_USERS)
    autonomy: Literal["approve_each", "supervised", "autonomous"]


class McpIntake(StrictModel):
    display_name: str | None = Field(default=None, min_length=2, max_length=80)
    repository_url: str = Field(default="", max_length=300)
    endpoint_url: str = Field(default="", max_length=500)
    intake_kind: Literal["repository", "remote-endpoint"] = Field(
        default_factory=lambda data: "remote-endpoint" if data.get("endpoint_url") and not data.get("repository_url") else "repository")
    requested_transport: Literal["streamable-http", "stdio", "sse"] | None = None
    purpose: str = Field(min_length=10, max_length=1000)
    # Optional on the wire for older clients; approval holds a request that has none.
    risk_input: ImpactInput | None = None
    data_class: Literal["public", "nonimportant", "important"] = "nonimportant"
    # An employee may request only their own active unit. A reviewer can approve a different scope.
    requested_org_id: UUID | None = None
    requested_tools: list[str] = Field(default_factory=list, max_length=300)
    # An administrator writing up an employee's request from their PC (`mint request`): the employee is the applicant.
    endpoint_request_id: UUID | None = None

    @field_validator("display_name", "purpose", mode="before")
    @classmethod
    def strip_intake_text(cls, value):
        return value.strip() if isinstance(value, str) else value


class ExitTermsReview(StrictModel):
    provider_credential_disclosure: bool
    revocation_evidence: bool
    audit_access_retained: bool
    evidence_url: str = Field(min_length=12, max_length=500)
    note: str = Field(min_length=10, max_length=1000)


class IntakeRejection(StrictModel):
    note: str = Field(min_length=2, max_length=500)


async def current_identity(authorization: str | None) -> dict:
    return await authenticated_user(authorization, require_scope=CONSOLE_SCOPE)


async def admin_caller(authorization: str | None = Header(default=None)) -> dict:
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "관리자 계정이 필요합니다.")
    return user


@app.post("/auth/mock-login")
async def login(request: Login, http_request: Request):
    """내장 로그인. 비밀번호 검증은 신원 관리대장의 사용자별 bcrypt 해시로 한다.

    이전 판은 모든 계정이 같은 환경변수 하나(`MOCK_SSO_PASSWORD`)를 비밀번호로
    썼다. 그러면 한 계정만 잠그거나 한 계정의 비밀번호만 바꾸는 일이 불가능하고,
    "계정을 끈다"는 조치가 배포가 된다. 계정마다 `crypt()` 해시로 검증한다.
    """
    caller = http_request.client.host if http_request.client else "unknown"
    row = await password_principal(request.email, request.password, caller)
    user = {"user_id": row["user_id"], "principal": row["token"], "name": row["display_name"],
            "department": row["department"] or "미지정", "roles": [row["role"]], "email": row["email"]}
    lifetime = 28800 if "admin" in user["roles"] else 1800
    session_expires = datetime.now(UTC) + timedelta(seconds=lifetime)
    token, claims = issue_token(user, minutes=lifetime // 60,
                                extra={"scope": CONSOLE_SCOPE, "exp": session_expires + timedelta(minutes=2)})
    await db.execute("INSERT INTO console_sessions(jti,user_id,expires_at) VALUES (%s,%s,%s)",
                     (claims["jti"], user["user_id"], session_expires))
    response = JSONResponse({"access_token": token, "token_type": "bearer", "expires_in": lifetime,
            "user": {k: v for k, v in {**user, "job_title": row["job_title"], "synthetic": os.getenv("MCP_FIELD_MODE") != "1"}.items()
                     if k != "principal"}})
    # 같은 토큰을 내부 Gitea(/git) 전용 쿠키로도 준다. Console API는 계속 Bearer만 받으므로 이 쿠키로는
    # Console을 조작할 수 없고, 스크립트도 읽지 못한다(HttpOnly).
    response.set_cookie(GIT_COOKIE, token, max_age=lifetime, path="/git", httponly=True, samesite="lax")
    if "admin" in user["roles"]:
        # 추적 화면(/jaeger)도 같은 방식이다. 관리자에게만 준다.
        response.set_cookie(TRACE_COOKIE, token, max_age=lifetime, path="/jaeger", httponly=True, samesite="lax")
    return response


async def password_principal(email: str, password: str, caller: str) -> dict:
    """Console 로그인과 git의 Basic 인증이 함께 쓰는 비밀번호 확인과 시도 제한."""
    oidc.local_login_allowed()
    email = email.strip().lower()
    # Checked before the identity lookup so an unknown address is throttled too;
    # otherwise the limit itself tells an attacker which addresses exist.
    if not login_allowed(f"{caller}|{email}"):
        raise HTTPException(429, "로그인 시도가 너무 많습니다. 잠시 후 다시 시도하세요.")
    # 비밀번호 비교는 DB에서 한다. 애플리케이션으로 해시를 꺼내오면 "찾았지만 틀림"과
    # "없음"이 코드 경로로 갈라져 응답 시간이 주소 존재 여부를 알려준다.
    row = await db.fetch_one(
        """SELECT token, user_id, email, display_name, role, department, job_title, status,
                  (password_hash IS NOT NULL AND password_hash = crypt(%s, password_hash)) AS password_ok
           FROM principals WHERE lower(email)=%s""",
        (password, email))
    if not row or not row["password_ok"]:
        record_failed_login(f"{caller}|{email}")
        # 비밀번호까지 맞은 대기 신청만 알려 준다. 아이디 존재 여부는 드러나지 않는다.
        if not row and await db.fetch_one(
                """SELECT 1 FROM signup_requests WHERE username=%s AND status='pending'
                   AND password_hash = crypt(%s, password_hash)""", (email, password)):
            raise HTTPException(403, "관리자 승인을 기다리는 중입니다.")
        raise HTTPException(401, "아이디와 비밀번호를 확인하세요.")
    if row["status"] != "active":
        # 실패 한도를 소진시키지 않는다. 비밀번호는 맞았고 계정 상태가 문제다.
        raise HTTPException(403, ACCOUNT_STATUS_REASON.get(row["status"], "사용할 수 없는 계정입니다."))
    return row


@app.post("/auth/kit-enrollment")
async def kit_enrollment(request: Login, http_request: Request):
    from .endpoint_plane import enrollment_token
    peer = http_request.client.host if http_request.client else "unknown"
    row = await password_principal(request.email, request.password, peer)
    return JSONResponse(await enrollment_token(row["token"]), headers={"Cache-Control": "no-store"})


@app.get("/auth/me")
async def me(authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    field = os.getenv("MCP_FIELD_MODE") == "1"
    # 직원도 사내 저장소를 읽을 수 있다. 다운로드는 /auth/gitea가 막는다.
    git_url = os.getenv("GITEA_PUBLIC_URL", "") if field else ""
    # The org page keeps company repositories separate from the personal dashboard.
    unit = await db.fetch_one(
        """SELECT u.id::text, u.name FROM principals p JOIN org_units u ON u.id=p.org_unit_id
           WHERE p.token=%s AND u.status='active'""", (user["principal"],))
    return {**console_user(user), "org_unit": unit, "principal": user["principal"], "solo_approval": review.solo_operator(user), "synthetic": not field,
            "managed_required": user["managed_required"],
            "managed_devices": await db.fetch_all(
                "SELECT endpoint_id,hostname,managed_state,status,heartbeat_at,last_seen_at,detail->>'mode' AS mode,platform FROM endpoint_agents WHERE owner_token=%s AND device_epoch IS NOT NULL",
                (user["principal"],)),
            "git_url": git_url.rstrip("/") + f"/{GITEA_ORG}" if git_url else "",
            "kit": await pc_kit() if field and user.get("user_id") != ROOT_ACCOUNT else None}


KIT_FILES = {"linux": ("install.sh", "bootstrap.py", "managed-linux.py", "enforce-linux.py", "broker_binding.py", "agent.py", "os-observer.py", "offline_buffer.py", "local-runner.py", "stdio_source.py", "stdio_windows.py", "kit_screen.py", "kit_access.py", "mcp_relay.py", "kernel_watch.py"),
             "macos": ("install.sh", "install-macos.sh", "bootstrap.py", "managed-macos.py", "managed-linux.py", "agent.py", "offline_buffer.py", "kit_screen.py", "kit_access.py"),
             "windows": ("install.cmd", "setup.ps1", "windows-common.ps1", "windows-worker.ps1", "windows-trust.ps1", "tray.ps1",
                         "runtime-check.py", "windows_status.py", "kit_screen.py", "kit_access.py", "mcp_relay.py", "install.py", "install-windows.ps1",
                          "managed-windows.py", "agent.py", "os-observer-windows.py", "offline_buffer.py", "local-runner.py", "stdio_source.py", "stdio_windows.py",
                          "windows_watch.py")}
# The employee runs one file and answers one elevation prompt; the installer does the rest.
KIT_EXECUTABLE = {"install.sh", "install-macos.sh", "mint-kwatch"}


def field_ca() -> dict:
    path = os.getenv("FIELD_CA_FILE", "")
    if not path:
        if os.getenv("MCP_FIELD_MODE") == "1":
            raise HTTPException(503, "게이트웨이 루트 인증서가 없습니다.")
        return {}
    try:
        certificate = Path(path).read_text(encoding="utf-8")
        blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", certificate, re.S)
        if len(blocks) != 1 or certificate.strip() != blocks[0]:
            raise ValueError("single root required")
        ssl.create_default_context().load_verify_locations(cadata=certificate)
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.strip())).hexdigest()
    except (OSError, ValueError):
        raise HTTPException(503, "게이트웨이 루트 인증서를 확인할 수 없습니다.") from None
    return {"ca_certificate": certificate, "ca_sha256": fingerprint}


async def pc_kit() -> dict | None:
    """직원 자격이 없는 설치 키트. 신원은 설치 시 로그인으로 정한다."""
    public = os.getenv("GATEWAY_PUBLIC_URL", os.getenv("IDP_ISSUER", "")).rstrip("/")
    if not (Path(os.getenv("ENDPOINT_KIT_DIR", "/endpoint-kit")) / "bootstrap.py").is_file() or not public:
        return None
    rows = await db.fetch_all(
        "SELECT id FROM mcp_servers WHERE status IN ('READY','DRIFT') AND COALESCE(lifecycle,'OPERATING')='OPERATING' ORDER BY id")
    servers = ",".join(row["id"] for row in rows)
    # The Console selects the first platform.
    return {"url": "/api/pc-kit", "servers": servers, "platforms": ["windows", "macos", "linux"],
            "auto_activate": False}


def kit_download_hash(ticket: str, platform: str, delivery: str, packaging: str) -> str:
    # Keep already-issued macOS ZIP tickets valid only for their original scope.
    scope = "" if (platform, delivery, packaging) == ("macos", "zip", "zip") else f"{platform}:{delivery}:{packaging}:0:"
    return hashlib.sha256(f"kit-download:{scope}{ticket}".encode()).hexdigest()


@app.post("/api/pc-kit")
async def download_managed_kit(request: Request, platform: Literal["linux", "windows", "macos"] = "linux",
                               delivery: Literal["zip", "command"] = "zip",
                               authorization: str | None = Header(default=None),
                               packaging: Literal["zip", "oneclick"] = "zip",
                               issue_ticket: bool = False):
    if request.query_params.get("isolated", "").lower() not in ("", "0", "false"):
        raise HTTPException(409, "이전 설치 옵션입니다. 콘솔을 새로고침한 뒤 설치 파일을 받으세요.")
    download_prefix = "Bearer kit-download."
    if not authorization and request.headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/x-www-form-urlencoded":
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 1024:
                raise HTTPException(401, "다운로드 자격이 올바르지 않습니다.")
            body.extend(chunk)
        fields = parse_qs(body.decode("ascii", errors="replace"))
        tickets = fields.get("ticket", [])
        if len(tickets) != 1:
            raise HTTPException(401, "다운로드 자격이 필요합니다.")
        authorization = download_prefix + tickets[0]
    if authorization and authorization.startswith(download_prefix):
        if issue_ticket:
            raise HTTPException(403, "다운로드 범위가 다릅니다.")
        ticket = authorization[len(download_prefix):]
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", ticket):
            raise HTTPException(401, "다운로드 자격이 올바르지 않습니다.")
        grant = await db.fetch_one(
            """UPDATE endpoint_enrollment_tokens SET consumed_at=now()
               WHERE token_hash=%s AND consumed_at IS NULL AND expires_at>now()
                 AND EXISTS (SELECT 1 FROM principals p WHERE p.token=owner_token AND p.status='active')
               RETURNING owner_token""", (kit_download_hash(ticket, platform, delivery, packaging),))
        if not grant:
            raise HTTPException(401, "다운로드 자격이 만료·사용됐습니다.")
        owner = await db.fetch_one("SELECT user_id,token FROM principals WHERE token=%s AND status='active'", (grant["owner_token"],))
        if not owner:
            raise HTTPException(403, "사용할 수 없는 계정입니다.")
        user = {"user_id": owner["user_id"], "principal": owner["token"]}
    else:
        user = await current_identity(authorization)
    source = Path(os.getenv("ENDPOINT_KIT_DIR", "/endpoint-kit"))
    program = Path(os.getenv("SETUP_PROGRAM_DIR", "/opt/mcp-setup")) / ("windows-amd64.exe" if platform == "windows" else "linux-amd64")
    if packaging == "oneclick" and (platform == "macos" or not program.is_file()
                                    or platform == "windows" and not (source / "windows-oneclick.ps1.in").is_file()):
        raise HTTPException(503, "설치 파일이 배포되지 않았습니다.")
    names = KIT_FILES[platform]
    if any(not (source / name).is_file() for name in names):
        raise HTTPException(503, "관리형 설치 키트가 배포되지 않았습니다.")
    runtime = Path(os.getenv("WINDOWS_PYTHON_DIR", "/opt/windows-python"))
    if platform == "windows" and any(not (runtime / name).is_file() for name in ("python.zip", "windows-python.json")):
        raise HTTPException(503, "Windows 실행 파일이 배포되지 않았습니다.")
    public = os.getenv("GATEWAY_PUBLIC_URL", os.getenv("IDP_ISSUER", "")).rstrip("/")
    if not public:
        raise HTTPException(503, "Gateway 공개 주소가 없습니다.")
    if os.getenv("MCP_FIELD_MODE") == "1" and urlsplit(public).scheme != "https":
        raise HTTPException(503, "게이트웨이 HTTPS 공개 주소가 필요합니다.")
    if public.startswith("http://") and urlsplit(public).hostname not in {"127.0.0.1", "localhost", "::1"} and not os.getenv("ENDPOINT_TAILSCALE_NODE_ID"):
        raise HTTPException(503, "Gateway Tailscale 노드 ID를 운영자가 먼저 고정해야 합니다.")
    import json
    ca = field_ca()
    if delivery == "command" and platform != "macos":
        raise HTTPException(400, "지원하지 않는 설치 방식입니다.")
    if packaging == "oneclick" and platform == "windows" and (not ca or urlsplit(public).scheme != "https"):
        raise HTTPException(503, "게이트웨이 HTTPS 인증서가 필요합니다.")
    if issue_ticket:
        ticket = secrets.token_urlsafe(32)
        await db.execute(
            "INSERT INTO endpoint_enrollment_tokens(token_hash,owner_token,expires_at) VALUES (%s,%s,%s)",
            (kit_download_hash(ticket, platform, delivery, packaging), user["principal"],
             datetime.now(UTC) + timedelta(minutes=5)))
        return JSONResponse({"ticket": ticket}, headers={"Cache-Control": "no-store"})
    if delivery == "command":
        from .kit_commands import macos_bootstrap
        ticket = secrets.token_urlsafe(32)
        try:
            script = macos_bootstrap(public, ticket, ca.get("ca_certificate", ""))
        except ValueError as exc:
            raise HTTPException(503, str(exc)) from None
        await db.execute(
            "INSERT INTO endpoint_enrollment_tokens(token_hash,owner_token,expires_at) VALUES (%s,%s,%s)",
            (kit_download_hash(ticket, "macos", "zip", "zip"), user["principal"],
             datetime.now(UTC) + timedelta(minutes=5)))
        return Response(script, media_type="application/octet-stream",
                        headers={"Content-Disposition": 'attachment; filename="mcp-connect-macos.command"', "Cache-Control": "no-store"})
    bundle = {"gateway_url": public, "tailscale_node_id": os.getenv("ENDPOINT_TAILSCALE_NODE_ID", ""), **ca}
    if platform in ('linux', 'windows') and os.getenv('LOCAL_MANIFEST_PUBKEY'):
        bundle['manifest_pubkey']=os.environ['LOCAL_MANIFEST_PUBKEY'].replace('\\n','\n')
        bundle['local_engine']=json.loads(os.getenv('LOCAL_ENGINE_SETTINGS') or '{}')
        # 엔진·판본은 PC마다 다르므로 실행기가 그 PC에서 측정한다. 기기는 허용 저장소만 정한다.
        bundle['local_engine'].setdefault('mirrors',[m.strip() for m in os.getenv('LOCAL_IMAGE_MIRRORS','').split(',') if m.strip()])
        bundle['local_engine'].setdefault('accepted_risk','탈출 시 호스트 root')
    output = io.BytesIO()
    payload = {name: (source / name).read_bytes() for name in names}
    if platform == 'linux' and (source / 'mint-kwatch').is_file():
        payload['mint-kwatch'] = (source / 'mint-kwatch').read_bytes()  # kernel watch sensor; the kit installs without it
    if platform in ('linux', 'windows'):
        import pip
        from importlib.metadata import distribution
        pip_distribution = distribution('pip')
        pip_root = Path(pip.__file__).parent
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, 'w', zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(pip_root.rglob('*')):
                if path.is_file() and '__pycache__' not in path.parts:
                    archive.write(path, 'pip/' + path.relative_to(pip_root).as_posix())
            for resource in pip_distribution.files or []:
                if '.dist-info/' in str(resource).replace('\\', '/') and (
                        '/licenses/' in str(resource).replace('\\', '/')
                        or resource.name.lower().startswith(('license', 'notice', 'copying'))):
                    archive.write(pip_distribution.locate_file(resource), str(resource))
            archive.writestr('__main__.py', 'from pip._internal.cli.main import main\nraise SystemExit(main())\n')
        payload['pip.zip'] = packed.getvalue()

    if ca:
        payload.update({"root.crt": ca["ca_certificate"].encode(), "root.sha256": (ca["ca_sha256"] + "\n").encode(),
                        "mcpgw_pc.py": (STATIC_DIR / "kit" / "mcpgw_pc.py").read_bytes()})
    if platform == "windows":
        payload.update({name: (runtime / name).read_bytes() for name in ("python.zip", "windows-python.json")})
        manifest = json.dumps({"schema": 1, "gateway_url": public,
                               "tailscale_node_id": os.getenv("ENDPOINT_TAILSCALE_NODE_ID", ""),
                               "files": {name: hashlib.sha256(value).hexdigest() for name, value in payload.items()}},
                              sort_keys=True, separators=(",", ":")).encode()
        payload["windows-kit-manifest.json"] = manifest
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("enrollment.json", json.dumps(bundle))
        for name, value in payload.items():
            entry = zipfile.ZipInfo(name)
            # unzip applies the stored mode: the entry point has to come out runnable.
            entry.external_attr = (0o755 if name in KIT_EXECUTABLE else 0o644) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, value)
    if packaging == "oneclick":
        # One executable to run: the fixed setup program with this kit appended after it.
        if platform == "windows":
            from .windows_oneclick import launcher
            body = launcher(output.getvalue(), (source / "windows-oneclick.ps1.in").read_text(encoding="utf-8"), program.read_bytes())
            filename = "mcp-managed-setup-windows.exe"
        else:
            body = program.read_bytes() + b"\n:MCPGW_ARCHIVE\n" + base64.b64encode(output.getvalue()) + b"\n"
            filename = "mcp-managed-setup-linux"
        return Response(body, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})
    return Response(output.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="mcp-managed-kit-{platform}.zip"',
                             "Cache-Control": "no-store",
                             **({"X-Windows-Kit-Manifest-SHA256": hashlib.sha256(manifest).hexdigest()}
                                if platform == "windows" else {})})


@app.post("/auth/logout")
async def logout(authorization: str | None = Header(default=None)):
    _, claims = authenticate(authorization)
    from . import disposal
    disposal.remember_token(claims["jti"], datetime.fromtimestamp(claims["exp"], UTC))
    await db.execute("INSERT INTO agent_revoked_tokens(jti,expires_at) VALUES (%s,%s) ON CONFLICT DO NOTHING", (claims["jti"], datetime.fromtimestamp(claims["exp"], UTC)))
    await oidc.end_session(claims)
    # Rows are only ever added here, so purging here bounds the table by the number
    # of logouts inside one token lifetime. A revoked token past its own expiry is
    # already rejected by the signature check.
    await db.execute("DELETE FROM agent_revoked_tokens WHERE expires_at < now()")
    response = JSONResponse({"status": "logged_out"})
    response.delete_cookie(GIT_COOKIE, path="/git")
    response.delete_cookie(TRACE_COOKIE, path="/jaeger")
    return response


@app.post("/auth/session/activity")
async def session_activity(authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    await oidc.touch_session(user["claims"])
    return {"status": "active"}


# ── 내부 Gitea의 신원과 권한 ──────────────────────────────────────────────
# Caddy가 /git/* 요청마다 이 엔드포인트에 묻는다(forward_auth). 통과하면 Gitea 사용자 이름을
# X-WEBAUTH-USER로 돌려주고, Gitea는 Caddy의 고정 IP에서 온 그 헤더만 믿는다. 그래서 Gitea에
# 들어가는 길은 솔루션 로그인 하나이고, 계정을 중지하면 Gitea도 다음 요청부터 막힌다.
GIT_COOKIE = "mcpgw_git"
TRACE_COOKIE = "mcpgw_trace"


# Caddy가 /jaeger/* 요청마다 묻는다. 추적 화면은 자체 로그인이 없으므로 콘솔 관리자 세션으로만 연다.
@app.get("/auth/jaeger", include_in_schema=False)
async def jaeger_forward_auth(request: Request):
    user = None
    if token := request.cookies.get(TRACE_COOKIE):
        try:
            user = await authenticated_user(f"Bearer {token}")
        except HTTPException:
            user = None
    if user is None:
        if "text/html" in request.headers.get("accept", ""):
            return RedirectResponse("/login?next=/jaeger/", status_code=302)
        return Response(status_code=401)
    if "admin" not in user["roles"]:
        return Response(status_code=403)
    return Response(status_code=200)
GITEA_ORG = os.getenv("GITEA_ORG", "mcp")
# Gitea가 자기 경로로 예약한 이름(models/user/user.go reservedUsernames). 시험 계정 `user`가 여기 걸린다.
GITEA_RESERVED = {"api", "assets", "attachments", "avatar", "avatars", "captcha", "explore", "ghost",
                  "gitea-actions", "issues", "login", "metrics", "milestones", "notifications", "org",
                  "pulls", "repo", "repo-avatars", "user"}
GITEA_ALIAS_SUFFIX = "-mcpgw"
_gitea_ready: set[str] = set()
_gitea_lock = asyncio.Lock()


def gitea_login(email: str) -> str:
    name = email.split("@", 1)[0].lower()
    return name + GITEA_ALIAS_SUFFIX if name in GITEA_RESERVED else name


def gitea_admin_client() -> httpx.AsyncClient:
    base = os.getenv("GITEA_ADMIN_URL", "http://corp-git:3000").rstrip("/")
    return httpx.AsyncClient(base_url=base, timeout=30, trust_env=False,
                             auth=(os.getenv("GITEA_ADMIN_USER", "corpadmin"),
                                   os.getenv("GITEA_ADMIN_PASSWORD", "")))


async def ensure_gitea_team(client: httpx.AsyncClient) -> int:
    found = await client.get(f"/api/v1/orgs/{GITEA_ORG}")
    if found.status_code == 404:
        created = await client.post("/api/v1/orgs", json={
            "username": GITEA_ORG, "full_name": "승인된 MCP", "visibility": "limited",
            "repo_admin_change_team_access": False})
        if created.status_code != 201:
            raise HTTPException(502, f"내부 Git 조직을 만들지 못했습니다 (Gitea {created.status_code}).")
    elif not found.is_success:
        raise HTTPException(502, f"내부 Git 조직 확인 실패 (Gitea {found.status_code}).")
    teams = await client.get(f"/api/v1/orgs/{GITEA_ORG}/teams", params={"limit": 50})
    if not teams.is_success:
        raise HTTPException(502, f"내부 Git 조직 팀 확인 실패 (Gitea {teams.status_code}).")
    members = next((team for team in teams.json() if team["name"] == "Members"), None)
    if members is None:
        created = await client.post(f"/api/v1/orgs/{GITEA_ORG}/teams", json={
            "name": "Members", "description": "솔루션 조직원 읽기 권한",
            "permission": "read", "units": ["repo.code"], "includes_all_repositories": True})
        if created.status_code != 201:
            raise HTTPException(502, f"내부 Git 조직 팀을 만들지 못했습니다 (Gitea {created.status_code}).")
        members = created.json()
    return members["id"]


async def ensure_gitea_user(user: dict) -> str:
    """솔루션 계정을 Gitea 조직의 전체 저장소 읽기 팀에 동기화한다."""
    login = gitea_login(user["email"])
    admin = "admin" in user["roles"]
    key = f"{login}|{admin}"
    if key in _gitea_ready:
        return login
    async with _gitea_lock, gitea_admin_client() as client:
        found = await client.get(f"/api/v1/users/{quote(login)}")
        if found.status_code == 404:
            created = await client.post("/api/v1/admin/users", json={
                # 비밀번호는 쓰이지 않는다(Gitea의 비밀번호 로그인 화면을 껐다). 빈 값은 Gitea가 받지 않는다.
                "username": login, "email": f"{login}@noreply.localhost", "full_name": user["name"],
                "password": secrets.token_urlsafe(32), "must_change_password": False,
                "send_notify": False, "visibility": "limited"})
            if created.status_code != 201:
                raise HTTPException(502, f"내부 Git 사용자를 만들지 못했습니다 (Gitea {created.status_code}).")
        elif not found.is_success:
            raise HTTPException(502, f"내부 Git 사용자를 확인하지 못했습니다 (Gitea {found.status_code}).")
        if found.status_code == 404 or found.json().get("is_admin") != admin:
            changed = await client.patch(f"/api/v1/admin/users/{quote(login)}", json={
                "login_name": login, "source_id": 0, "admin": admin})
            if not changed.is_success:
                raise HTTPException(502, f"내부 Git 권한을 맞추지 못했습니다 (Gitea {changed.status_code}).")
        team_id = await ensure_gitea_team(client)
        joined = await client.put(f"/api/v1/teams/{team_id}/members/{quote(login)}")
        if not joined.is_success:
            raise HTTPException(502, f"내부 Git 조직 가입 실패 (Gitea {joined.status_code}).")
    _gitea_ready.add(key)
    return login


async def reconcile_gitea_accounts() -> None:
    rows = await db.fetch_all("""SELECT email, display_name, role, status FROM principals
                                 WHERE email IS NOT NULL AND email NOT LIKE '%@mint.local'""")
    for row in rows:
        login = gitea_login(row["email"])
        if row["status"] == "deleted":
            async with gitea_admin_client() as client:
                removed = await client.delete(f"/api/v1/orgs/{GITEA_ORG}/members/{quote(login)}")
                if removed.status_code not in (204, 404):
                    raise HTTPException(502, f"내부 Git 조직 탈퇴 실패 (Gitea {removed.status_code}).")
        else:
            await ensure_gitea_user({"email": row["email"], "name": row["display_name"], "roles": [row["role"]]})


@app.get("/auth/gitea", include_in_schema=False)
async def gitea_forward_auth(request: Request):
    user = None
    if token := request.cookies.get(GIT_COOKIE):
        try:
            user = await authenticated_user(f"Bearer {token}")
        except HTTPException:
            user = None
    basic = request.headers.get("authorization", "")
    if user is None and basic[:6].lower() == "basic ":
        # git clone·push는 쿠키가 없다. 같은 솔루션 ID/PW를 Basic으로 받는다(시도 제한도 로그인과 같다).
        try:
            name, _, password = base64.b64decode(basic[6:], validate=True).decode("utf-8").partition(":")
        except (binascii.Error, UnicodeDecodeError):
            name = password = ""
        if name and password:
            caller = request.client.host if request.client else "unknown"
            try:
                row = await password_principal(name, password, caller)
                user = {"email": row["email"], "name": row["display_name"], "roles": [row["role"]]}
            except HTTPException as exc:
                if exc.status_code == 429:
                    raise
    if user is None:
        uri = request.headers.get("x-forwarded-uri", "/git/")
        if "text/html" in request.headers.get("accept", ""):
            target = uri if uri.startswith("/git/") and "//" not in uri else "/git/"
            return RedirectResponse("/login?next=" + quote(target, safe="/"), status_code=302)
        return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="MCP Gateway Git"'})
    if "admin" not in user["roles"] and not gitea_browse_only(request, from_cookie=basic[:6].lower() != "basic "):
        # 직원이 Gitea에서 직접 받으면 승인 커밋·기한 확인과 다운로드 기록을 건너뛴다. 직원은 브라우저로 읽기만 하고,
        # 소스는 Console 「승인된 MCP」나 엔드포인트 키트로만 받는다.
        if "text/html" in request.headers.get("accept", ""):
            return RedirectResponse("/workspace#/intake?t=approved", status_code=302)
        return Response(status_code=403)
    return Response(status_code=200, headers={"X-WEBAUTH-USER": await ensure_gitea_user(user)})


# Gitea가 파일·보관본·저장소를 내려 주는 경로. 화면(코드 보기·이슈 목록)은 열고 이것만 막는다.
GITEA_DOWNLOAD = re.compile(
    r"^/(?:api|attachments|-)(?:/|$)"
    r"|/(?:archive|raw|media|attachments|releases/download|info/refs|info/lfs|objects|git-upload-pack|git-receive-pack"
    r"|actions/runs|wiki/raw|-/packages)(?:/|$)"
    r"|\.git(?:/|$)|\.(?:patch|diff|zip|tar\.gz|bundle)$", re.I)


def gitea_browse_only(request: Request, *, from_cookie: bool) -> bool:
    """직원에게 허용하는 Gitea 요청: 로그인한 브라우저의 조회(GET·HEAD)이면서 다운로드 경로가 아닌 것."""
    if not from_cookie or request.headers.get("x-forwarded-method", "GET").upper() not in {"GET", "HEAD"}:
        return False
    path = urlsplit(request.headers.get("x-forwarded-uri", "")).path
    if not path.startswith("/git/"):
        return False
    path = unquote(path[len("/git"):])
    return ".." not in path.split("/") and not GITEA_DOWNLOAD.search(path)


class AccountStatus(StrictModel):
    status: Literal["active", "disabled", "locked"]
    note: str = Field(default="", max_length=300)
    decision_id: int | None = Field(default=None, gt=0)


class AccountInvitations(StrictModel):
    usernames: list[str] = Field(min_length=1, max_length=50)
    org_unit_id: UUID | None = None
    department: str = Field(default="", max_length=80)  # earlier clients: a unit name
    role: Literal["employee", "admin"] = "employee"


@app.post("/api/account-invitations", status_code=201)
async def invite_accounts(request: AccountInvitations, http_request: Request,
                          authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "조직 초대는 관리자만 만들 수 있습니다.")
    if request.role == "admin" and user.get("user_id") != ROOT_ACCOUNT:
        raise HTTPException(403, "관리자 초대는 root만 할 수 있습니다.")
    try:
        unit = (await org_units.resolve([str(request.org_unit_id)] if request.org_unit_id else [],
                                        [request.department] if request.department and not request.org_unit_id else []))[0]
    except ValueError:
        if request.role == "admin" and not request.org_unit_id and not request.department:
            unit = None  # an administrator need not belong to a unit
        else:
            raise HTTPException(422, "초대할 조직을 고르세요. 조직이 없으면 사용자 › 조직에서 먼저 만듭니다.") from None
    names = [name.strip().lower() for name in request.usernames]
    if len(set(names)) != len(names) or any(
        not re.fullmatch(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*", name)
        or not 3 <= len(name) <= 32 or name.endswith(GITEA_ALIAS_SUFFIX) for name in names
    ):
        raise HTTPException(422, "중복 없이 유효한 일반 사용자 아이디 1~50개를 지정하세요.")
    issued = []
    expires = datetime.now(UTC) + timedelta(hours=48)
    async with db.transaction() as connection:
        # The unit row before any invitation row (a rename locks the unit, then its invitations); its name as of now.
        if unit:
            unit = await (await connection.execute(
                "SELECT id::text AS id, name FROM org_units WHERE id=%s::uuid AND status='active' FOR SHARE", (unit["id"],))).fetchone()
            if not unit:
                raise HTTPException(409, "활성 조직이 아닙니다.")
        for name in sorted(names):
            await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("invite|" + name,))
            if await (await connection.execute("SELECT 1 FROM principals WHERE lower(email)=%s", (name,))).fetchone():
                raise HTTPException(409, f"이미 등록된 아이디입니다: {name}")
            await connection.execute("UPDATE account_invitations SET revoked_at=now() WHERE username=%s AND consumed_at IS NULL AND revoked_at IS NULL", (name,))
            secret = secrets.token_urlsafe(32)
            await connection.execute(
                """INSERT INTO account_invitations(id,username,department,org_unit_id,role,token_sha256,issued_by,expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (uuid4(), name, unit["name"] if unit else "", unit["id"] if unit else None, request.role,
                 hashlib.sha256(secret.encode()).hexdigest(), user["principal"], expires))
            issued.append({"username": name, "url": f"{str(http_request.base_url).rstrip('/')}/signup#invite={secret}&username={quote(name)}", "expires_at": expires})
    return {"invitations": issued, "message": "초대 링크를 만들었습니다."}


@app.get("/api/account-invitations")
async def list_invitations(authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "조직 초대는 관리자만 볼 수 있습니다.")
    return {"invitations": await db.fetch_all("SELECT id,username,department,org_unit_id::text,role,issued_by,issued_at,expires_at,consumed_at,revoked_at FROM account_invitations ORDER BY issued_at DESC LIMIT 100")}


@app.delete("/api/account-invitations/{invitation_id}")
async def revoke_invitation(invitation_id: UUID, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "조직 초대 회수는 관리자만 할 수 있습니다.")
    row = await db.fetch_one("UPDATE account_invitations SET revoked_at=now() WHERE id=%s AND consumed_at IS NULL RETURNING id", (invitation_id,))
    if not row:
        raise HTTPException(409, "이미 사용했거나 없는 초대입니다.")
    return {"status": "revoked"}


class OrgUnitName(StrictModel):
    name: str = Field(min_length=2, max_length=80)


class OrgMembers(StrictModel):
    user_ids: list[str] = Field(min_length=1, max_length=500)


class AccountOrg(StrictModel):
    org_unit_id: UUID | None = None


async def admin_identity(authorization: str | None) -> dict:
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "조직 관리는 관리자만 할 수 있습니다.")
    return user


async def membership_changed(authorization: str | None, moved: list[dict]) -> dict:
    """The gateway rewrites unit-approved member lists and takes back what a person's old unit gave them. The next
    call is refused by the database check either way; a failure here is reported, never hidden."""
    try:
        return await gateway_proxy("/api/org-units/membership-changed", authorization, "POST",
                                   {"moved": [{"token": m["token"], "from": m["from"], "to": m["to"]} for m in moved]}, timeout=60)
    except HTTPException as exc:
        return {"error": exc.detail}


@app.get("/api/org-units")
async def list_org_units(include_retired: bool = False, authorization: str | None = Header(default=None)):
    await admin_identity(authorization)
    return {"units": await org_units.units(include_retired)}


@app.post("/api/org-units", status_code=201)
async def create_org_unit(request: OrgUnitName, authorization: str | None = Header(default=None)):
    user = await admin_identity(authorization)
    try:
        return await org_units.create(request.name, user["principal"])
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.put("/api/org-units/{org_id}")
async def rename_org_unit(org_id: UUID, request: OrgUnitName, authorization: str | None = Header(default=None)):
    user = await admin_identity(authorization)
    try:
        result = await org_units.rename(str(org_id), request.name, user["principal"])
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {**result, "propagation": await membership_changed(authorization, [])}


@app.delete("/api/org-units/{org_id}")
async def retire_org_unit(org_id: UUID, authorization: str | None = Header(default=None)):
    user = await admin_identity(authorization)
    try:
        return await org_units.retire(str(org_id), user["principal"])
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


async def move_accounts(user_ids: list[str], org_id: str | None, user: dict, authorization: str | None) -> dict:
    if ROOT_ACCOUNT in user_ids:
        raise HTTPException(409, "root 계정은 조직에 넣지 않습니다.")
    try:
        result = await org_units.move(user_ids, org_id, user["principal"])
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {**result, "propagation": await membership_changed(authorization, result["moved"]) if result["moved"] else {}}


@app.post("/api/org-units/{org_id}/members")
async def add_org_members(org_id: UUID, request: OrgMembers, authorization: str | None = Header(default=None)):
    user = await admin_identity(authorization)
    return await move_accounts(request.user_ids, str(org_id), user, authorization)


@app.put("/api/accounts/{user_id}/org-unit")
async def set_account_org(user_id: str, request: AccountOrg, authorization: str | None = Header(default=None)):
    user = await admin_identity(authorization)
    return await move_accounts([user_id], str(request.org_unit_id) if request.org_unit_id else None, user, authorization)


async def _approved_servers() -> list[tuple[str, dict]]:
    """Operating servers registered through an approved intake, with their registry entry."""
    operating = {r["id"] for r in await db.fetch_all(
        "SELECT id FROM mcp_servers WHERE status IN ('READY','DRIFT') AND COALESCE(lifecycle,'OPERATING')='OPERATING'")}
    return [(server_id, spec) for server_id, spec in sorted(registry.servers().items())
            if server_id in operating and spec.get("intake_id")]


def _audience(spec: dict) -> dict:
    """Who an approval covers: every employee, named units, or named people."""
    principals, org_ids = spec.get("allowed_principals") or [], [str(i) for i in spec.get("allowed_org_ids") or []]
    basis = "all" if ALL_PRINCIPALS in principals else "org" if org_ids else "people"
    return {"basis": basis, "org_ids": org_ids, "people": len(principals) if basis == "people" else 0}


@app.get("/api/org-units/{org_id}/servers")
async def org_unit_servers(org_id: UUID, authorization: str | None = Header(default=None)):
    """What one unit may use: servers approved for every employee, servers approved for this unit, and the stops
    in force for the unit. A person's own approvals are not the unit's and are not listed."""
    await admin_identity(authorization)
    unit = await org_units.unit(str(org_id))
    if not unit:
        raise HTTPException(404, "조직이 없습니다.")
    stops = {s["server_id"]: s for s in await org_units.suspended_servers(str(org_id))}
    rows = []
    for server_id, spec in await _approved_servers():
        audience = _audience(spec)
        basis = ("all" if audience["basis"] == "all" else "org" if str(org_id) in audience["org_ids"]
                 else "other-org" if audience["org_ids"] else "people")
        rows.append({"server_id": server_id, "display_name": spec.get("display_name") or server_id, "basis": basis,
                     "available": basis in ("all", "org") and server_id not in stops,
                     "suspension": stops.get(server_id), "orgs": spec.get("allowed_departments") or [],
                     "org_ids": audience["org_ids"], "people": audience["people"]})
    return {"unit": {**unit, "id": str(unit["id"])}, "servers": rows}


@app.get("/api/org-access")
async def org_access(authorization: str | None = Header(default=None)):
    """Every active unit against every approved server: whom each approval covers and the unit stops in force."""
    await admin_identity(authorization)
    units = await org_units.units()
    stops = await db.fetch_all(
        "SELECT org_unit_id::text AS org_unit_id, server_id FROM org_server_suspensions WHERE resumed_at IS NULL")
    return {"units": [{"id": u["id"], "name": u["name"], "members": u["members"]} for u in units],
            "servers": [{"server_id": server_id, "display_name": spec.get("display_name") or server_id, **_audience(spec)}
                        for server_id, spec in await _approved_servers()],
            "suspensions": [dict(r) for r in stops]}


@app.get("/api/accounts")
async def list_accounts(authorization: str | None = Header(default=None)):
    """신원 관리대장. 관리자만 본다. 비밀번호 해시는 응답에 넣지 않는다."""
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "신원 관리대장은 관리자만 볼 수 있습니다.")
    field_filter = " AND email NOT LIKE '%@mint.local'" if os.getenv("MCP_FIELD_MODE") == "1" else ""
    return {"accounts": await db.fetch_all(
        """SELECT token, user_id, email, display_name, role, department, org_unit_id::text AS org_unit_id, employee_no, job_title,
                  status, status_changed_by, status_changed_at, ai_gateway_only,
                  (password_hash IS NOT NULL) AS has_password
           FROM principals WHERE status <> 'deleted'""" + field_filter + " ORDER BY role, email")}


@app.get("/api/signup-requests")
async def list_signup_requests(authorization: str | None = Header(default=None),
                               status: Literal["pending", "approved", "rejected"] | None = None,
                               page: int = Query(default=1, ge=1)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "가입 신청은 관리자만 볼 수 있습니다.")
    counts = await db.fetch_one(
        """SELECT count(*) FILTER (WHERE %s::text IS NULL OR status=%s) AS total,
                  count(*) FILTER (WHERE status='pending') AS pending_total FROM signup_requests""", (status, status))
    total = int(counts["total"])
    current_page = min(page, max(1, (total + 99) // 100))
    return {"requests": await db.fetch_all(
        """SELECT id, username, display_name, status, requested_at, reviewed_at, reviewed_by
           FROM signup_requests WHERE (%s::text IS NULL OR status=%s)
           ORDER BY requested_at DESC, id DESC LIMIT 100 OFFSET %s""", (status, status, (current_page - 1) * 100)),
            "total": total, "pending_total": int(counts["pending_total"]), "page": current_page, "page_size": 100}


class SignupApproval(StrictModel):
    org_unit_id: UUID | None = None


@app.post("/api/signup-requests/{request_id}/approve")
async def approve_signup(request_id: UUID, body: SignupApproval | None = None, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "가입 승인은 관리자만 할 수 있습니다.")
    unit = (await resolve_units([body.org_unit_id], None))[0] if body and body.org_unit_id else None
    async with db.transaction() as connection:
        row = await (await connection.execute(
            "SELECT * FROM signup_requests WHERE id=%s FOR UPDATE", (request_id,))).fetchone()
        if not row or row["status"] != "pending":
            raise HTTPException(409, "대기 중인 가입 신청이 아닙니다.")
        created = await (await connection.execute(
            """INSERT INTO principals(token,user_id,email,display_name,role,department,org_unit_id,password_hash,managed_required)
               VALUES (%s,%s,%s,%s,'employee',%s,%s,%s,true)
               ON CONFLICT DO NOTHING RETURNING user_id""",
            (f"emp-{row['username']}", row["username"], row["username"],
             row["display_name"], unit["name"] if unit else None, unit["id"] if unit else None, row["password_hash"]),
        )).fetchone()
        if not created:
            raise HTTPException(409, "이미 등록된 아이디입니다.")
        await connection.execute(
            "UPDATE signup_requests SET status='approved', reviewed_at=now(), reviewed_by=%s WHERE id=%s",
            (user["principal"], request_id),
        )
    if os.getenv("MCP_FIELD_MODE") == "1":
        await ensure_gitea_user({"email": row["username"], "name": row["display_name"], "roles": ["employee"]})
    if unit:
        await membership_changed(authorization, [])  # unit-approved servers include the new member now
    return {"status": "approved", "message": f"{row['username']} 계정을 승인했습니다."}


@app.post("/api/signup-requests/{request_id}/reject")
async def reject_signup(request_id: UUID, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "가입 거부는 관리자만 할 수 있습니다.")
    row = await db.fetch_one(
        """UPDATE signup_requests SET status='rejected', reviewed_at=now(), reviewed_by=%s
           WHERE id=%s AND status='pending' RETURNING id""",
        (user["principal"], request_id),
    )
    if not row:
        raise HTTPException(409, "대기 중인 가입 신청이 아닙니다.")
    return {"status": "rejected"}


@app.put("/api/accounts/{user_id}/status")
async def set_account_status(user_id: str, request: AccountStatus,
                             authorization: str | None = Header(default=None)):
    """계정을 끄고 켜는 일이 배포가 되면 아무도 제때 끄지 않는다.

    상태는 신원 관리대장에 있고 매 요청마다 확인되므로, 여기서 `disabled`로 바꾸면
    이미 발급된 토큰도 다음 요청에서 막힌다. 토큰 만료를 기다리지 않는다.
    """
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "계정 상태 변경은 관리자만 할 수 있습니다.")
    if user["user_id"] == user_id and request.status != "active":
        # 마지막 관리자가 스스로를 잠그면 되돌릴 사람이 남지 않는다.
        raise HTTPException(409, "자기 계정은 스스로 중지하거나 잠글 수 없습니다.")
    from . import local_jobs
    target = await db.fetch_one("SELECT token FROM principals WHERE user_id=%s AND status <> 'deleted'", (user_id,))
    if not target:
        raise HTTPException(404, "관리대장에 없는 계정입니다.")
    scope = {"status": request.status}
    if request.decision_id is not None:
        decision = await db.fetch_one(
            "SELECT id FROM decisions WHERE id=%s AND user_token=%s AND decision='Block'",
            (request.decision_id, target["token"]))
        if request.status != "disabled" or not decision:
            raise HTTPException(409, "이 계정의 차단 기록을 확인할 수 없습니다.")
        scope["decision_id"] = decision["id"]
    if request.status != "active":
        await local_jobs.quiesce(user_token=target['token'])
    async with db.transaction() as connection:
        row = await db.fetch_one(
            """UPDATE principals SET status=%s, status_changed_by=%s, status_changed_at=now()
               WHERE token=%s AND user_id=%s AND status <> 'deleted'
               RETURNING token, user_id, email, display_name, role, status, status_changed_by, status_changed_at""",
            (request.status, user["principal"], target["token"], user_id), connection=connection)
        if not row:
            raise HTTPException(404, "관리대장에 없는 계정입니다.")
        reason = request.note.strip() or (f"호출 #{request.decision_id}" if request.decision_id else None)
        await review.record_event("account-status", "recorded", "account", row["token"], user["principal"],
                                  reason=reason, scope=scope, connection=connection)
    if request.status != "active":
        await user_credentials.remove(row["token"], None, "계정 " + ("중지" if request.status == "disabled" else "잠금"), user["principal"])
        await upstream.release_pool(None, row["token"], "principal")
        await idp.revoke_principal_tokens(row["user_id"])
        await db.execute("DELETE FROM console_sessions WHERE user_id=%s", (row["user_id"],))
        bindings = await db.fetch_all("SELECT id FROM oidc_bindings WHERE principal=%s", (row["token"],))
        for binding in bindings:
            await oidc.end_binding_sessions(binding["id"])
        # Last: the account status already refuses every token, so a failure here must not
        # leave the revocations above undone.
        from . import mcp_sessions
        await mcp_sessions.terminate(reason="principal-disabled", principal=row["token"])
    label = {"active": "사용", "disabled": "중지", "locked": "잠금"}[request.status]
    if request.status=='active':
        await local_jobs.resume(user_token=row['token'])
    return {"account": row,
            "message": f"{row['display_name'] or row['email']} 계정을 {label} 상태로 변경했습니다."}


class PasswordChange(StrictModel):
    current_password: str = Field(max_length=150)
    new_password: str = Field(min_length=8, max_length=150)


class PasswordReset(StrictModel):
    new_password: str = Field(min_length=8, max_length=150)


class AccountRename(StrictModel):
    user_id: str = Field(min_length=3, max_length=32)


class AccountKitMode(StrictModel):
    mode: Literal["managed", "gateway"]
    reason: str = Field(min_length=4, max_length=500)


async def managed_account(user: dict, user_id: str) -> dict:
    """The account an administrator changes here: never their own, and an administrator's only by root."""
    if "admin" not in user["roles"]:
        raise HTTPException(403, "계정 관리는 관리자만 할 수 있습니다.")
    if user_id == user["user_id"]:
        raise HTTPException(409, "자기 계정은 비밀번호 변경에서 바꿉니다.")
    row = await db.fetch_one("""SELECT token, user_id, email, display_name, role, status FROM principals
                                WHERE user_id=%s AND status <> 'deleted'""", (user_id,))
    if not row:
        raise HTTPException(404, "관리대장에 없는 계정입니다.")
    if row["role"] == "admin" and user["user_id"] != "root":
        raise HTTPException(403, "관리자 계정은 root만 바꿀 수 있습니다.")
    return row


async def end_account_sessions(row: dict) -> None:
    """Sign the account out everywhere: issued tokens, console sessions and federated sessions."""
    await idp.revoke_principal_tokens(row["user_id"])
    await db.execute("DELETE FROM console_sessions WHERE user_id=%s", (row["user_id"],))
    for binding in await db.fetch_all("SELECT id FROM oidc_bindings WHERE principal=%s", (row["token"],)):
        await oidc.end_binding_sessions(binding["id"])


async def store_password(token: str, password: str, actor: str, role: str) -> None:
    # The server command (./mint.sh set-password) asks 12 characters of every account; an administrator's
    # password set from the console follows it, an employee's follows the sign-up rule.
    if role == "admin" and len(password) < 12:
        raise HTTPException(422, "관리자 계정의 비밀번호는 12자 이상이어야 합니다.")
    await db.execute("""UPDATE principals SET password_hash=crypt(%s, gen_salt('bf', 12)),
                               password_changed_by=%s, password_changed_at=now() WHERE token=%s""",
                     (password, actor, token))


@app.post("/auth/password")
async def change_own_password(request: PasswordChange, authorization: str | None = Header(default=None)):
    """Any signed-in account, root included, changes its own password with the current one."""
    user = await current_identity(authorization)
    _, claims = authenticate(authorization)
    key = f"password|{user['principal']}"
    if not login_allowed(key):
        raise HTTPException(429, "시도가 너무 많습니다. 잠시 후 다시 시도하세요.")
    if not await db.fetch_one("SELECT 1 FROM principals WHERE token=%s AND password_hash = crypt(%s, password_hash)",
                              (user["principal"], request.current_password)):
        record_failed_login(key)
        raise HTTPException(403, "현재 비밀번호가 맞지 않습니다.")
    if request.new_password == request.current_password:
        raise HTTPException(422, "새 비밀번호가 현재 비밀번호와 같습니다.")
    await store_password(user["principal"], request.new_password, user["principal"], "admin" if "admin" in user["roles"] else "employee")
    # This session stays; any other console session of the account signs in again.
    await db.execute("DELETE FROM console_sessions WHERE user_id=%s AND jti<>%s", (user["user_id"], claims["jti"]))
    return {"status": "changed", "message": "비밀번호를 바꿨습니다."}


@app.put("/api/accounts/{user_id}/password")
async def reset_account_password(user_id: str, request: PasswordReset, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    row = await managed_account(user, user_id)
    await store_password(row["token"], request.new_password, user["principal"], row["role"])
    await end_account_sessions(row)
    return {"status": "reset", "message": f"{row['display_name'] or row['user_id']} 계정의 비밀번호를 바꿨습니다."}


async def rename_gitea_user(old: str, new: str) -> None:
    async with _gitea_lock, gitea_admin_client() as client:
        found = await client.get(f"/api/v1/users/{quote(old)}")
        if found.status_code == 404:
            return  # created under the new name at the next sign-in
        renamed = await client.post(f"/api/v1/admin/users/{quote(old)}/rename", json={"new_username": new})
        if not renamed.is_success:
            raise HTTPException(502, f"내부 Git 사용자 이름을 바꾸지 못했습니다 (Gitea {renamed.status_code}).")
    _gitea_ready.difference_update({f"{old}|True", f"{old}|False"})


@app.put("/api/accounts/{user_id}/name")
async def rename_account(user_id: str, request: AccountRename, authorization: str | None = Header(default=None)):
    """A new sign-in name for an account. The principal (token) stays, so its records and approvals stay with it."""
    user = await current_identity(authorization)
    row = await managed_account(user, user_id)
    name = valid_username(request.user_id)
    if name == row["user_id"]:
        raise HTTPException(422, "지금과 같은 아이디입니다.")
    if existing := await db.fetch_one("SELECT status FROM principals WHERE user_id=%s OR lower(email)=%s", (name, name)):
        raise HTTPException(409, DELETED_USERNAME if existing["status"] == "deleted" else "이미 사용 중인 아이디입니다.")
    if await db.fetch_one("SELECT 1 FROM signup_requests WHERE username=%s AND status='pending'", (name,)):
        raise HTTPException(409, "가입 신청 중인 아이디입니다.")
    # An account whose sign-in address is its name signs in with the new name; one with a real address keeps it.
    login_is_name = (row["email"] or "").lower() == row["user_id"].lower()
    if login_is_name and os.getenv("MCP_FIELD_MODE") == "1":
        await rename_gitea_user(gitea_login(row["email"]), gitea_login(name))
    await end_account_sessions(row)
    # A default account shows its name as its display name; that follows the new name, a real name stays.
    await db.execute("""UPDATE principals SET user_id=%s, email=CASE WHEN %s THEN %s ELSE email END,
                               display_name=CASE WHEN display_name=user_id THEN %s ELSE display_name END,
                               status_changed_by=%s, status_changed_at=now() WHERE token=%s""",
                     (name, login_is_name, name, name, user["principal"], row["token"]))
    return {"status": "renamed", "user_id": name,
            "message": f"{row['display_name'] or row['user_id']} 계정의 아이디를 {name}(으)로 바꿨습니다."}


@app.put("/api/accounts/{user_id}/kit")
async def set_account_kit_mode(user_id: str, request: AccountKitMode, authorization: str | None = Header(default=None)):
    """Whether an employee must use a managed PC (endpoint kit) or reaches MCP through the gateway alone.

    Without the kit the gateway still decides every call it sees; what is lost is what only the PC can see
    (shadow MCPs, direct connections, personal-account connectors, local MCP isolation). Both sessions end so
    the next sign-in follows the new mode."""
    user = await current_identity(authorization)
    row = await managed_account(user, user_id)
    if row["role"] != "employee":
        raise HTTPException(409, "직원 계정에만 정할 수 있습니다.")
    gateway = request.mode == "gateway"
    await db.execute("UPDATE principals SET ai_gateway_only=%s, managed_required=%s, status_changed_by=%s, status_changed_at=now() WHERE token=%s",
                     (gateway, not gateway, user["principal"], row["token"]))
    await end_account_sessions(row)
    await review.record_event("account-kit-mode", "approved", "account", row["user_id"], user["principal"], applicant=row["token"],
                              reason=request.reason.strip(), scope={"mode": request.mode})
    return {"user_id": row["user_id"], "mode": request.mode,
            "message": f"{row['display_name'] or row['user_id']} 계정은 " + ("키트 없이 게이트웨이만 씁니다." if gateway else "관리형 PC(키트)로만 씁니다.")}


@app.delete("/api/accounts/{user_id}")
async def delete_account(user_id: str, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "계정 삭제는 관리자만 할 수 있습니다.")
    if user_id in (user["user_id"], "root"):
        raise HTTPException(409, "본인 또는 root 계정은 삭제할 수 없습니다.")
    from . import local_jobs
    target=await db.fetch_one('SELECT token FROM principals WHERE user_id=%s',(user_id,))
    if target:
        await local_jobs.quiesce(user_token=target['token'])
    row = await db.fetch_one(
        """UPDATE principals SET status='deleted', status_changed_by=%s, status_changed_at=now()
           WHERE user_id=%s AND status <> 'deleted' RETURNING email, token""",
        (user["principal"], user_id))
    if row:
        await user_credentials.remove(row["token"], None, "계정 삭제", user["principal"])
        await upstream.release_pool(None, row["token"], "principal")
        await idp.revoke_principal_tokens(user_id)
        await db.execute("DELETE FROM console_sessions WHERE user_id=%s", (user_id,))
        bindings = await db.fetch_all("SELECT id FROM oidc_bindings WHERE principal=%s", (row["token"],))
        for binding in bindings:
            await oidc.end_binding_sessions(binding["id"])
        from . import mcp_sessions
        await mcp_sessions.terminate(reason="principal-deleted", principal=row["token"])
    if not row:
        row = await db.fetch_one("SELECT email FROM principals WHERE user_id=%s AND status='deleted'", (user_id,))
        if not row:
            raise HTTPException(404, "관리대장에 없는 계정입니다.")
    if os.getenv("MCP_FIELD_MODE") == "1":
        login = gitea_login(row["email"])
        try:
            async with gitea_admin_client() as client:
                removed = await client.delete(f"/api/v1/orgs/{GITEA_ORG}/members/{quote(login)}")
                if removed.status_code not in (204, 404):
                    raise HTTPException(502, f"계정은 삭제됐지만 내부 Git 조직 탈퇴에 실패했습니다 (Gitea {removed.status_code}).")
        except httpx.HTTPError as exc:
            raise HTTPException(502, "계정은 삭제됐지만 내부 Git에 연결하지 못했습니다. 삭제를 다시 시도하세요.") from exc
        _gitea_ready.difference_update({f"{login}|True", f"{login}|False"})
    return {"message": f"{row['email']} 계정을 삭제했습니다."}


@app.get("/api/accounts/deleted")
async def list_deleted_accounts(user: dict = Depends(admin_caller)):
    field_filter = " AND email NOT LIKE '%@mint.local'" if os.getenv("MCP_FIELD_MODE") == "1" else ""
    return {"accounts": await db.fetch_all(
        """SELECT user_id, email, display_name, role, department, status_changed_by, status_changed_at
           FROM principals WHERE status = 'deleted'""" + field_filter + " ORDER BY status_changed_at DESC")}


@app.get("/api/accounts/{user_id}/consents")
async def account_consents(user_id: str, user: dict = Depends(admin_caller)):
    row = await db.fetch_one("SELECT token FROM principals WHERE user_id=%s AND status <> 'deleted'", (user_id,))
    if not row:
        raise HTTPException(404, "관리대장에 없는 계정입니다.")
    return {"consents": await consent.mine(row["token"])}


@app.post("/api/accounts/{user_id}/restore")
async def restore_account(user_id: str, user: dict = Depends(admin_caller)):
    """삭제된 계정을 다시 쓸 수 있게 한다. 삭제 기록은 고치지 않고 복구 사건을 원장에 더한다.

    삭제 때 닫은 것(토큰·세션·로컬 실행 정지)은 그대로 두고, 삭제 동안 남아 있던 이 사람의 엔드포인트와
    동의는 되살리지 않는다. 먼저 닫고 마지막에 상태를 바꾸므로 중간에 실패하면 계정은 삭제 상태로 남는다.
    """
    from . import endpoint_plane, local_jobs
    target = await db.fetch_one(
        "SELECT token, status_changed_by, status_changed_at FROM principals WHERE user_id=%s AND status='deleted'",
        (user_id,))
    if not target:
        raise HTTPException(404, "삭제된 계정이 아닙니다.")
    devices = await db.fetch_all(
        "SELECT endpoint_id FROM endpoint_agents WHERE owner_token=%s AND status='active'", (target["token"],))
    for device in devices:
        await endpoint_plane.revoke_device(device["endpoint_id"], user["principal"])
    async with db.transaction() as connection:
        row = await (await connection.execute(
            """UPDATE principals SET status='active', status_changed_by=%s, status_changed_at=now(),
                      -- a unit retired while the account was deleted is not restored with it
                      org_unit_id = CASE WHEN EXISTS (SELECT 1 FROM org_units u WHERE u.id=org_unit_id AND u.status='active')
                                         THEN org_unit_id END,
                      department = CASE WHEN EXISTS (SELECT 1 FROM org_units u WHERE u.id=org_unit_id AND u.status='active')
                                        THEN department END
               WHERE user_id=%s AND status='deleted' RETURNING token, user_id, email, display_name, role, status""",
            (user["principal"], user_id))).fetchone()
        if not row:
            raise HTTPException(409, "이미 복구됐거나 삭제된 계정이 아닙니다.")
        consents = await (await connection.execute(
            """UPDATE user_consents SET status='REVOKED', decided_at=now()
               WHERE user_token=%s AND status='GRANTED' RETURNING id, server_id, tool_name, grade, terms_hash""",
            (row["token"],))).fetchall()
        for item in consents:
            await review.record_event("user-consent", "rejected", "consent", item["id"], user["principal"],
                                      applicant=row["token"], reason="계정 복구로 동의 철회",
                                      scope={"server": item["server_id"], "tool": item["tool_name"],
                                             "grade": item["grade"], "terms": item["terms_hash"],
                                             "status": "REVOKED"}, connection=connection)
        await review.record_event("account-restore", "approved", "account", row["user_id"], user["principal"],
                                  applicant=row["token"], reason="삭제된 계정 복구",
                                  scope={"deleted_by": target["status_changed_by"], "deleted_at": target["status_changed_at"],
                                         "revoked_devices": [d["endpoint_id"] for d in devices],
                                         "revoked_consents": len(consents)}, connection=connection)
    await local_jobs.resume(user_token=row["token"])
    return {"account": row, "message": f"{row['display_name'] or row['email']} 계정을 복구했습니다."}


@app.get("/health")
async def health():
    await db.fetch_one("SELECT 1")
    return {"status": "ok", "service": "agent-service", "build": build_info()}


@app.get("/api/system/metrics")
async def system_metrics(authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "관리자만 볼 수 있는 화면입니다.")
    return await system_metrics_sampler.sample()


@app.get("/api/readiness")
async def ready():
    gateway_ok = False
    gateway = {}
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            response = await client.get(GATEWAY_URL + "/api/health")
            gateway = response.json()
            gateway_ok = response.status_code == 200 and gateway.get("status") == "ok"
    except (httpx.HTTPError, ValueError):
        pass
    llm = None
    if os.getenv("LITELLM_URL"):
        try:
            async with httpx.AsyncClient(timeout=3) as client:
                llm = (await client.get(os.getenv("LITELLM_URL") + "/health/liveliness")).status_code == 200
        except httpx.HTTPError:
            llm = False
    # The LLM is optional for readiness: scripted workstations and every control
    # work without it. Its state is reported, not required.
    gateway_build, console_build = gateway.get("build") or {}, build_info()
    consistent = (gateway_build.get("code_sha256") == console_build["code_sha256"]
                  and gateway_build.get("revision") == console_build["revision"])
    return {"status": "ready" if gateway_ok and consistent else "not_ready", "gateway": gateway_ok,
            "build": {"console": build_info(), "gateway": gateway.get("build"), "consistent": consistent},
            "policy": gateway.get("policy"),
            "identity": "synthetic-oauth2", "llm_gateway": llm}


async def gateway_proxy(path: str, authorization: str | None, method: str = "GET",
                        body: dict | None = None, timeout: float = 15) -> dict:
    """Gateway가 정본인 조작을 Console 포트에서 대신 부른다.

    상태 코드를 그대로 넘기는 것이 gateway_json과 다른 점이다. "판정하지 않은
    케이스는 종결할 수 없습니다"가 화면에서 503 '상태를 불러올 수 없습니다'로
    보이면, 운영자는 시스템 장애로 읽고 같은 버튼을 다시 누른다.
    """
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            response = await client.request(
                method, GATEWAY_URL + path,
                headers={"Authorization": authorization or "", "content-type": "application/json"},
                json=body,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(503, "Gateway에 연결할 수 없습니다.") from exc
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail")
        except ValueError:
            detail = None
        raise HTTPException(response.status_code, detail or "Gateway가 요청을 거절했습니다.")
    if not response.content:
        return {}
    try:
        return response.json()
    except ValueError as exc:
        raise HTTPException(502, "Gateway 응답을 해석할 수 없습니다.") from exc


# 역할이 볼 수 있는 화면. 숨기기만 하는 메뉴는 통제가 아니라 장식이므로
# /api/console이 이 목록을 기준으로 데이터 자체를 빼고 응답한다.
PAGES_BY_ROLE = {
    # 직원·협력사 직원에게 필요한 것은 "쓸 수 있는 MCP와 내 동의·신청"과 "내 호출이 어떻게
    # 판정됐는가"다. 조직 전체의 기록·정책·종료 판정은 관리자 몫이다.
    "partner": ("my", "activity"),
    "employee": ("my", "activity"),
    "admin": ("overview", "inbox", "activity", "intake", "servers", "connections", "termination", "people", "orgs", "endpoints", "policy", "settings", "my"),
}
ROLE_LABELS = {"partner": "협력업체 직원", "employee": "직원", "admin": "관리자"}


# root runs the organisation and never uses MCP itself: no personal MCP pages and no PC kit of its own.
ROOT_ACCOUNT = "root"
PERSONAL_PAGES = {"my"}


def allowed_pages(user: dict) -> list[str]:
    pages: list[str] = []
    for role in user["roles"]:
        for page in PAGES_BY_ROLE.get(role, ()):
            if page not in pages and not (user.get("user_id") == ROOT_ACCOUNT and page in PERSONAL_PAGES):
                pages.append(page)
    return pages


def console_user(user: dict) -> dict:
    return {
        **{key: user[key] for key in ("name", "department", "roles", "email")},
        # 신원 관리대장 화면이 "본인 계정"을 가려내려면 필요하다. 관리자가 자기
        # 계정을 잠그는 버튼을 누를 수 있게 두면, 되돌릴 사람이 남지 않는다.
        "user_id": user.get("user_id"),
        "role_label": ", ".join(ROLE_LABELS.get(role, role) for role in user["roles"]),
        "pages": allowed_pages(user),
    }


async def intake_rows(user: dict) -> list[dict]:
    await review.lapse_expired_acceptances()
    query = """SELECT r.id, r.submitted_by, r.display_name, r.repository_url, r.repository_path, r.requested_transport, r.purpose,
                      r.status, r.risk_level, r.review_note, r.reviewed_by, r.reviewed_at, r.created_at, r.updated_at,
                      r.commit_sha, r.source_ref, r.evidence, r.validated_at, r.exit_terms, r.internal_repo_url,
                      r.registered_server_id, r.intake_kind, r.endpoint_url, r.provenance, r.risk_input, r.requested_tools, r.requested_org,
                      (r.submitted_by = %s OR p.user_id = %s) AS own, s.endpoint AS registered_endpoint, s.lifecycle AS registered_lifecycle, s.status AS registered_status,
                      COALESCE(p.display_name, p.user_id, r.submitted_by) AS submitter_name,
                      EXISTS (SELECT 1 FROM mcp_runtimes rt WHERE rt.intake_id=r.id) AND
                      COALESCE(s.deployment, '') <> 'local' AS endpoint_reapproval_required
               FROM mcp_intake_requests r LEFT JOIN principals p ON p.token = r.submitted_by
               LEFT JOIN mcp_servers s ON s.id = r.registered_server_id
              WHERE r.revision_server_id IS NULL
"""
    me = (user["principal"], user.get("user_id"))
    if "admin" in user["roles"]:
        rows = await db.fetch_all(query + " ORDER BY r.created_at DESC LIMIT 100", me)
        return await with_risk(rows, counted=True)
    return await with_risk(await db.fetch_all(query + " AND r.submitted_by=%s ORDER BY r.created_at DESC LIMIT 100",
                                              (*me, user["principal"])))


def provisional_state(row: dict) -> dict | None:
    """A provisional approval an administrator has not yet made formal or taken back; None when there is none (open stays
    until formal approval, withdrawal or expiry, whatever happened to the alert)."""
    marker = (row.get("evidence") or {}).get("provisional")
    if not marker:
        return None
    until = marker["valid_until"]
    live = (row.get("status") == "APPROVED" and datetime.fromisoformat(until) > datetime.now(UTC)
            and (row.get("registered_status") or "") not in {"DISABLED"})
    return {"open": live, "valid_until": until, "tools": marker.get("tools") or [], "deferred": marker.get("deferred") or [],
            "supplier_grade": marker.get("supplier_grade"), "executed_by": marker.get("executed_by"),
            "kind": marker.get("kind") or "remote", "basis": marker.get("basis") or "preapproval",
            "registered": bool(row.get("registered_server_id"))}


async def with_risk(rows: list[dict], counted: bool = False) -> list[dict]:
    """Each request carries its tier and, for administrators, how many different people already
    recorded their approval of this same input."""
    firsts: dict[str, set[tuple[str, str]]] = {}
    if counted and rows:
        for event in await db.fetch_all(
                """SELECT target_id, actor, scope->>'input_sha256' AS digest FROM approval_events
                    WHERE kind='intake-cosign' AND target_kind='intake' AND target_id = ANY(%s::text[])""",
                ([str(row["id"]) for row in rows],)):
            firsts.setdefault(event["target_id"], set()).add((event["actor"], event["digest"]))
    for row in rows:
        stated = risk_tier.assess(row.get("risk_input"))
        defaulted = stated["status"] != "ok"
        suggested = (row.get("evidence") or {}).get("approval_proposal") or {}
        collected = ((row.get("evidence") or {}).get("intake_contract") or {}).get("tools")
        if defaulted and suggested.get("blockers") == [] and suggested.get("tools"):
            # 근거 입력도 제안도 없으면 등급을 매기지 않고 보류로 둔다. 산정하지 않은 값을 결과처럼 적지 않는다.
            stated = suggested.get("risk") or stated
        elif defaulted and collected:
            # 신청 때 수집한 원격 계약: 승인 화면이 쓰는 같은 기본값 산정이다.
            stated = risk_tier.assess(intake_proposal.risk_input(row, collected))
        rule = risk_tier.APPROVAL.get(stated["tier"])
        pending = (row.get("evidence") or {}).get("one_click_pending")
        if state := provisional_state(row):
            row["provisional"] = state
        # The tools as known now: read at submission (remote), or from the approval proposal once prepared.
        row["tool_review"] = intake_proposal.request_tools_review(row.get("evidence") or {})
        row["risk"] = {"status": stated["status"], "tier": stated["tier"], "score": stated["score"],
                       "defaulted": defaulted and stated["status"] == "ok",
                       "missing": stated["missing"], "required": rule and rule["approvers"], "reason": rule and rule["reason"],
                       "approvals": len(pending["approvers"]) if pending else len({actor for actor, digest in firsts.get(str(row["id"]), ())
                                         if digest == stated.get("input_sha256")})}
    return rows


@app.get("/api/mcp-requests")
async def list_mcp_requests(authorization: str | None = Header(default=None)):
    """도입 신청 목록. 관리자는 전체, 그 외에는 자기 신청만 본다."""
    user = await current_identity(authorization)
    return {"requests": await intake_rows(user)}


@app.get("/api/mcp-catalog/unregistered")
async def unregistered_servers(user: dict = Depends(admin_caller)):
    """Inventory only. Do not promote a pending intake into either execution catalog."""
    rows = await db.fetch_all(
        """SELECT id, display_name, intake_kind, status, requested_org, created_at,
                  evidence->'audience_departments' AS departments,
                  evidence->'audience_principals' ? '*' AS everyone,
                  jsonb_array_length(evidence->'audience_principals') AS recipient_count,
                  evidence ? 'managed_source_error' AS connection_error,
                  evidence ? 'managed_source_pending' AS connecting,
                  evidence->'source_approval'->>'expires_at' AS expires_at,
                  evidence ? 'source_approval' AS source_only,
                  COALESCE(evidence->'source_block_override'->'blocked_tools',
                           evidence->'source_approval'->'blocked_tools',
                           evidence->'one_click_scope'->'blocked_tools', '[]') AS blocked_tools
             FROM mcp_intake_requests
            WHERE registered_server_id IS NULL AND revision_server_id IS NULL
              AND status NOT IN ('REJECTED','FAILED') AND NOT (evidence ? 'deregistered')
            ORDER BY created_at DESC, id""")
    return {"servers": rows}


@app.get("/api/mcp-catalog/search")
async def search_catalog(q: str = "", authorization: str | None = Header(default=None)):
    """신청 전에 기존 요청의 신청자·상태·승인된 내부 저장소를 조회한다."""
    await current_identity(authorization)
    term = q.strip()
    like = f"%{term}%"
    request_query = """SELECT r.display_name, r.repository_url, r.repository_path, r.endpoint_url, r.intake_kind, r.requested_transport, r.status, r.risk_level,
                              r.commit_sha, r.source_ref, r.validated_at, r.reviewed_at, r.created_at,
                              r.internal_repo_url, COALESCE(p.display_name, r.submitted_by) AS submitted_by_name
                       FROM mcp_intake_requests r LEFT JOIN principals p ON p.token=r.submitted_by"""
    server_query = """SELECT id, display_name, transport, source_url, source_ref, supplier,
                             status, status_reason
                      FROM mcp_servers"""
    if term:
        requests = await db.fetch_all(
            request_query + " WHERE r.repository_url ILIKE %s OR r.display_name ILIKE %s OR r.endpoint_url ILIKE %s"
            " ORDER BY r.created_at DESC LIMIT 50", (like, like, like))
        servers = await db.fetch_all(
            server_query + " WHERE source_url ILIKE %s OR display_name ILIKE %s OR id ILIKE %s"
            " ORDER BY id LIMIT 50", (like, like, like))
    else:
        requests = await db.fetch_all(request_query + " ORDER BY r.created_at DESC LIMIT 50")
        servers = await db.fetch_all(server_query + " ORDER BY id LIMIT 50")
    return {"query": term, "requests": requests, "registry": servers}


def internal_repo_name(repository_url: str) -> str:
    """https://github.com/Owner/Repo -> owner-repo (Gitea 이름 규칙: 영문·숫자 사이의 기호 하나)."""
    owner, repo = urlsplit(repository_url).path.strip("/").split("/")[:2]
    return re.sub(r"[^a-z0-9]+", "-", f"{owner}-{repo}".lower()).strip("-")[:90] or "mcp"


async def repo_head(client: httpx.AsyncClient, path: str, info: dict) -> str:
    branch = info.get("default_branch")
    if not branch:
        raise HTTPException(502, "가져온 저장소에 기본 브랜치가 없습니다.")
    head = await client.get(f"{path}/branches/{quote(branch, safe='')}")
    if not head.is_success:
        raise HTTPException(502, "가져온 저장소의 커밋을 확인하지 못했습니다.")
    return head.json().get("commit", {}).get("id") or ""


async def internal_archive_digest(client: httpx.AsyncClient, path: str, commit: str) -> dict:
    """Digest of the commit as the internal repository would hand it to an employee."""
    spool = tempfile.SpooledTemporaryFile(max_size=32 << 20)
    try:
        async with client.stream("GET", f"{path}/archive/{commit}.tar.gz") as response:
            if not response.is_success:
                raise HTTPException(502, f"내부 저장소 보관본을 받지 못했습니다 (Gitea {response.status_code}).")
            total = 0
            async for block in response.aiter_bytes():
                total += len(block)
                if total > provenance.MAX_ARCHIVE_BYTES:
                    raise ProvenanceMismatch("내부 저장소 보관본이 크기 상한을 넘었습니다.")
                spool.write(block)
        spool.seek(0)
        return await asyncio.to_thread(provenance.archive_digest, spool)
    except (tarfile.TarError, EOFError, ValueError) as exc:
        raise ProvenanceMismatch(f"내부 저장소 보관본을 읽지 못했습니다: {exc}") from exc
    finally:
        spool.close()


async def keep_approved_branch(client: httpx.AsyncClient, path: str, default: str) -> None:
    """The internal copy is the verified commit, not the upstream's work in progress: other branches are removed."""
    for _ in range(100):
        listed = await client.get(f"{path}/branches", params={"page": 1, "limit": 50})
        others = [b["name"] for b in (listed.json() if listed.is_success else []) if b.get("name") != default]
        if not others:
            return
        for branch in others:
            await client.delete(f"{path}/branches/{quote(branch, safe='')}")


def internal_repo_description(previous: str, row: dict) -> str:
    """One upstream repository can hold several approved servers (fetch, time …): keep the names already listed."""
    names = set(previous.split(" · ")[:-1]) if " · 검증 커밋 " in (previous or "") else set()
    names.add(row.get("display_name") or "MCP")
    return f"{' · '.join(sorted(names))} · 검증 커밋 {row['commit_sha'][:12]}"


async def publish_internal_repo(row: dict) -> tuple[str, dict]:
    """검증한 공개 GitHub 저장소를 이 기기의 Gitea `mcp` 조직으로 가져온다.

    조직은 limited — 로그인한 사용자만 본다. 직원은 읽기·클론·이슈, 관리자는 Gitea 관리자다.
    풀 리퀘스트는 끈다: 이 저장소는 검증한 커밋의 사본이고, 고친 코드는 도입 신청을 다시 거친다.
    직원에게 보이기 전에, 이 사본의 파일 해시가 검증 때 기록한 것과 같은지 대조한다.
    """
    org = GITEA_ORG
    name = internal_repo_name(row["repository_url"])
    try:
        async with gitea_admin_client() as client:
            client.timeout = httpx.Timeout(120)
            await ensure_gitea_team(client)
            path = f"/api/v1/repos/{org}/{name}"
            existing = await client.get(path)
            if existing.is_success and await repo_head(client, path, existing.json()) != row["commit_sha"]:
                # 같은 저장소의 예전 승인본이 있다. 덮어쓰지 않고 이번 신청의 사본을 따로 둔다.
                name = f"{name}-{str(row['id'])[:8]}"
                path = f"/api/v1/repos/{org}/{name}"
                existing = await client.get(path)
            if existing.status_code == 404:
                imported = await client.post("/api/v1/repos/migrate", json={
                    "clone_addr": row["repository_url"], "repo_owner": org,
                    "repo_name": name, "service": "git", "private": True,
                    "mirror": False, "issues": False, "pull_requests": False,
                    "wiki": False, "releases": False, "lfs": False,
                })
                if imported.status_code not in (200, 201):
                    raise HTTPException(502, f"내부 저장소 가져오기 실패 (Gitea {imported.status_code}).")
                info = imported.json()
            elif existing.is_success:
                info = existing.json()
            else:
                raise HTTPException(502, f"내부 저장소 확인 실패 (Gitea {existing.status_code}).")
            if await repo_head(client, path, info) != row["commit_sha"] and row.get("revision_server_id"):
                # A revision is a tag or commit, not always the branch head: the copy's default branch is made that commit
                # and keep_approved_branch below removes the rest, so the copy still holds only the verified commit.
                branch = f"approved-{row['commit_sha'][:12]}"
                made = await client.post(f"{path}/branches", json={"new_branch_name": branch, "old_ref_name": row["commit_sha"]})
                if made.status_code not in (201, 409):
                    raise HTTPException(502, f"검증한 커밋으로 내부 저장소 브랜치를 만들지 못했습니다 (Gitea {made.status_code}).")
                for _ in range(5):
                    # Gitea answers 500 for a moment right after an import; the same request succeeds a little later.
                    moved = await client.patch(path, json={"default_branch": branch})
                    if moved.is_success:
                        break
                    await asyncio.sleep(2)
                if not moved.is_success:
                    raise HTTPException(502, f"내부 저장소 기본 브랜치를 바꾸지 못했습니다 (Gitea {moved.status_code}).")
                info = moved.json()
            if await repo_head(client, path, info) != row["commit_sha"]:
                raise HTTPException(409, "검증한 커밋과 현재 원격 저장소의 기본 브랜치가 달라졌습니다. 재검증하세요.")
            recorded = ((row.get("provenance") or {}).get("artifact") or {}).get("sha256")
            actual = await internal_archive_digest(client, path, row["commit_sha"])
            if actual["sha256"] != recorded:
                raise ProvenanceMismatch(f"기록한 해시 {str(recorded)[:12]} · 사본 해시 {actual['sha256'][:12]}")
            checked = {"match": True, "source": "internal-repo-archive", "sha256": actual["sha256"],
                       "files": actual["files"], "bytes": actual["bytes"]}
            await keep_approved_branch(client, path, info["default_branch"])
            published = await client.patch(path, json={
                "private": False, "has_issues": True, "has_pull_requests": False, "has_wiki": False,
                "website": row["repository_url"],
                "description": internal_repo_description(info.get("description") or "", row)})
            if not published.is_success:
                raise HTTPException(502, f"직원 읽기 권한 게시 실패 (Gitea {published.status_code}).")
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"내부 저장소에 연결하지 못했습니다: {type(exc).__name__}") from exc
    public = os.getenv("GITEA_PUBLIC_URL", "http://localhost:3000").rstrip("/")
    return f"{public}/{org}/{name}", checked


def intake_tools(found: dict, requested: set[str]) -> list[dict]:
    """An empty stored scope (including PC requests) means all tools in the current catalog."""
    tools = found.get("tools")
    if not isinstance(tools, list):
        raise HTTPException(422, "도구가 없습니다. 실행 계약을 확인하세요.")
    names = [t.get("name") if isinstance(t, dict) else None for t in tools]
    if any(not isinstance(n, str) or not n.strip() for n in names) or len(names) != len(set(names)):
        raise HTTPException(422, "도구 이름이 비어 있거나 중복되었습니다. 서버의 도구 목록을 확인하세요.")
    return [t for t in tools if not requested or t["name"] in requested]


@app.post("/api/mcp-requests")
async def create_mcp_request(request: McpIntake, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    remote = request.intake_kind == "remote-endpoint"
    transport = request.requested_transport or ("streamable-http" if remote else "stdio")
    try:
        repository_url = github_repository_url(request.repository_url) if request.repository_url else ""
        repository_path = github_repository_path(request.repository_url) if request.repository_url else ""
        endpoint = registration_endpoint(request.endpoint_url) if remote else None
        if request.intake_kind == "repository" and not repository_url:
            raise ValueError("소스 도입에는 구현 저장소 주소가 필요합니다.")
        if remote and transport != "streamable-http":
            raise ValueError("현재 원격 서비스 검토는 Streamable HTTP를 지원합니다. 다른 전송은 아직 검증되지 않았습니다.")
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    inferred_name = urlsplit(endpoint).hostname if endpoint else (repository_path or repository_url).rsplit("/", 1)[-1]
    display_name = request.display_name or (inferred_name if len(inferred_name) >= 2 else f"{inferred_name} MCP")[:80]
    # 거부(REJECTED)는 사람의 판단이고 실패(FAILED)는 검증이 끝나지 못한 오류다.
    # 둘을 같이 막으면, 스캐너 장애 한 번이 그 저장소를 영구히 신청 불가로 만든다.
    # 실제로 워커의 semgrep이 깨져 있던 동안 들어온 요청이 전부 그렇게 됐다.
    # 실패한 시도의 행과 사유는 그대로 남으므로 증적이 사라지지는 않는다.
    # A source approval made before impact input existed does not block a new request: that is how it is
    # approved again with the input it lacks. A registration taken back out (DISABLED) frees the
    # target too: the new request goes through the full review again, and without this the source could
    # never be approved a second time, e.g. to correct a tool's read/write class.
    if request.intake_kind == "repository" and not request.endpoint_request_id:
        from . import upstream_watch
        running = await upstream_watch.existing_server(repository_url, repository_path)
        if running:
            try:
                return await upstream_watch.request_revision(running, user["principal"])
            except RuntimeError as exc:
                raise HTTPException(502, str(exc)) from exc
    existing = await db.fetch_one(
        "SELECT id, status FROM mcp_intake_requests r"
        " WHERE intake_kind=%s AND COALESCE(endpoint_url,repository_url)=%s AND repository_path=%s"
        " AND status NOT IN ('REJECTED', 'FAILED')"
        " AND (status <> 'APPROVED' OR (intake_kind='repository' AND jsonb_typeof(evidence->'risk_assessment')='object'))"
        " AND NOT EXISTS (SELECT 1 FROM mcp_servers s WHERE s.id=r.registered_server_id AND s.status='DISABLED')",
        (request.intake_kind, endpoint or repository_url, "" if endpoint else repository_path),
    )
    if existing:
        raise HTTPException(409, "같은 대상의 신청이 이미 진행 중입니다.")
    applicant_input = request.risk_input.model_dump() if request.risk_input else {"data_class": request.data_class}
    # Written up from an employee's request, the request is theirs: the administrator who typed it stays free to
    # approve it, as the separation of duties intends (a single administrator could otherwise never approve one).
    applicant = user["principal"]
    if request.endpoint_request_id:
        if "admin" not in user["roles"]:
            raise HTTPException(403, "관리자 계정이 필요합니다.")
        asked = await db.fetch_one("SELECT owner_token FROM endpoint_mcp_requests WHERE id=%s AND status='OPEN'",
                                   (str(request.endpoint_request_id),))
        if not asked or not asked["owner_token"]:
            raise HTTPException(409, "이미 처리된 엔드포인트 요청입니다.")
        applicant = asked["owner_token"]
    collected = {}
    requested = set(request.requested_tools)
    if endpoint:
        found = await gateway_proxy("/api/registry/intake-discover", authorization, "POST", {"endpoint": endpoint}, timeout=45)
        tools = intake_tools(found, requested)
        if "requested_tools" in request.model_fields_set and (not requested or len(tools) != len(requested)):
            raise HTTPException(422, "신청 도구 목록이 비어 있거나 서버에 없는 도구가 포함되어 있습니다.")
        if not tools:
            raise HTTPException(422, "도구가 없습니다. 실행 계약을 확인하세요.")
        # The contract read at submission stays with the request, so the review list rates and shows it on
        # the same basis as the approval screen before anyone opens it (QA-UX-003).
        collected = {"intake_contract": {
            "server_name": found.get("server_name"), "version": found.get("version"), "catalog_hash": found.get("catalog_hash"),
            "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "tools": tools}}
    if endpoint or repository_url:
        collected["supplier_reputation"] = await supplier_reputation.investigate(endpoint=endpoint or "", repository_url=repository_url)
    # Submitting is the applicant's own consent to use this service for this purpose; it is recorded as
    # such, apart from the operator approval that may follow.
    async with db.transaction() as connection:
        requested_org = None
        if request.requested_org_id:
            requested_org = await db.fetch_one(
                """SELECT u.id::text, u.name FROM org_units u JOIN principals p ON p.token=%s
                   WHERE u.id=%s AND u.status='active' AND p.status='active'
                     AND (p.org_unit_id=u.id OR %s) FOR SHARE OF u,p""",
                (applicant, request.requested_org_id, "admin" in user["roles"]), connection=connection)
            if not requested_org:
                raise HTTPException(422, "신청할 수 있는 조직을 다시 확인하세요.")
        row = await (await connection.execute(
            """INSERT INTO mcp_intake_requests(
                     id, submitted_by, display_name, repository_url, requested_transport,
                     purpose, exit_terms, status, intake_kind, endpoint_url, risk_input, requested_tools, repository_path, evidence, requested_org
                 ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                 RETURNING id, display_name, repository_url, repository_path, requested_transport, purpose,
                           status, risk_level, exit_terms, created_at, intake_kind, endpoint_url, requested_org""",
            (uuid4(), applicant, display_name, repository_url,
             transport, request.purpose, Jsonb({}),
             "HOLD" if endpoint else "VALIDATION_QUEUED", request.intake_kind, endpoint,
             Jsonb(applicant_input), Jsonb(sorted(requested)),
             "" if endpoint else repository_path, Jsonb(collected), Jsonb(requested_org) if requested_org else None))).fetchone()
        if row and request.endpoint_request_id:
            await connection.execute(
                "UPDATE endpoint_mcp_requests SET status='CLOSED', intake_id=%s, closed_by=%s, closed_at=now() WHERE id=%s AND status='OPEN'",
                (row["id"], user["principal"], str(request.endpoint_request_id)))
        if row:
            await review.record_event("user-consent", "recorded", "intake", row["id"], applicant,
                                      applicant=applicant, reason=request.purpose,
                                      scope={"kind": request.intake_kind, "target": endpoint or "/".join(filter(None, (repository_url, repository_path))),
                                             "transport": transport, "requested_org": requested_org}, connection=connection)
    if row:
        # The administrator hears of a waiting review where the team already talks (Slack or a webhook); best-effort.
        from . import alert_delivery
        asyncio.create_task(alert_delivery.notify_review(
            "intake", row["display_name"], user.get("name") or user.get("user_id") or "", f"#/intake/{row['id']}"))
    if row and endpoint and not request.endpoint_request_id and await provisional_enabled():
        # A refusal or an error here only leaves the request in the normal review.
        try:
            opened = await gateway_proxy("/api/provisional/activate", authorization, "POST", {"intake_id": str(row["id"])}, timeout=90)
        except HTTPException:
            opened = {}
        if opened.get("outcome") in {"registered", "pending"}:
            until = str(opened.get("valid_until") or "")[:10]
            later = opened.get("deferred") or []
            opened_count = f" {len(opened.get('tools') or [])}개를 " if later else "를 "
            until_note = f" · {until}까지" if until else ""
            deferred_note = f" 정식 승인 뒤 열리는 도구는 {len(later)}개입니다." if later else ""
            return {"request": {**row, "status": "APPROVED"}, "provisional": opened,
                    "message": f"신청했습니다. 검사를 모두 통과해 읽기 도구{opened_count}먼저 열었습니다{until_note}.{deferred_note} 관리자가 사후 검토합니다."}
        later = {"supplier-unknown": "공급자 평판을 확인하지 못해 관리자 승인을 기다립니다.",
                 "supplier-reputation": "공급자 평판이 ‘높음’이 아니어서 관리자 승인을 기다립니다."}.get(opened.get("reason"))
        if later:
            return {"request": row, "provisional": opened, "message": f"신청했습니다. {later}"}
    return {"request": row, "message": "신청했습니다."}


async def provisional_enabled() -> bool:
    row = await db.fetch_one("SELECT enabled FROM provisional_settings WHERE id=1")
    return bool(row and row["enabled"])


@app.put("/api/mcp-requests/{request_id}/exit-terms")
async def review_exit_terms(request_id: UUID, review: ExitTermsReview,
                            authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "종료 조건은 플랫폼 관리자만 검증할 수 있습니다.")
    parsed = urlsplit(review.evidence_url.strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise HTTPException(422, "증거는 담당자가 확인한 HTTPS 문서 주소여야 합니다.")
    terms = {**review.model_dump(), "verified_by": user["principal"],
             "verified_at": datetime.now(UTC).isoformat()}
    row = await db.fetch_one(
        """UPDATE mcp_intake_requests SET exit_terms=%s, updated_at=now()
           WHERE id=%s AND status IN ('HOLD','VALIDATION_QUEUED','VALIDATING','VALIDATED','REMOTE_REVIEWED')
           RETURNING id, status, exit_terms""",
        (Jsonb(terms), request_id),
    )
    if not row:
        raise HTTPException(409, "승인 전 도입 요청만 검증 기록을 바꿀 수 있습니다.")
    return {"request": row, "message": "확인 내용을 기록했습니다."}


@app.post("/api/mcp-requests/{request_id}/queue-validation")
async def queue_validation(request_id: UUID, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "검증 대기열은 관리자만 변경할 수 있습니다.")
    kind = await db.fetch_one("SELECT intake_kind FROM mcp_intake_requests WHERE id=%s", (request_id,))
    if kind and kind["intake_kind"] != "repository":
        raise HTTPException(409, "원격 서비스의 구현 코드를 검증한 것으로 표시할 수 없습니다. 도구 계약 검토를 사용하세요.")
    row = await db.fetch_one(
        """UPDATE mcp_intake_requests
           SET status='VALIDATION_QUEUED', reviewed_by=%s, reviewed_at=now(), updated_at=now(),
               validation_lease_expires_at=NULL, validation_attempts=0,
               evidence=jsonb_strip_nulls(jsonb_build_object('revalidation_commit',
                    CASE WHEN status='APPROVED' THEN commit_sha ELSE evidence->>'revalidation_commit' END)),
               commit_sha=NULL, source_ref=NULL, provenance='{}', validated_at=NULL,
               risk_level='UNASSESSED', review_note=NULL
           WHERE id=%s AND (status IN ('HOLD','FAILED','VALIDATED') OR
                 (status='APPROVED' AND EXISTS (SELECT 1 FROM mcp_runtimes rt WHERE rt.intake_id=mcp_intake_requests.id)))
           RETURNING id, status, reviewed_by, reviewed_at""",
        (user["principal"], request_id),
    )
    if not row:
        raise HTTPException(409, "승인 전(보류·검증 실패·검증 완료) 요청만 다시 검증할 수 있습니다.")
    return {"request": row, "message": "검증을 시작했습니다."}


async def intake_report_row(request_id: UUID, authorization: str | None) -> dict:
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "상세 보안 보고서는 관리자만 볼 수 있습니다.")
    row = await db.fetch_one("""SELECT r.*, COALESCE(p.display_name, p.user_id, r.submitted_by) AS submitter_name FROM mcp_intake_requests r
                                  LEFT JOIN principals p ON p.token=r.submitted_by WHERE r.id=%s""", (request_id,))
    if not row:
        raise HTTPException(404, "도입 요청을 찾지 못했습니다.")
    row["tool_review"] = intake_proposal.request_tools_review(row.get("evidence") or {})
    return row


@app.get("/api/mcp-requests/{request_id}/report")
async def intake_report(request_id: UUID, authorization: str | None = Header(default=None)):
    row = await intake_report_row(request_id, authorization)
    reports = await db.fetch_all(
        """SELECT id, scanner, scanner_version, source_ref, status, critical_count,
                  high_count, medium_count, summary, imported_at
           FROM supply_chain_reports
           WHERE source_ref=%s AND report_path LIKE %s ORDER BY id""",
        (row.get("source_ref"), f"%/intake-{request_id}-%"),
    )
    # Retried requests may have older report rows; expose only this attempt's
    # completed scanners, not previous findings as a current successful scan.
    scanner_states = (row.get("evidence") or {}).get("scanners", {})
    if scanner_states:
        reports = [r for r in reports if scanner_states.get(r["scanner"].lower(), {}).get("status") == "DONE"]
    artifacts = {"sbom": "sbom.cdx.json", "trivy": "trivy.json", "semgrep": "semgrep.json", "gitleaks": "gitleaks.json",
                 "exit-terms": "exit-terms.json"}
    available = []
    for kind, suffix in artifacts.items():
        name = f"intake-{request_id}-{suffix}"
        if name in (row.get("evidence") or {}).get("reports", []):
            available.append({"kind": kind, "filename": name,
                              "url": f"/api/mcp-requests/{request_id}/artifacts/{kind}"})
    if (row.get("evidence") or {}).get("provisional"):
        server = await db.fetch_one("SELECT status FROM mcp_servers WHERE id=%s", (row.get("registered_server_id"),))
        row = {**row, "provisional": provisional_state({**row, "registered_status": server and server["status"]})}
    return {"request": row, "reports": reports,
            "criteria": {"provisional_enabled": await provisional_enabled(), "days": provisional.DEFAULT_DAYS,
                         "classes": provisional.DATA_CLASSES, "tiers": provisional.TIERS,
                         "new_days": supplier_reputation.NEW_DAYS, "old_days": supplier_reputation.OLD_DAYS,
                         "stars": supplier_reputation.STARS, "signals": supplier_reputation.MIN_SIGNALS}, "artifacts": available,
            "risk": {**risk_tier.assess(row.get("risk_input")), "package": risk_tier.package(row.get("risk_input"), row)},
            "exit_terms_discovery": (row.get("evidence") or {}).get("exit_terms_discovery"),
            "gate": await review.intake_gate(row), "events": await review.events_for("intake", request_id),
            "risk_acceptances": await db.fetch_all(
                """SELECT id, commit_sha, critical_count, finding_ids, reason, accepted_by, accepted_at, expires_at, revoked_at
                     FROM accepted_risks WHERE intake_id=%s ORDER BY id DESC""", (request_id,))}


@app.get("/api/mcp-requests/{request_id}/artifacts/{kind}")
async def intake_artifact(request_id: UUID, kind: str,
                          authorization: str | None = Header(default=None)):
    row = await intake_report_row(request_id, authorization)
    suffix = {"sbom": "sbom.cdx.json", "trivy": "trivy.json", "semgrep": "semgrep.json", "gitleaks": "gitleaks.json",
              "exit-terms": "exit-terms.json"}.get(kind)
    if not suffix:
        raise HTTPException(404, "지원하지 않는 보고서입니다.")
    name = f"intake-{request_id}-{suffix}"
    if name not in (row.get("evidence") or {}).get("reports", []):
        raise HTTPException(404, "이 요청의 보고서가 아직 생성되지 않았습니다.")
    root = INTAKE_REPORT_DIR.resolve()
    path = root / name
    # File names are generated from a UUID and an allowlist; never accept a path.
    if path.is_symlink() or path.resolve().parent != root or not path.is_file():
        raise HTTPException(404, "보고서 파일을 찾지 못했습니다.")
    return FileResponse(path, media_type="application/json", filename=name)


class SbomImpactRequest(StrictModel):
    package: str = Field(min_length=1, max_length=200)
    version_range: str = Field(min_length=1, max_length=120)


class SbomImpactStop(SbomImpactRequest):
    reason: str = Field(min_length=4, max_length=500)


@app.post("/api/supply-chain/impact")
async def supply_chain_impact(request: SbomImpactRequest, user: dict = Depends(admin_caller)):
    try:
        return await sbom_impact.impact(request.package, request.version_range)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/supply-chain/impact/stop")
async def supply_chain_impact_stop(request: SbomImpactStop, user: dict = Depends(admin_caller)):
    try:
        return await sbom_impact.stop_affected(
            request.package, request.version_range, user["principal"], request.reason)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


EXIT_TERM_KEYS = ("provider_credential_disclosure", "revocation_evidence", "audit_access_retained")


def manual_terms_verified(terms: dict) -> bool:
    return bool(terms.get("verified_by") and terms.get("evidence_url") and all(terms.get(k) is True for k in EXIT_TERM_KEYS))


def exit_term_flags(row: dict) -> dict[str, bool]:
    """What the Gateway registration carries: the admin's record if there is one, else the conclusion."""
    terms = row.get("exit_terms") or {}
    if terms.get("verified_by"):
        return {key: terms.get(key) is True for key in EXIT_TERM_KEYS}
    concluded = ((row.get("evidence") or {}).get("exit_terms_conclusion") or {}).get("terms") or {}
    return {key: (concluded.get(key) or {}).get("verdict") == "met" for key in EXIT_TERM_KEYS}


@app.put("/api/mcp-requests/{request_id}/risk-input")
async def set_risk_input(request_id: UUID, stated: ImpactInput, authorization: str | None = Header(default=None)):
    """A request filed without its impact input, or with a wrong one, is completed before approval.
    The change is a recorded event, and earlier first approvals stop counting because they name the old input."""
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "영향평가 입력은 관리자만 고칠 수 있습니다.")
    values = stated.model_dump()
    assessed = risk_tier.assess(values)
    row = await review.transition(
        """UPDATE mcp_intake_requests SET risk_input=%s, updated_at=now()
           WHERE id=%s AND status IN ('HOLD','VALIDATION_QUEUED','VALIDATING','VALIDATED','REMOTE_REVIEWED')
           RETURNING id, status, risk_input""", (Jsonb(values), request_id),
        kind="risk-input", outcome="recorded", target_kind="intake", target_id=request_id, actor=user["principal"],
        scope={"tier": assessed["tier"], "score": assessed["score"], "input_sha256": assessed["input_sha256"]})
    if not row:
        raise HTTPException(409, "승인 전 도입 요청만 영향평가 입력을 바꿀 수 있습니다.")
    return {"request": row, "risk": assessed, "message": f"위험 등급 {risk_tier.TIER_LABELS[assessed['tier']]}으로 기록했습니다."}


class IntakeApproval(StrictModel):
    risk_acceptance: str = Field(default="", max_length=1000)
    license: str = Field(default="", max_length=60)
    legal_entity: str = Field(default="", max_length=200)
    supplier_contact: str = Field(default="", max_length=300)
    security_contact: str = Field(default="", max_length=300)
    support_end: str = Field(default="", max_length=10)
    vulnerability_policy_url: str = Field(default="", max_length=500)
    subprocessors: Literal["미확인", "있음", "없음"] = "미확인"
    sbom_submitted: bool | None = None  # 묻지 않았으면 비워 둔다. False는 "제출하지 않았다"는 확인이다.
    vex_submitted: bool | None = None
    contract_basis_ref: str = Field(default="", max_length=500)
    exit_strategy: str = Field(default="", max_length=1000)


class ProvenanceMismatch(Exception):
    """The copy employees would use is not the artifact that was scanned."""


async def hold_intake(request_id: UUID, row: dict, user: dict, messages: list[str], kind: str = "intake-hold") -> None:
    """A request whose evidence does not hold up goes back to hold with the reasons, never forward."""
    note = f"보류: {' / '.join(messages)[:400]}"
    await review.transition(
        """UPDATE mcp_intake_requests SET status='HOLD', review_note=%s, updated_at=now()
           WHERE id=%s AND status IN ('VALIDATED', 'REMOTE_REVIEWED') RETURNING id""", (note, request_id),
        kind=kind, outcome="held", target_kind="intake", target_id=request_id, actor=user["principal"],
        applicant=row["submitted_by"], reason=note, scope={"was": row["status"]})


async def risk_tier_gate(request_id: UUID, row: dict, user: dict, reason: str) -> dict:
    """The approval method the request's tier calls for. A request without complete input is held; the
    first of two required approvers is recorded and answered with `pending`; anything else is approvable."""
    assessed = risk_tier.assess(row.get("risk_input"))
    if assessed["status"] != "ok":
        await hold_intake(request_id, row, user, assessed["messages"])
        raise HTTPException(409, f"승인할 수 없습니다: {' / '.join(assessed['messages'])}")
    others: list[str] = []
    for event in await db.fetch_all(
            """SELECT DISTINCT actor FROM approval_events
                WHERE kind='intake-cosign' AND target_kind='intake' AND target_id=%s AND scope->>'input_sha256'=%s""",
            (str(request_id), assessed["input_sha256"])):
        earlier = event["actor"]
        if not await review.same_person(earlier, user["principal"]) and not [
                seen for seen in others if await review.same_person(earlier, seen)]:
            others.append(earlier)
    approvers = 1 + len(others)
    solo_mode, solo = review.solo_mode_enabled(), review.solo_operator(user)
    # root in single-operator mode carries out the approval alone (forced); the record keeps solo_operator.
    verdict, message = risk_tier.decide(assessed["tier"], max(approvers, risk_tier.APPROVAL[assessed["tier"]]["approvers"])
                                        if solo else approvers, reason)
    if verdict == "refuse":
        raise HTTPException(409, f"승인할 수 없습니다: {message}")
    if verdict == "cosign":
        done = await db.fetch_one(
            """SELECT 1 AS found FROM approval_events WHERE kind='intake-cosign' AND target_kind='intake' AND target_id=%s
                  AND actor=%s AND scope->>'input_sha256'=%s""", (str(request_id), user["principal"], assessed["input_sha256"]))
        if not done:
            await review.record_event("intake-cosign", "recorded", "intake", request_id, user["principal"],
                                      applicant=row["submitted_by"], reason=(reason or "").strip() or None,
                                      scope={"tier": assessed["tier"], "input_sha256": assessed["input_sha256"],
                                             "approvers": 1 + len(others), "solo_mode": solo_mode, "solo_operator": solo})
        return {"pending": True, "message": message}
    return {"pending": False, "record": {
        "tier": assessed["tier"], "score": assessed["score"], "floors": assessed["floors"],
        "input_sha256": assessed["input_sha256"], "version": assessed["version"],
        "approvers": [user["principal"], *others], "written_reason": len((reason or "").strip()) >= risk_tier.MIN_REASON,
        "solo_mode": solo_mode, "solo_operator": solo}}


@app.post("/api/mcp-requests/{request_id}/approve")
async def approve_mcp_request(request_id: UUID, approval: IntakeApproval | None = None,
                              authorization: str | None = Header(default=None)):
    """검증을 통과한 요청만 Registry 등록 대상이 된다.

    승인이 곧 연결은 아니다. 승인은 "이 저장소를 Registry에 올려도 된다"까지이고,
    실제 활성화는 endpoint와 catalog 해시를 고정하는 별도 단계다. 승인 버튼 하나로
    외부 저장소가 실행 경로에 들어오면 도입 심사가 형식이 된다.
    """
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "도입 승인은 관리자만 할 수 있습니다.")
    await review.lapse_expired_acceptances()
    if await db.fetch_one("SELECT 1 FROM mcp_intake_requests WHERE id=%s AND revision_server_id IS NOT NULL", (request_id,)):
        raise HTTPException(409, "판 갱신 검사입니다. 서버 상세 › 판에서 채택하거나 거부하세요.")
    remote = await db.fetch_one(
        """SELECT r.*, p.user_id AS submitter_user_id FROM mcp_intake_requests r
           LEFT JOIN principals p ON p.token = r.submitted_by WHERE r.id=%s""", (request_id,))
    if remote:
        try:
            await review.require_independent("intake-approve", "intake", request_id, user["principal"], remote["submitted_by"],
                                             {"name": remote["display_name"]}, actor_user=user.get("user_id"),
                                             applicant_user=remote.get("submitter_user_id"))
        except review.NotIndependent as exc:
            raise HTTPException(403, str(exc)) from exc
    approval_values = approval if approval is not None else IntakeApproval()
    assurance = {key: (getattr(approval_values, key, "") or "").strip() for key in supplier_assurance.REQUIRED_FIELDS}
    assurance.update({key: value for key in supplier_assurance.OPTIONAL_FIELDS
                      if (value := getattr(approval_values, key)) is not None})
    assurance_errors = supplier_assurance.validate(assurance, required=False)
    if assurance_errors:
        if remote:
            await hold_intake(request_id, remote, user, assurance_errors)
        raise HTTPException(409, f"승인할 수 없습니다: {' / '.join(assurance_errors)}")
    risk_record = None
    if remote and remote["status"] in {"VALIDATED", "REMOTE_REVIEWED"}:
        gated = await risk_tier_gate(request_id, remote, user, approval_values.risk_acceptance)
        if gated["pending"]:
            return {"request": {"id": remote["id"], "status": remote["status"]}, "pending": True, "message": gated["message"]}
        risk_record = gated["record"]
    if remote:
        remote = {**remote, "supplier_assurance": assurance}
    if remote and remote.get("intake_kind") == "remote-endpoint":
        reviewed = (remote.get("evidence") or {}).get("remote_contract") or {}
        if remote["status"] != "REMOTE_REVIEWED" or not reviewed.get("reviewed_by"):
            raise HTTPException(409, "실제 도구 계약과 접근 범위를 검토한 뒤 승인하세요.")
        risk = approval.risk_acceptance.strip() if approval else ""
        if not manual_terms_verified(remote.get("exit_terms") or {}) and len(risk) < 10:
            raise HTTPException(409, "제공자 종료 조건 증거 또는 10자 이상의 위험 수용 사유가 필요합니다.")
        if datetime.fromisoformat(reviewed["valid_until"]) <= datetime.now(UTC):
            raise HTTPException(409, "검토한 사용 기한이 지났습니다. 다시 검토하세요.")
        gate = await review.intake_gate(remote)
        if gate["blockers"]:
            await hold_intake(request_id, remote, user, [item["message"] for item in gate["blockers"]])
            blocked_by = " / ".join(item["message"] for item in gate["blockers"])
            raise HTTPException(409, f"출처 정보를 확인하지 못해 보류했습니다: {blocked_by}")
        found = await gateway_proxy("/api/registry/discover", authorization, "POST",
                                    {"endpoint": remote["endpoint_url"]}, timeout=45)
        if (found["catalog_hash"] != reviewed["registration"]["catalog_hash"]
                or found["version"] != reviewed["version"]
                or found["server_name"] != reviewed["advertised_name"]
                or found["protocol_version"] != reviewed["protocol_version"]):
            raise HTTPException(409, "검토 후 공급자 계약이 바뀌었습니다. 다시 검토하세요.")
        evidence = {**remote["evidence"], "supplier_assurance": assurance, "risk_assessment": risk_record,
                    "supplier_assurance_unconfirmed": supplier_assurance.unconfirmed(assurance), "remote_approval": {
            "actor": user["principal"], "at": datetime.now(UTC).isoformat(),
            "review_digest": canonical_hash(reviewed), "risk_acceptance": risk,
            "code_scan_performed": False}}
        row = await review.transition("""UPDATE mcp_intake_requests SET status='APPROVED', evidence=%s,
                reviewed_by=%s, reviewed_at=now(), updated_at=now()
                WHERE id=%s AND status='REMOTE_REVIEWED' AND evidence=%s
                RETURNING id,status,reviewed_by,reviewed_at""",
                (Jsonb(evidence), user["principal"], request_id, Jsonb(remote["evidence"])),
                kind="intake-approve", outcome="approved", target_kind="intake", target_id=request_id,
                actor=user["principal"], applicant=remote["submitted_by"], reason=risk or reviewed.get("review_note"),
                scope={"risk_tier": risk_record["tier"], "approvers": risk_record["approvers"],
                       "solo_mode": bool(risk_record.get("solo_mode")), "solo_operator": bool(risk_record.get("solo_operator")),
                       "supplier_assurance_unconfirmed": supplier_assurance.unconfirmed(assurance),
                       "endpoint": remote["endpoint_url"], "tools": reviewed["registration"]["tools"],
                       "residency": reviewed["registration"].get("residency") or {},
                       "data_class": reviewed["registration"]["data_class"], "valid_until": reviewed["valid_until"],
                       "allowed_principals": reviewed["allowed_principals"], "contract_sha256": reviewed["registration"]["catalog_hash"]})
        if not row:
            raise HTTPException(409, "요청 상태가 변경되어 승인하지 않았습니다.")
        return {"request": row, "message": "승인했습니다."}
    pending = remote
    terms = (pending or {}).get("exit_terms") or {}
    conclusion = ((pending or {}).get("evidence") or {}).get("exit_terms_conclusion") or {}
    risk = (approval.risk_acceptance.strip() if approval else "")
    if pending and pending["requested_transport"] != "stdio" and not (
        manual_terms_verified(terms) or conclusion.get("grade") == "T1" or len(risk) >= 10
    ):
        # The platform concludes; below T1 the admin either records provider evidence or
        # accepts the risk in writing - the same rule that closes a T3 termination case.
        raise HTTPException(409, f"종료 조건 결론이 {conclusion.get('grade') or '아직 없음'}입니다. 위험을 수용하는 사유를 "
                                 "10자 이상 적거나, 제공자 증거 문서로 확인한 기록을 남겨야 승인할 수 있습니다.")
    if not pending or pending["status"] != "VALIDATED" or not pending["commit_sha"]:
        raise HTTPException(409, "격리 검증을 통과한 요청만 승인할 수 있습니다.")
    if risk and pending["requested_transport"] != "stdio" and not manual_terms_verified(terms):
        terms = {**terms, "risk_acceptance": risk, "risk_accepted_by": user["principal"],
                 "risk_accepted_at": datetime.now(UTC).isoformat(), "conclusion_grade": conclusion.get("grade")}
    # The record states where the code came from, what it hashed to, and whether the scan is whole and recent. A licence
    # the scanner could not read may be attested by the approver; it is recorded as theirs.
    record = dict(pending.get("provenance") or {})
    declared = approval.license.strip() if approval else ""
    if declared and record and not (record.get("license") or {}).get("spdx"):
        record["license"] = {"spdx": declared, "source": "operator", "by": user["principal"]}
    try:
        keys = (artifact_provenance.trust_keys(os.getenv("MCP_PROVENANCE_TRUST_KEYS_FILE", ""))
                if (record.get("verification") or {}).get("attestation") else {})
        proof = artifact_provenance.verify_source_attestation(
            record, str((record.get("artifact") or {}).get("sha256") or ""), keys)
    except (OSError, ValueError, TypeError):
        proof = {"status": artifact_provenance.UNAVAILABLE, "reason": "신뢰 키 설정을 읽을 수 없습니다."}
    if reason := artifact_provenance.blocking_reason(proof):
        await hold_intake(request_id, {**pending, "provenance": record}, user, [reason], kind="provenance-mismatch")
        raise HTTPException(409, f"출처 증명 검증에서 보류했습니다: {reason}")
    record["verification"] = {**(record.get("verification") or {}), "provenance_status": proof["status"],
                              "provenance_reason": proof["reason"], "provenance_keyid": proof.get("keyid")}
    pending = {**pending, "provenance": record, "supplier_assurance": assurance}
    gate = await review.intake_gate(pending)
    if gate["blockers"]:
        await hold_intake(request_id, pending, user, [item["message"] for item in gate["blockers"]])
        blocked_by = " / ".join(item["message"] for item in gate["blockers"])
        raise HTTPException(409, f"승인할 수 없어 보류했습니다: {blocked_by}")
    try:
        internal_repo_url, checked = await publish_internal_repo(pending)
    except ProvenanceMismatch as exc:
        await hold_intake(request_id, pending, user, [str(exc)], kind="provenance-mismatch")
        raise HTTPException(409, f"배포 파일이 검증한 것과 달라 보류했습니다: {exc}") from exc
    record["verification"] = {**(record.get("verification") or {}), **checked,
                              "by": user["principal"], "at": datetime.now(UTC).isoformat(timespec="seconds")}
    critical = gate["critical"] or {}
    evidence = {**(pending.get("evidence") or {}), "supplier_assurance": assurance, "risk_assessment": risk_record,
                "supplier_assurance_unconfirmed": supplier_assurance.unconfirmed(assurance)}
    row = await review.transition(
        """UPDATE mcp_intake_requests
           SET status='APPROVED', internal_repo_url=%s, evidence=%s, reviewed_by=%s, reviewed_at=now(), updated_at=now(),
               exit_terms=%s, provenance=%s
           WHERE id=%s AND status='VALIDATED'
           RETURNING id, status, internal_repo_url, reviewed_by, reviewed_at, source_ref, exit_terms""",
        (internal_repo_url, Jsonb(evidence), user["principal"], Jsonb(terms), Jsonb(record), request_id),
        kind="intake-approve", outcome="approved", target_kind="intake", target_id=request_id,
        actor=user["principal"], applicant=pending["submitted_by"], reason=risk or None,
        scope={"risk_tier": risk_record["tier"], "approvers": risk_record["approvers"],
                       "solo_mode": bool(risk_record.get("solo_mode")), "solo_operator": bool(risk_record.get("solo_operator")),
               "supplier_assurance_unconfirmed": supplier_assurance.unconfirmed(assurance),
               "source": pending["repository_url"], "commit": pending["commit_sha"],
               "license": (record.get("license") or {}).get("spdx"),
               "artifact_sha256": (record.get("artifact") or {}).get("sha256"), "verified_sha256": checked["sha256"],
               "critical_accepted": critical.get("count", 0) if critical.get("covered") else 0,
               "vuln_db_updated_at": gate["vuln_db"] and gate["vuln_db"]["updated_at"]})
    if not row:
        raise HTTPException(409, "격리 검증을 통과한 요청만 승인할 수 있습니다.")
    return {"request": row, "message": "승인하고 사내 저장소에 게시했습니다."}


class RiskAcceptance(StrictModel):
    reason: str = Field(min_length=10, max_length=1000)
    days: int = Field(ge=1, le=review.RISK_ACCEPTANCE_MAX_DAYS)


@app.post("/api/mcp-requests/{request_id}/accept-risk")
async def accept_intake_risk(request_id: UUID, request: RiskAcceptance, authorization: str | None = Header(default=None)):
    """치명적 발견을 기한을 두고 수용한다. 기한이 지나면 요청은 다시 보류된다."""
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "위험 수용은 관리자만 기록할 수 있습니다.")
    try:
        accepted = await review.accept_risk(request_id, user["principal"], request.reason, request.days)
    except review.NotIndependent as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"acceptance": accepted, "message": f"{accepted['expires_at'].date()}까지 위험 수용을 기록했습니다."}


class IntakeRegistration(ResidencyFields):
    server_id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,30}$")
    endpoint: str = Field(min_length=8, max_length=500)
    catalog_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    tools: dict[str, Literal["r", "w", "x"]] = Field(min_length=1, max_length=300)
    data_class: Literal["public", "nonimportant", "important"]
    valid_days: int = Field(ge=1, le=365)
    poisoning_ack: bool = False
    tool_reviews: dict[str, ToolReview] = Field(min_length=1, max_length=300)
    # Signed manifest for a run on employees' PCs. Excluded from model_dump so a reviewed
    # remote registration still compares equal to what was approved.
    local: dict | None = Field(default=None, exclude=True)


class RemoteContractReview(IntakeRegistration):
    allowed_principals: list[str] = Field(min_length=1, max_length=100)
    review_note: str = Field(min_length=10, max_length=1000)
    parameter_constraints: dict[str, dict] = Field(default_factory=dict, max_length=300)


@app.post("/api/mcp-requests/{request_id}/review-contract")
async def review_remote_contract(request_id: UUID, proposal: RemoteContractReview,
                                 authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "도구 계약 검토는 관리자만 할 수 있습니다.")
    row = await db.fetch_one(
        """SELECT r.*, p.user_id AS submitter_user_id FROM mcp_intake_requests r
           LEFT JOIN principals p ON p.token = r.submitted_by WHERE r.id=%s""", (request_id,))
    if not row or row["intake_kind"] != "remote-endpoint" or row["status"] not in {"HOLD", "REMOTE_REVIEWED"}:
        raise HTTPException(409, "승인 전 원격 신청만 계약을 검토할 수 있습니다.")
    try:
        await review.require_independent("contract-review", "intake", request_id, user["principal"], row["submitted_by"],
                                         {"endpoint": row["endpoint_url"]}, actor_user=user.get("user_id"),
                                         applicant_user=row.get("submitter_user_id"))
    except review.NotIndependent as exc:
        raise HTTPException(403, str(exc)) from exc
    if proposal.endpoint != row["endpoint_url"]:
        raise HTTPException(409, "신청한 엔드포인트와 검토 대상이 다릅니다.")
    # The Console asks for login ids; the ledger and the Gateway work in principal tokens.
    principals = await db.fetch_all(
        "SELECT token, user_id FROM principals WHERE status='active' AND (token=ANY(%s::text[]) OR user_id=ANY(%s::text[]))",
        (proposal.allowed_principals, proposal.allowed_principals))
    named = {p["token"] for p in principals} | {p["user_id"] for p in principals} | {ALL_PRINCIPALS}
    missing = sorted(set(proposal.allowed_principals) - named)
    if missing:
        raise HTTPException(422, f"활성 계정이 아닌 사용자: {', '.join(missing)}")
    everyone = ALL_PRINCIPALS in proposal.allowed_principals
    proposal = proposal.model_copy(update={"allowed_principals": [ALL_PRINCIPALS] if everyone
                                           else sorted({p["token"] for p in principals})})
    found = await gateway_proxy("/api/registry/discover", authorization, "POST",
                                {"endpoint": proposal.endpoint}, timeout=45)
    advertised = {tool["name"]: tool for tool in found["tools"]}
    if proposal.catalog_hash != found["catalog_hash"] or not set(proposal.tools) <= set(advertised):
        raise HTTPException(409, "실제 공급자 계약과 검토 내용이 다릅니다.")
    if any(advertised[name]["warnings"] for name in proposal.tools) and not proposal.poisoning_ack:
        raise HTTPException(409, "선택한 도구의 설명 경고를 읽고 검토 확인을 남기세요.")
    from jsonschema import Draft202012Validator, SchemaError
    if not proposal.parameter_constraints:
        # Left blank, the scope comes from the advertised contract and the reviewed destinations.
        proposal = proposal.model_copy(update={"parameter_constraints": review.derived_constraints(
            advertised, {name: item.model_dump() for name, item in proposal.tool_reviews.items()})})
    if set(proposal.parameter_constraints) != set(proposal.tools):
        raise HTTPException(422, "선택한 모든 도구의 인자 범위를 JSON Schema로 검토하세요.")
    try:
        for constraint in proposal.parameter_constraints.values():
            Draft202012Validator.check_schema(constraint)
            if constraint.get("type") != "object" or constraint.get("additionalProperties") is not False:
                raise ValueError("명시적 object 형식과 additionalProperties=false가 필요합니다")
    except (SchemaError, ValueError) as exc:
        raise HTTPException(422, "인자 범위 검토 형식이 올바르지 않습니다.") from exc
    from datetime import timedelta
    contract = {"registration": proposal.model_dump(exclude={"allowed_principals", "review_note", "parameter_constraints"}),
                "parameter_constraints": proposal.parameter_constraints,
                "allowed_principals": sorted(set(proposal.allowed_principals)), "review_note": proposal.review_note,
                "reviewed_by": user["principal"], "reviewed_at": datetime.now(UTC).isoformat(),
                "valid_until": (datetime.now(UTC) + timedelta(days=proposal.valid_days)).isoformat(),
                "advertised_name": found["server_name"], "version": found["version"],
                "protocol_version": found["protocol_version"],
                "tools": {name: advertised[name] for name in proposal.tools}, "code_scan_performed": False}
    evidence = {**row["evidence"], "remote_contract": contract}
    # A hosted service has no artifact to hash: the record says so and names the endpoint.
    source = {"kind": "provider-hosted", "source_url": row["endpoint_url"], "version": found["version"], "version_immutable": False,
              "license": {"spdx": None, "applicable": False},
              "artifact": {"applicable": False, "reason": provenance.NOT_APPLICABLE, "endpoint": row["endpoint_url"]},
              "contract_sha256": found["catalog_hash"], "recorded_at": datetime.now(UTC).isoformat(timespec="seconds")}
    changed = await review.transition("""UPDATE mcp_intake_requests SET status='REMOTE_REVIEWED', evidence=%s, provenance=%s,
              updated_at=now() WHERE id=%s AND status IN ('HOLD','REMOTE_REVIEWED') AND evidence=%s
              RETURNING id,status,evidence""",
              (Jsonb(evidence), Jsonb(source), request_id, Jsonb(row["evidence"])),
              kind="contract-review", outcome="recorded", target_kind="intake", target_id=request_id,
              actor=user["principal"], applicant=row["submitted_by"], reason=proposal.review_note,
              scope={"endpoint": row["endpoint_url"], "tools": proposal.tools, "data_class": proposal.data_class,
                      "residency": proposal.residency,
                     "valid_until": contract["valid_until"], "allowed_principals": contract["allowed_principals"],
                     "tool_reviews": {name: {"asset": item.asset, "destinations": item.destinations}
                                      for name, item in proposal.tool_reviews.items()}})
    if not changed:
        raise HTTPException(409, "검토 도중 요청 상태가 변경되었습니다.")
    return {"request": changed, "message": "검토를 기록했습니다."}


@app.post("/api/mcp-requests/{request_id}/register")
async def register_mcp_request(request_id: UUID, request: IntakeRegistration,
                               authorization: str | None = Header(default=None)):
    """승인한 신청을 Gateway에 등록한다.

    승인은 "이 코드를 들여도 된다", 등록은 "이 엔드포인트의 이 도구를 이 등급·이 기한으로 쓴다"는
    결정이다. 신청의 저장소·검증 커밋·목적·종료 조건을 그대로 실어, 등록 뒤의 A.I.G 감사와 종료
    판정이 도입 때와 같은 근거를 쓴다.
    """
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "Gateway 등록은 관리자만 할 수 있습니다.")
    row = await db.fetch_one(
        """SELECT r.*, p.department FROM mcp_intake_requests r
           LEFT JOIN principals p ON p.token = r.submitted_by WHERE r.id=%s""", (request_id,))
    if not row or row["status"] != "APPROVED":
        raise HTTPException(409, "승인된 도입 신청만 Gateway에 등록할 수 있습니다.")
    if row["intake_kind"] == "remote-endpoint":
        reviewed = (row.get("evidence") or {}).get("remote_contract") or {}
        if reviewed.get("registration") != request.model_dump():
            raise HTTPException(409, "승인된 endpoint·도구·등급·기한과 다릅니다. 새 도입 신청이 필요합니다.")
    body = {**request.model_dump(), "display_name": row["display_name"],
            "source_url": row["endpoint_url"] if row["intake_kind"] == "remote-endpoint" else row["repository_url"],
            "commit_sha": row["commit_sha"] or "",
            "supplier": urlsplit(row["endpoint_url"] or row["repository_url"]).hostname or "",
            "purpose": row["purpose"], "owner_department": row.get("department") or "",
            "intake_id": str(row["id"]), "exit_terms": exit_term_flags(row),
            "supplier_assurance": (row.get("evidence") or {}).get("supplier_assurance") or {}}
    if request.local is not None:
        body["local"] = request.local
    result = await gateway_proxy("/api/registry/servers", authorization, "POST", body, timeout=120)
    await db.execute("UPDATE mcp_intake_requests SET registered_server_id=%s, updated_at=now() WHERE id=%s",
                     (request.server_id, request_id))
    return {**result, "message": f"게이트웨이에 등록했습니다 · /mcp/{request.server_id}/ · {result['valid_until'][:10]}까지"}


async def caller(authorization: str | None = Header(default=None)) -> dict:
    return await current_identity(authorization)


async def admin_caller(user: dict = Depends(caller)) -> dict:
    if "admin" not in user["roles"]:
        raise HTTPException(403, "관리자만 승인할 수 있습니다.")
    return user


MCP_SOURCE_MAX_BYTES = 128 << 20
MCP_SOURCE_DOWNLOAD_SLOTS = asyncio.Semaphore(2)


async def approved_mcp_rows(user: dict, server_id: str | None = None) -> list[dict]:
    if user.get("endpoint_id") and not await db.fetch_one(
            """SELECT 1 FROM endpoint_agents a JOIN principals p ON p.token=a.owner_token
               WHERE a.endpoint_id=%s AND a.owner_token=%s AND a.status='active'
                 AND a.managed_state='active' AND p.status='active'""", (user["endpoint_id"], user["principal"])):
        raise HTTPException(403, "장치·계정 확인 필요")
    rows = await db.fetch_all(
        """SELECT r.id AS intake_id, r.status AS intake_status, r.display_name, r.purpose, r.repository_url,
                  r.endpoint_url, r.intake_kind, r.commit_sha, r.internal_repo_url,
                  s.id AS server_id, s.status AS server_status, s.lifecycle, s.source_ref
             FROM mcp_intake_requests r JOIN mcp_servers s ON s.id=r.registered_server_id
            WHERE (%s::text IS NULL OR s.id=%s)
              AND NOT EXISTS (SELECT 1 FROM ops_suspensions x WHERE x.server_id=s.id AND x.resumed_at IS NULL)
            ORDER BY s.id""", (server_id, server_id))
    approved = []
    denied = set() if "admin" in user["roles"] else await org_units.denied_servers(user["principal"])
    for row in rows:
        spec = registry.server(row["server_id"])
        if (not spec or row["intake_status"] != "APPROVED"
                or row["server_status"] != "READY" or row["lifecycle"] != "OPERATING"
                or str(spec.get("intake_id")) != str(row["intake_id"])
                or registry.source_ref(spec) != row["source_ref"]):
            continue
        # One judgement determines who may use a server ("*" = every active employee), less the stops in force;
        # the database decides (a unit move or stop counts before the registry is rewritten).
        if "admin" not in user["roles"] and (not registry.usable(row["server_id"], user["principal"])
                                             or row["server_id"] in denied):
            continue
        try:
            until = datetime.fromisoformat(spec.get("valid_until") or "")
            if until.tzinfo is None or until <= datetime.now(UTC):
                continue
        except (TypeError, ValueError):
            continue
        remote = row["intake_kind"] == "remote-endpoint"
        commit = row["commit_sha"] or ""
        if not remote and (not re.fullmatch(r"[0-9a-f]{40}", commit) or spec.get("version") != commit):
            continue
        visible = registry.reviewed_tools(row["server_id"])
        approved_tools = [{"name": name, "action": action if action in {"r", "w", "x"} else None,
                           "purpose": ((spec.get("tool_reviews") or {}).get(name) or {}).get("purpose", ""),
                           "scope_reviewed": bool((spec.get("tool_reviews") or {}).get(name)),
                           "consent": bool(((spec.get("tool_reviews") or {}).get(name) or {}).get("consent"))}
                          for name, action in (spec.get("tools") or {}).items() if name in visible]
        approved.append({**row, "valid_until": until.isoformat(), "tools": approved_tools,
                         "execution": "remote" if remote else "pc" if spec.get("local") else
                                      "reapproval"})
    # A source grant has its own audience and expiry even before a machine can run it.
    # Never fall back to it for a registered MCP whose execution approval was withdrawn.
    sources = await db.fetch_all(
        """SELECT r.id AS intake_id, r.display_name, r.purpose, r.repository_url, r.endpoint_url,
                  r.intake_kind, r.commit_sha, r.internal_repo_url, r.repository_path, r.evidence->'source_approval' AS grant
             FROM mcp_intake_requests r
             JOIN principals p ON p.token=%s AND p.status='active'
            WHERE r.intake_kind='repository' AND r.status='APPROVED'
              AND r.registered_server_id IS NULL AND r.internal_repo_url IS NOT NULL
              AND r.evidence->'source_approval'->>'commit_sha'=r.commit_sha
              AND r.provenance->'verification'->>'match'='true'
              AND r.provenance->'verification'->>'sha256'=r.evidence->'source_approval'->>'artifact_sha256'
              AND ((%s AND p.role='admin')
                   OR CASE WHEN jsonb_array_length(COALESCE(r.evidence->'audience_org_ids','[]'::jsonb)) > 0
                           THEN r.evidence->'audience_org_ids' ? p.org_unit_id::text
                           WHEN r.evidence ? 'audience_principals'
                           THEN r.evidence->'audience_principals' ? p.token OR r.evidence->'audience_principals' ? '*'
                           ELSE r.submitted_by=p.token END)
              AND (NOT ((r.evidence->'source_approval') ? 'risk_acceptance_id') OR EXISTS (
                    SELECT 1 FROM accepted_risks a WHERE a.intake_id=r.id AND a.commit_sha=r.commit_sha
                      AND a.id::text=r.evidence->'source_approval'->>'risk_acceptance_id'
                      AND a.revoked_at IS NULL AND a.expires_at>now()))
            ORDER BY r.display_name, r.id""", (user["principal"], "admin" in user["roles"]))
    for row in sources:
        sid = intake_proposal.server_id({**row, "id": row["intake_id"]})
        if server_id is not None and sid != server_id or sid in denied:
            continue
        until = row["grant"].get("expires_at")
        if until and datetime.fromisoformat(until) > datetime.now(UTC):
            approved.append({**row, "server_id": sid, "valid_until": until, "tools": [], "execution": "source"})
    return approved


def approved_mcp_repo_path(row: dict) -> str:
    # Only a repository published by this service may select the internal API path.
    public = os.getenv("GITEA_PUBLIC_URL", "http://localhost:3000").rstrip("/")
    prefix = f"{public}/{GITEA_ORG}/"
    url = row.get("internal_repo_url") or ""
    name = url.removeprefix(prefix) if url.startswith(prefix) else ""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        raise HTTPException(409, "승인된 소스 저장소를 확인할 수 없습니다.")
    return f"/api/v1/repos/{quote(GITEA_ORG, safe='')}/{quote(name, safe='')}"


@app.get("/api/approved-mcp")
async def list_approved_mcp(user: dict = Depends(caller)):
    servers = []
    for row in await approved_mcp_rows(user):
        source_available = False
        if row["intake_kind"] == "repository":
            try:
                approved_mcp_repo_path(row)
                source_available = True
            except HTTPException:
                pass
        servers.append({key: row[key] for key in ("server_id", "intake_id", "display_name", "commit_sha", "valid_until", "execution")}
                       | {"source_url": row["endpoint_url"] if row["intake_kind"] == "remote-endpoint" else row["repository_url"],
                          "connection_url": None if row["execution"] == "source" else f"/mcp/{row['server_id']}/",
                          "source_available": source_available,
                          "purpose": row.get("purpose") or "", "tools": row["tools"]})
    # Stopped servers the person would otherwise use, so the list says why one is missing. Only servers whose
    # audience includes them; a stop never reveals a server approved for someone else.
    stopped = [] if "admin" in user["roles"] else [
        {"server_id": r["server_id"], "display_name": r["display_name"] or r["server_id"], "stop": r["stop"]}
        for r in await org_units.stopped_for(user["principal"])
        if registry.permits(registry.allowed_principals(r["server_id"]), user["principal"])
        or (registry.server(r["server_id"]) or {}).get("allowed_org_ids")]
    return {"servers": servers, "stopped": stopped}


async def receive_mcp_source(spool, path: str) -> tuple[str, int]:
    digest, total = hashlib.sha256(), 0
    async with gitea_admin_client() as client:
        async with client.stream("GET", path, headers={"Accept-Encoding": "identity"}, follow_redirects=False) as response:
            if response.status_code != 200:
                raise HTTPException(502, "승인된 소스를 받지 못했습니다.")
            length = response.headers.get("content-length")
            if length is not None:
                if not length.isdecimal():
                    raise HTTPException(502, "소스 크기를 확인할 수 없습니다.")
                if int(length) > MCP_SOURCE_MAX_BYTES:
                    raise HTTPException(413, "소스 크기 상한을 넘었습니다.")
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise HTTPException(502, "소스 전송 형식을 확인할 수 없습니다.")
            async for block in response.aiter_raw(chunk_size=64 << 10):
                total += len(block)
                if total > MCP_SOURCE_MAX_BYTES:
                    raise HTTPException(413, "소스 크기 상한을 넘었습니다.")
                digest.update(block)
                await asyncio.to_thread(spool.write, block)
            if total == 0 or (length is not None and int(length) != total):
                raise HTTPException(502, "소스 전송이 완료되지 않았습니다.")
    spool.seek(0)
    return digest.hexdigest(), total


@app.get("/api/approved-mcp/{server_id}/source")
async def download_approved_mcp_source(server_id: str, commit: str, user: dict = Depends(caller)):
    if not review.SERVER.fullmatch(server_id) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise HTTPException(409, "서버 식별자나 커밋을 확인할 수 없습니다.")
    rows = await approved_mcp_rows(user, server_id)
    if not rows:
        raise HTTPException(403, "승인된 MCP만 받을 수 있습니다.")
    row = rows[0]
    if row["intake_kind"] != "repository" or commit != row["commit_sha"]:
        raise HTTPException(409, "승인된 소스 커밋과 다릅니다.")
    path = f"{approved_mcp_repo_path(row)}/archive/{commit}.zip"
    spool = tempfile.SpooledTemporaryFile(max_size=4 << 20)
    try:
        async with MCP_SOURCE_DOWNLOAD_SLOTS:
            digest, size = await asyncio.wait_for(receive_mcp_source(spool, path), timeout=120)
        # Recheck after I/O: withdrawal, expiry or a replacement registration invalidates the buffered copy.
        current = await approved_mcp_rows(user, server_id)
        if not current or current[0] != row:
            raise HTTPException(409, "소스를 받는 동안 승인이 변경되었습니다.")
        await review.record_event("mcp-source-download", "recorded", "server", server_id, user["principal"],
                                  scope={"intake_id": str(row["intake_id"]), "commit": commit,
                                         "sha256": digest, "bytes": size,
                                         **({"endpoint_id": user["endpoint_id"]} if user.get("endpoint_id") else {})})
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        spool.close()
        raise HTTPException(502, "승인된 소스에 연결하지 못했습니다.") from exc
    except BaseException:
        spool.close()
        raise

    async def chunks():
        try:
            while block := await asyncio.to_thread(spool.read, 64 << 10):
                yield block
        finally:
            spool.close()

    return StreamingResponse(chunks(), media_type="application/zip", background=BackgroundTask(spool.close),
                             headers={"Content-Disposition": f'attachment; filename="{server_id}-{commit[:12]}.zip"',
                                      "Content-Length": str(size), "X-Content-SHA256": digest,
                                      "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


async def endpoint_source_caller(x_endpoint_key: str | None = Header(default=None)) -> dict:
    from .endpoint_plane import authenticate_device
    try:
        device = await authenticate_device(x_endpoint_key, "enforcement")
    except PermissionError as exc:
        raise HTTPException(401, "장치 자격 확인 필요") from exc
    if device.get("managed_state") != "active":
        raise HTTPException(403, "장치 활성화 필요")
    owner = await db.fetch_one("SELECT token FROM principals WHERE token=%s AND status='active'",
                               (device["owner_token"],))
    if not owner:
        raise HTTPException(403, "계정 확인 필요")
    # Administrators' devices use the same employee audience boundary as every other device.
    return {"principal": owner["token"], "roles": ["employee"], "endpoint_id": device["endpoint_id"]}


@app.get("/internal/endpoint/approved-mcp")
async def endpoint_approved_mcp(user: dict = Depends(endpoint_source_caller)):
    return await list_approved_mcp(user)


@app.get("/internal/endpoint/approved-mcp/{server_id}/source")
async def endpoint_approved_source(server_id: str, commit: str, user: dict = Depends(endpoint_source_caller)):
    return await download_approved_mcp_source(server_id, commit, user)


class IntakeDiscovery(StrictModel):
    endpoint: str = Field(min_length=8, max_length=500)


@app.post("/api/mcp-requests/discover")
async def discover_intake(request: IntakeDiscovery, user: dict = Depends(caller),
                          authorization: str | None = Header(default=None)):
    return await gateway_proxy("/api/registry/intake-discover", authorization, "POST", request.model_dump(), timeout=45)


class ApprovalPreview(StrictModel):
    pass


def approval_blocks(names: list[str], available) -> list[str]:
    blocked = set(names)
    if blocked and not blocked.issubset(available):
        raise HTTPException(422, "차단 도구가 승인 범위에 없습니다. 도구 목록을 확인하세요.")
    return sorted(blocked)


class OneClickApproval(StrictModel):
    blocked_tools: list[str] = Field(default_factory=list, max_length=300)
    proposal_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    tools: list[str] = Field(default_factory=list, min_length=1, max_length=300)
    valid_days: int = Field(default=90, ge=1, le=365)
    critical_reason: str = Field(default="", max_length=1000)
    risk_reason: str = Field(default="", max_length=1000)
    supplier_assurance: dict = Field(default_factory=dict)
    residency: dict = Field(default_factory=dict)
    # 관리자가 제안된 읽기/쓰기 분류를 낮춘 도구만. 주석이 없는 공개 MCP는 읽기 도구도 쓰기로 제안된다.
    actions: dict[str, Literal["r", "w", "x"]] = Field(default_factory=dict, max_length=300)
    # 사용 대상: 기본은 전체 직원. 신청자만 또는 지정한 직원(로그인 아이디)으로 좁힐 수 있다.
    audience: Literal["all", "requester", "selected", "departments"] = "all"
    audience_users: list[str] = Field(default_factory=list, max_length=100)
    audience_departments: list[str] = Field(default_factory=list, max_length=50)  # earlier clients: unit names
    audience_org_ids: list[UUID] = Field(default_factory=list, max_length=50)
    # 주소 인자가 있는 도구의 허용 호스트. 제안값과 다를 때만 범위에 남는다.
    destinations: dict[str, list[str]] = Field(default_factory=dict, max_length=300)


ALL_PRINCIPALS = "*"  # The wildcard represents every active employee; this service does not load the registry.


def same_scope(first: dict, second: dict) -> bool:
    """Two approvers approved the same scope. Units are compared by id (a rename between the two approvals is the
    same unit); an approval pending from before units had ids compares by the names it holds."""
    def key(scope: dict, by_ids: bool) -> dict:
        trimmed = {k: v for k, v in scope.items() if k not in ("audience_departments", "audience_org_ids")}
        if by_ids:
            trimmed["audience_org_ids"] = sorted(scope.get("audience_org_ids") or [])
        else:
            trimmed["audience_departments"] = sorted(scope.get("audience_departments") or [])
        return trimmed
    by_ids = bool(first.get("audience_org_ids")) or not first.get("audience_departments")
    return key(first, by_ids) == key(second, by_ids)


async def resolve_units(org_ids: list | None, names: list[str] | None, connection=None) -> list[dict]:
    """The organisation units an approval names (ids, or names from earlier clients); every one must be active.
    A unit without members is a valid audience: whoever joins it may use the server."""
    try:
        return await org_units.resolve([str(i) for i in org_ids or []], names, connection=connection)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


async def resolve_audience(audience: str, users: list[str], requester: str, *, connection=None,
                           departments: list[str] | None = None, org_ids: list | None = None) -> list[str]:
    """The approval's audience in principal tokens; "*" is every active employee."""
    if audience == "all":
        return [ALL_PRINCIPALS]
    if audience == "requester":
        return [requester]
    if audience == "departments":
        units = await resolve_units(org_ids, departments, connection=connection)
        return await org_units.members_of([u["id"] for u in units], connection=connection)
    wanted = sorted({u.strip() for u in users if u.strip()})
    if not wanted:
        raise HTTPException(422, "사용 대상 직원을 한 명 이상 지정하세요.")
    rows = await db.fetch_all("SELECT token, user_id FROM principals WHERE status='active' AND user_id=ANY(%s::text[])", (wanted,), connection=connection)
    missing = sorted(set(wanted) - {r["user_id"] for r in rows})
    if missing:
        raise HTTPException(422, f"활성 계정이 아닌 사용자: {', '.join(missing)}")
    return sorted(r["token"] for r in rows)


async def approval_row(request_id: UUID, user: dict, *, connection=None) -> dict:
    row = await db.fetch_one(
        """SELECT r.*, p.user_id AS submitter_user_id, p.display_name AS submitter_name FROM mcp_intake_requests r
           LEFT JOIN principals p ON p.token=r.submitted_by WHERE r.id=%s""", (request_id,), connection=connection)
    if not row or row["status"] not in {"HOLD", "VALIDATED", "REMOTE_REVIEWED", "APPROVED"}:
        raise HTTPException(409, "검증이 끝난 신청만 검토할 수 있습니다. 검사 상태를 확인하세요.")
    if row.get("revision_server_id"):
        raise HTTPException(409, "판 갱신 검사입니다. 서버 상세 › 판에서 채택하거나 거부하세요.")
    # A request whose server was deregistered or went through termination keeps its old proposal on record only.
    if (row.get("evidence") or {}).get("deregistered") or (row.get("registered_server_id") and await db.fetch_one(
            "SELECT 1 FROM mcp_servers WHERE id=%s AND lifecycle IN ('TERMINATING','RETIRED')",
            (row["registered_server_id"],), connection=connection)):
        raise HTTPException(409, "등록을 해제한 서버의 도입 승인은 다시 쓸 수 없습니다. 새 도입 신청으로 심사를 받으세요.")
    try:
        await review.require_independent("intake-one-click", "intake", request_id, user["principal"], row["submitted_by"],
                                         actor_user=user.get("user_id"), applicant_user=row.get("submitter_user_id"), connection=connection)
    except review.NotIndependent as exc:
        raise HTTPException(403, str(exc)) from exc
    return row


async def collect_proposal_provenance(row: dict, record: dict) -> tuple[dict, str | None]:
    """OCI discovery is optional; only a discovered envelope is sent through the fail-closed verifier."""
    record = dict(record or {})
    artifact = record.get("artifact") or {}
    digest = artifact.get("sha256")
    if row.get("intake_kind") == "repository" and isinstance(digest, str):
        envelope = await asyncio.to_thread(
            artifact_provenance.collect_intake_referrer,
            artifact_provenance.allowed_registry_origins(), row.get("repository_url") or "", f"sha256:{digest}")
        if envelope is not None:
            record["verification"] = {**(record.get("verification") or {}), "attestation": envelope,
                                       "attestation_source": "oci-referrer"}
    verification = record.get("verification") or {}
    if verification.get("attestation"):
        try:
            keys = artifact_provenance.trust_keys(os.getenv("MCP_PROVENANCE_TRUST_KEYS_FILE", ""))
        except (OSError, ValueError, TypeError):
            keys = None
        if keys is None:
            proof = {"status": artifact_provenance.UNAVAILABLE, "reason": "신뢰 키 설정을 읽을 수 없습니다."}
        else:
            proof = artifact_provenance.verify_source_attestation(record, str(digest or ""), keys)
    else:
        proof = artifact_provenance.verify_source_attestation(record, str(digest or ""), {})
    verification = {**verification, "provenance_status": proof["status"], "provenance_reason": proof["reason"],
                    "provenance_keyid": proof.get("keyid")}
    record["verification"] = verification
    return record, artifact_provenance.blocking_reason(proof)


class LocalRunSpec(StrictModel):
    image: str = Field(default="", max_length=300)
    source: dict | None = None
    command: list[str] = Field(default_factory=list, max_length=32)
    mounts: list[dict[str, str]] = Field(default_factory=list, max_length=8)
    env: dict[str, str] = Field(default_factory=dict, max_length=32)
    reason_kind: Literal["local_file", "local_tool", "device"]
    reason_text: str = Field(min_length=10, max_length=500)


async def pinned_image(image: str) -> str:
    """관리자는 `mcp/filesystem` 같은 이름만 넣는다. 실행·서명은 그 순간의 digest로 고정한다(Docker Hub)."""
    image = image.strip().lower()
    if "@sha256:" in image:
        return image
    name, tag = (image.rsplit(":", 1) if ":" in image.split("/")[-1] else (image, "latest"))
    repo = name.removeprefix("docker.io/")
    repo = repo if "/" in repo else "library/" + repo
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            token = (await client.get("https://auth.docker.io/token", params={
                "service": "registry.docker.io", "scope": f"repository:{repo}:pull"})).json()["token"]
            head = await client.head(f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}", headers={
                "Authorization": f"Bearer {token}",
                "Accept": ", ".join(("application/vnd.oci.image.index.v1+json",
                                     "application/vnd.docker.distribution.manifest.list.v2+json",
                                     "application/vnd.oci.image.manifest.v1+json",
                                     "application/vnd.docker.distribution.manifest.v2+json"))})
        digest = head.headers.get("docker-content-digest", "")
    except (httpx.HTTPError, KeyError, ValueError):
        digest = ""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise HTTPException(422, "이미지 digest를 확인하지 못했습니다. 이름@sha256:… 형식으로 입력하세요.")
    return f"{name}@{digest}"


async def signed_local_run(spec: dict, server_id: str, *, expires_at: str | None = None) -> dict:
    """승인 화면을 열 때마다 새 서명 세대로 서명한다. 같은 세대의 다른 매니페스트는 게이트웨이가 거부한다."""
    pem = os.getenv("LOCAL_MANIFEST_PRIVATE_KEY", "").replace("\\n", "\n").strip()
    if not pem:
        raise HTTPException(409, "로컬 실행 서명 키가 구성되지 않았습니다.")
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    previous = await db.fetch_one("SELECT signature_generation FROM local_approvals WHERE server_id=%s", (server_id,))
    manifest = {"server_id": server_id, "image": spec["image"], "command": spec["command"], "mounts": spec["mounts"],
                "env": spec["env"], "reason": {"kind": spec["reason_kind"], "text": spec["reason_text"]},
                "approval": {"generation": (previous["signature_generation"] + 1) if previous else 1,
                             "expires_at": expires_at or (datetime.now(UTC) + timedelta(days=365)).isoformat()}}
    if spec.get("source"):
        manifest["source"] = spec["source"]
    errors = local_jobs.manifest_errors(manifest, server_id)
    if errors:
        raise HTTPException(422, " / ".join(errors))
    signature = load_pem_private_key(pem.encode(), None).sign(local_jobs.canonical(manifest))
    return {"manifest": manifest, "signature": base64.b64encode(signature).decode()}


def discovery(endpoint: str, local: dict | None, request_id) -> dict:
    return {"endpoint": endpoint, "local": local, "intake_id": str(request_id)} if local else {"endpoint": endpoint}


LOCAL_DISCOVER_SECONDS = 240  # 직원 PC가 이미지를 처음 받아 도구 목록을 돌려주는 시간


def local_discover_timeout(local):
    if not local:
        return 45
    return local_jobs.SOURCE_PREPARE_SECONDS + 60 if local.get('manifest', {}).get('source') else LOCAL_DISCOVER_SECONDS



@app.post("/api/mcp-requests/{request_id}/local-run")
async def set_local_run(request_id: UUID, request: LocalRunSpec, user: dict = Depends(admin_caller)):
    """저장소형 stdio 서버를 신청자 PC의 격리 컨테이너로 실행하도록 지정한다. 서명은 승인 화면에서."""
    row = await approval_row(request_id, user)
    if row["intake_kind"] != "repository":
        raise HTTPException(409, "저장소 신청만 PC 격리 실행으로 지정할 수 있습니다.")
    spec = request.model_dump()
    if request.source is not None:
        from . import local_sources
        generated = (row.get('evidence') or {}).get('endpoint_source') or {}
        if request.source.get('runtime') == 'python':
            if not generated.get('locks'):
                raise HTTPException(409, '플랫폼별 의존성 잠금 재검증 필요')
            spec['source'] = {**request.source, 'locks': generated['locks'],
                              'lock': generated['lock'], 'lock_sha256': generated['lock_sha256']}
        candidate = {**row, 'evidence':{**(row.get('evidence') or {}), 'local_run':spec}}
        try:
            local_sources.source_for(candidate)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
    else:
        spec.pop('source', None)
        spec['image'] = await pinned_image(request.image)
    errors = local_jobs.manifest_errors({"server_id": "x", "image": spec["image"], "command": spec["command"],
                                         **({"source":spec["source"]} if spec.get("source") else {}),
                                         "mounts": spec["mounts"], "env": spec["env"],
                                         "reason": {"kind": spec["reason_kind"], "text": spec["reason_text"]}}, "x")
    mirrors = [m.strip() for m in os.getenv("LOCAL_IMAGE_MIRRORS", "").split(",") if m.strip()]
    if not spec.get("source") and not local_jobs.mirror_image(spec["image"], mirrors):
        errors.append(f"허용한 이미지 저장소가 아닙니다: {', '.join(mirrors) or '—'}")
    if errors:
        raise HTTPException(422, " / ".join(errors))
    if spec.get('source'):
        try:
            internal_url, _ = await publish_internal_repo(row)
        except ProvenanceMismatch as exc:
            raise HTTPException(409, '검증 소스와 내부 사본이 다릅니다') from exc
        await db.execute('UPDATE mcp_intake_requests SET internal_repo_url=%s WHERE id=%s AND commit_sha=%s',
                         (internal_url, request_id, row['commit_sha']))
    evidence = row.get("evidence") or {}
    changed = await db.fetch_one(
        """UPDATE mcp_intake_requests SET evidence=%s,
               requested_transport=CASE WHEN %s THEN 'stdio' ELSE requested_transport END,
               updated_at=now() WHERE id=%s AND evidence=%s
           AND commit_sha IS NOT DISTINCT FROM %s AND provenance IS NOT DISTINCT FROM %s RETURNING id""",
        (Jsonb({**{k: v for k, v in evidence.items() if k != "approval_proposal"}, "local_run": spec}),
         bool(spec.get('source')), request_id, Jsonb(evidence), row.get('commit_sha'), Jsonb(row.get('provenance'))))
    if not changed:
        raise HTTPException(409, "신청이 변경되었습니다. 다시 열어 확인하세요.")
    return {"local_run": spec, "message": "엔드포인트 실행"}


SOURCE_APPROVAL_DAYS = 90


async def managed_source_plan(row: dict, decision: dict) -> dict:
    spec = intake_proposal.managed_source_spec(row)
    if not spec:
        return {}
    source = spec["source"]
    from . import local_sources
    if local_sources.source_errors(source):
        return {}
    risk_input = {"data_class": (row.get("risk_input") or {}).get("data_class", "nonimportant"),
                  "personal_data": "general", "external_transfer": False, "permission": "r",
                  "users": 1, "autonomy": "supervised"}
    risk = risk_tier.assess(risk_input)
    if risk["status"] != "ok":
        return {}
    # 등급은 등록 때 실제 도구로 다시 매긴다. 여기서는 승인자만 기록한다.
    approver = decision["actor"]
    solo_mode = review.solo_mode_enabled()
    risk.update(approvers=[approver], solo_mode=solo_mode,
                solo_operator=solo_mode and await review.is_root(approver))
    manifest = await signed_local_run(spec, intake_proposal.server_id(row), expires_at=decision["expires_at"])
    plan = {"local_run": spec, "managed_source": manifest, "managed_source_pending": True,
            "risk_assessment": risk, "managed_risk_input": risk_input}
    # An administrator applies for the organisation: with no audience chosen it is every employee, as a remote
    # approval is by default. An employee's own request stays theirs until an administrator widens it.
    chosen = row.get("evidence") or {}
    if ("audience_principals" not in chosen and not chosen.get("audience_org_ids")
            and await db.fetch_one("SELECT 1 FROM principals WHERE token=%s AND role='admin'", (row["submitted_by"],))):
        plan["audience_principals"] = [registry.ALL_PRINCIPALS]
    return plan


async def publish_source_approval(row: dict, actor: str, *, days: int = SOURCE_APPROVAL_DAYS,
                                  provisional_marker: dict | None = None, audience: dict | None = None,
                                  blocked_tools: list[str] | None = None) -> None:
    request_id = row["id"]
    evidence = row.get("evidence") or {}
    previous = evidence.get("source_approval") or {}
    record, attestation_blocker = await collect_proposal_provenance(row, row.get("provenance") or {})
    gate = await review.intake_gate({**row, "provenance": record})
    blockers = [item["message"] for item in gate["blockers"]]
    if attestation_blocker:
        blockers.append(attestation_blocker)
    if blockers:
        raise HTTPException(409, " / ".join(blockers))
    scanned = intake_proposal.scan_basis(gate)
    artifact = (record.get("artifact") or {}).get("sha256")
    now = datetime.now(UTC)
    if previous and (previous.get("commit_sha") != row["commit_sha"] or previous.get("scan_sha256") != scanned
                     or previous.get("artifact_sha256") != artifact):
        raise HTTPException(409, "기존 승인과 검사 결과가 다릅니다. 재검증하세요.")
    approved_at = datetime.fromisoformat(previous["at"]) if previous else now
    until = approved_at + timedelta(days=days)
    acceptance = (gate.get("critical") or {}).get("acceptance")
    if acceptance:
        until = min(until, acceptance["expires_at"])
    if until <= now:
        raise HTTPException(409, "소스 승인 기한이 지났습니다. 재검증하세요.")
    try:
        internal_url, checked = await publish_internal_repo({**row, "provenance": record})
    except ProvenanceMismatch as exc:
        raise HTTPException(409, "배포 파일이 검증한 소스와 다릅니다. 재검증하세요.") from exc
    decision = {"commit_sha": row["commit_sha"], "scan_sha256": scanned, "artifact_sha256": artifact,
                "actor": previous["actor"] if previous else actor, "at": approved_at.isoformat(),
                "expires_at": until.isoformat()}
    if blocks := previous.get("blocked_tools", []) if previous else blocked_tools:
        decision["blocked_tools"] = blocks
    if acceptance:
        decision["risk_acceptance_id"] = acceptance["id"]
    record["verification"] = {**(record.get("verification") or {}), **checked, "by": actor, "at": now.isoformat()}
    plan = await managed_source_plan({**row, "provenance": record,
                                      "evidence": {**evidence, **(audience or {})}}, decision)
    updated = await review.transition(
        """UPDATE mcp_intake_requests SET status='APPROVED', evidence=%s, provenance=%s, internal_repo_url=%s,
                  reviewed_by=%s, reviewed_at=%s, updated_at=now()
           WHERE id=%s AND status='VALIDATED' AND commit_sha=%s AND evidence=%s AND provenance=%s RETURNING id""",
        (Jsonb({**{k: v for k, v in evidence.items() if not (audience and k in ("audience_org_ids", "audience_departments"))},
                **(audience or {}), **plan, "source_approval": decision,
                **({"provisional": {**provisional_marker, "valid_until": decision["expires_at"]}} if provisional_marker else {})}),
         Jsonb(record), internal_url, decision["actor"], approved_at,
         request_id, row["commit_sha"], Jsonb(evidence), Jsonb(row.get("provenance") or {})),
        kind="intake-source-publish" if previous else "intake-source-approve",
        outcome="recorded" if previous else "approved", target_kind="intake", target_id=request_id,
        actor=actor, applicant=row["submitted_by"], reason="검사 기준 선허용" if provisional_marker else None,
        scope={**decision, **(audience or {}), **({"provisional": True, **provisional_marker} if provisional_marker else {})})
    if not updated:
        raise HTTPException(409, "검사 결과가 바뀌었습니다. 보고서를 다시 확인하세요.")


async def publish_previous_source_approvals() -> None:
    try:
        rows = await db.fetch_all(
            """SELECT * FROM mcp_intake_requests WHERE intake_kind='repository' AND status='VALIDATED'
                 AND commit_sha=evidence->'source_approval'->>'commit_sha' AND registered_server_id IS NULL""")
        for row in rows:
            try:
                async with INTAKE_APPROVAL_LOCK:
                    await publish_source_approval(row, "system")
            except Exception:
                LOG.exception("Could not publish previously approved source for intake %s", row["id"])
        for row in await db.fetch_all(
                """SELECT * FROM mcp_intake_requests WHERE status='APPROVED' AND registered_server_id IS NULL
                   AND intake_kind='repository' AND evidence ? 'source_approval'
                   AND NOT (evidence ? 'managed_source')"""):
            evidence = row["evidence"]
            decision = evidence["source_approval"]
            if not decision.get("expires_at") or datetime.fromisoformat(decision["expires_at"]) <= datetime.now(UTC):
                continue
            plan = await managed_source_plan(row, decision)
            if plan:
                await db.execute(
                    """UPDATE mcp_intake_requests SET evidence=%s, updated_at=now()
                       WHERE id=%s AND status='APPROVED' AND registered_server_id IS NULL AND evidence=%s""",
                    (Jsonb({**evidence, **plan}), row["id"], Jsonb(evidence)))
    except Exception:
        LOG.exception("Could not prepare previously approved sources")


async def open_validated_sources() -> int:
    """Provisional approval by the checks for sources and packages (provisional.py): a validated employee request with
    nothing HIGH or above, no known malicious package and a high package reputation is approved for
    provisional.DEFAULT_DAYS at once; an alert and the administrator's to-do keep it for the review afterwards."""
    if not await provisional_enabled():
        return 0
    rows = await db.fetch_all(
        """SELECT r.id FROM mcp_intake_requests r JOIN principals p ON p.token=r.submitted_by
            WHERE r.intake_kind='repository' AND r.status='VALIDATED' AND r.commit_sha IS NOT NULL AND p.role <> 'admin'
              AND r.revision_server_id IS NULL
              AND NOT (r.evidence ? 'source_approval') AND NOT (r.evidence ? 'provisional')
              AND NOT (r.evidence ? 'provisional_ended') AND r.evidence->'reputation_summary'->>'grade' = 'trusted'
              AND r.risk_level IN ('LOW','MEDIUM')""")
    opened = 0
    for item in rows:
        try:
            async with INTAKE_APPROVAL_LOCK:
                row = await db.fetch_one("SELECT * FROM mcp_intake_requests WHERE id=%s AND status='VALIDATED'", (item["id"],))
                if not row or (row.get("evidence") or {}).get("source_approval"):
                    continue
                if provisional.source_eligibility(row, await review.intake_gate(row)):
                    continue
                evidence = row.get("evidence") or {}
                marker = {"basis": "checks", "kind": "source", "executed_by": provisional.ACTOR,
                          "executed_at": datetime.now(UTC).isoformat(), "valid_days": provisional.DEFAULT_DAYS,
                          "tools": [], "deferred": [], "package_grade": (evidence.get("reputation_summary") or {}).get("grade"),
                          "findings": {k: int(evidence.get(k) or 0) for k in ("critical", "high", "medium")}}
                await publish_source_approval(row, provisional.ACTOR, days=provisional.DEFAULT_DAYS, provisional_marker=marker)
            fresh = await db.fetch_one("SELECT evidence FROM mcp_intake_requests WHERE id=%s", (item["id"],))
            await alert_store.emit_alert("provisional-approval", "intake", item["id"],
                                         {"intake_id": str(item["id"]), "label": row["display_name"], "tools": [], "kind": "source",
                                          "valid_until": fresh["evidence"]["provisional"]["valid_until"]})
            opened += 1
        except HTTPException as exc:
            LOG.info("provisional source %s stays in review: %s", item["id"], exc.detail)
        except Exception:
            LOG.exception("provisional source check failed for %s", item["id"])
    return opened


async def provisional_source_watch() -> None:
    while True:
        try:
            await open_validated_sources()
        except Exception:
            LOG.exception("provisional source watch failed")
        await asyncio.sleep(30)


async def formalize_provisional_source(row: dict, actor: str, audience: dict | None = None,
                                       blocked_tools: list[str] | None = None) -> None:
    """An administrator's approval of a source opened by the checks: the full period, the administrator as approver,
    and a fresh registration from it (the provisional one is not renewed)."""
    evidence = row["evidence"]
    now = datetime.now(UTC)
    decision = {**evidence["source_approval"], "actor": actor, "at": now.isoformat(),
                "expires_at": (now + timedelta(days=SOURCE_APPROVAL_DAYS)).isoformat()}
    if blocked_tools:
        decision["blocked_tools"] = blocked_tools
    base = {k: v for k, v in evidence.items() if k != "provisional"
            and not (audience and k in ("audience_org_ids", "audience_departments"))}
    base.update(audience or {})
    plan = await managed_source_plan({**row, "evidence": base}, decision)
    updated = {**base, **plan, "source_approval": decision,
               "provisional_ended": {"by": actor, "at": now.isoformat(), "how": "formal-approval"}}
    changed = await review.transition(
        """UPDATE mcp_intake_requests SET evidence=%s, reviewed_by=%s, reviewed_at=now(), updated_at=now(),
                  registered_server_id=CASE WHEN %s THEN NULL ELSE registered_server_id END
            WHERE id=%s AND status='APPROVED' AND evidence=%s RETURNING id""",
        (Jsonb(updated), actor, bool(plan), row["id"], Jsonb(evidence)),
        kind="intake-source-approve", outcome="approved", target_kind="intake", target_id=row["id"],
        actor=actor, applicant=row["submitted_by"], scope={**decision, **(audience or {}), "provisional_ended": True})
    if not changed:
        raise HTTPException(409, "신청이 변경되었습니다. 다시 열어 확인하세요.")


class SourceAudience(StrictModel):
    blocked_tools: list[str] = Field(default_factory=list, max_length=300)
    audience: Literal["all", "requester", "selected", "departments"]
    audience_users: list[str] = Field(default_factory=list, max_length=100)
    audience_org_ids: list[UUID] = Field(default_factory=list, max_length=50)


@app.post("/api/mcp-requests/{request_id}/source-approve")
async def approve_intake_source(request_id: UUID, user: dict = Depends(admin_caller), body: SourceAudience | None = None):
    async with INTAKE_APPROVAL_LOCK:
        row = await approval_row(request_id, user)
        if not body and row.get("requested_org"):
            body = SourceAudience(audience="departments", audience_org_ids=[row["requested_org"]["id"]])
        blocked = []
        if body and row["intake_kind"] == "repository":
            if body.blocked_tools:
                known = intake_proposal.request_tools_review(row.get("evidence") or {})
                blocked = approval_blocks(body.blocked_tools, {t["name"] for t in (known or {}).get("tools", [])})
            # The same audience choice as any other approval: the PC run this source is registered for follows it.
            units = await resolve_units(body.audience_org_ids, None) if body.audience == "departments" else []
            chosen = {"audience_principals": await resolve_audience(body.audience, body.audience_users, row["submitted_by"],
                                                                    org_ids=body.audience_org_ids),
                      **({"audience_org_ids": sorted(u["id"] for u in units),
                          "audience_departments": [u["name"] for u in units]} if units else {})}
        else:
            chosen = None
        if (row["intake_kind"] == "repository" and row["status"] == "APPROVED"
                and (provisional_state(row) or {}).get("open") and (row.get("evidence") or {}).get("source_approval")):
            await formalize_provisional_source(row, user["principal"], chosen, blocked)
            return {"message": "정식 승인했습니다. 선허용을 정식 승인으로 바꿨습니다."}
        if row["intake_kind"] != "repository" or row["status"] != "VALIDATED" or not row.get("commit_sha"):
            raise HTTPException(409, "저장소 검사가 끝난 신청만 승인할 수 있습니다.")
        await publish_source_approval(row, user["principal"], audience=chosen, blocked_tools=blocked)
    return {"message": "승인했습니다. 신청자가 CLIMINT에서 소스를 받을 수 있습니다."}


class PendingToolBlocks(StrictModel):
    blocked_tools: list[str] = Field(max_length=300)
    observed_tools: list[str]


@app.post("/api/mcp-requests/{request_id}/pending-blocks")
async def change_pending_blocks(request_id: UUID, body: PendingToolBlocks, user: dict = Depends(admin_caller)):
    row = await db.fetch_one(
        """SELECT evidence FROM mcp_intake_requests WHERE id=%s AND status='APPROVED' AND registered_server_id IS NULL
             AND evidence ? 'source_block_mismatch' AND evidence->>'managed_source_pending'='true'""", (request_id,))
    evidence = row["evidence"] if row else {}
    names = (evidence.get("source_block_mismatch") or {}).get("tools")
    if not names or names != body.observed_tools:
        raise HTTPException(409, "PC 도구 목록이 바뀌었습니다. 다시 열어 확인하세요.")
    override = {"blocked_tools": approval_blocks(body.blocked_tools, names)}
    previous = evidence.get("source_block_override") or evidence["source_approval"]
    changed = await review.transition(
        """UPDATE mcp_intake_requests SET evidence=(evidence-'source_block_mismatch'-'managed_source_error') || %s,
                  updated_at=now() WHERE id=%s AND status='APPROVED' AND registered_server_id IS NULL
                  AND evidence=%s RETURNING id""",
        (Jsonb({"source_block_override": override}), request_id, Jsonb(evidence)),
        kind="intake-tool-blocks", outcome="recorded", target_kind="intake", target_id=request_id,
        actor=user["principal"], scope={"before": previous.get("blocked_tools", []), **override})
    if not changed:
        raise HTTPException(409, "신청이 변경되었습니다. 다시 열어 확인하세요.")
    return override


def env_warning(evidence: dict) -> dict:
    names = local_jobs.secret_env_names((evidence.get("local_run") or {}).get("env"))
    return {"local_env_warnings": names} if names else {}


@app.post("/api/mcp-requests/{request_id}/approval-preview")
async def preview_intake_approval(request_id: UUID, request: ApprovalPreview, user: dict = Depends(admin_caller),
                                  authorization: str | None = Header(default=None)):
    row = await approval_row(request_id, user)
    evidence = row.get("evidence") or {}
    pending = evidence.get("one_click_pending")
    if pending:
        proposal = evidence["approval_proposal"]
        gate = await review.intake_gate({**row, "provenance": proposal["provenance"]})
        found = await gateway_proxy("/api/registry/discover", authorization, "POST",
                                    discovery(proposal["endpoint"], proposal.get("local"), request_id),
                                    timeout=local_discover_timeout(proposal.get("local")))
        state = await gateway_proxy("/api/registry", authorization)
        if (proposal["basis"] == intake_proposal.basis(row) and proposal["scan_sha256"] == intake_proposal.scan_basis(gate)
                and proposal["expires_at"] > datetime.now(UTC).isoformat()
                and proposal["jurisdiction_pack_enabled"] == residency.enabled(state.get("organization") or {})
                and all(found.get(k) == proposal["catalog"].get(k) for k in ("catalog_hash", "server_name", "version", "protocol_version"))):
            return {"proposal": proposal, "proposal_sha256": intake_proposal.digest(proposal), "pending": pending,
                    "request": row, "gate": gate, **env_warning(evidence)}
    endpoint = row.get("endpoint_url") or ""
    sid = intake_proposal.server_id(row)
    if row['intake_kind'] == 'repository':
        endpoint = ''
    local = None
    if evidence.get("local_run"):
        local = await signed_local_run(evidence["local_run"], sid)
        endpoint = local_jobs.PREFIX + sid
    found = None
    blockers = []
    if endpoint:
        found = await gateway_proxy("/api/registry/discover", authorization, "POST", discovery(endpoint, local, request_id),
                                    timeout=local_discover_timeout(local))
    else:
        blockers.append({"code": "execution-missing", "message": "실행 등록에는 MCP 실행 설정과 도구 확인이 필요합니다."})
    record = intake_proposal.source_record(row, found) if found else row.get("provenance") or {}
    record, provenance_blocker = await collect_proposal_provenance(row, record)
    if provenance_blocker:
        blockers.append({"code": "provenance-mismatch", "message": provenance_blocker})
    gate = await review.intake_gate({**row, "provenance": record})
    blockers += [b for b in gate["blockers"] if b["code"] != "critical"]
    if row["intake_kind"] == "repository" and (not row.get("validated_at") or not row.get("commit_sha")):
        blockers.append({"code": "validation-missing", "message": "저장소 검증이 끝나지 않았습니다. 검사를 다시 실행하세요."})
    requested = set(row.get("requested_tools") or [])
    tools = intake_tools(found, requested) if found is not None else []
    if requested - {t["name"] for t in tools}:
        blockers.append({"code": "tool-missing", "message": "신청한 도구가 사라졌습니다. 새로 신청하세요."})
    if found is not None and not tools:
        blockers.append({"code": "tools-missing", "message": "도구가 없습니다. 실행 계약을 확인하세요."})
    registry_state = await gateway_proxy("/api/registry", authorization)
    proposed_risk = intake_proposal.risk_input(row, tools)
    addressed = {t["name"] for t in tools if review.has_address_argument(t.get("input_schema"))}
    scopes = intake_proposal.tool_reviews(row, tools, addressed)
    for name in addressed:
        scopes[name]["open_addresses"] = True
    proposal = {"server_id": sid, "endpoint": endpoint, "catalog": found, "provenance": record, "basis": intake_proposal.basis(row),
                "local": local, "local_execution": {k: found.get(k) for k in ("observer_device", "observer_uid", "isolation_scope",
                                                                             "user_mapping", "image_signature")} if local and found else None,
                "scan_sha256": intake_proposal.scan_basis(gate),
                "commit_sha": row.get("commit_sha"), "purpose": row["purpose"], "data_class": proposed_risk["data_class"],
                "risk_input": proposed_risk, "risk": risk_tier.assess(proposed_risk), "tool_reviews": scopes,
                "tools": {t["name"]: intake_proposal.action(t) for t in tools}, "address_tools": sorted(addressed),
                "parameter_constraints": review.derived_constraints({t["name"]: t for t in tools}, scopes),
                "supplier_assurance": {k: v for k, v in intake_proposal.supplier(row).items()
                                       if k in supplier_assurance.ASSURANCE_FIELDS},
                "supplier_metadata": intake_proposal.supplier(row),
                "jurisdiction_pack_enabled": residency.enabled(registry_state.get("organization") or {}),
                "expires_at": (datetime.now(UTC) + timedelta(minutes=15)).isoformat(), "blockers": blockers}
    # Persist precisely the display, without approving it. A concurrent review cannot silently replace it.
    changed = await db.fetch_one(
        """UPDATE mcp_intake_requests SET evidence=%s WHERE id=%s AND evidence=%s AND status=%s RETURNING id""",
        (Jsonb({**{k: v for k, v in evidence.items() if k not in {"one_click_pending", "one_click_scope"}},
                "approval_proposal": proposal}), request_id, Jsonb(evidence), row["status"]))
    if not changed:
        raise HTTPException(409, "신청이 변경되었습니다. 다시 열어 확인하세요.")
    row["tool_review"] = intake_proposal.tools_review(tools)
    return {"proposal": proposal, "proposal_sha256": intake_proposal.digest(proposal), "request": row, "gate": gate,
            "local_run_preset": intake_proposal.local_run_preset(row),
            "local_run_status": intake_proposal.local_run_status(row), **env_warning(evidence)}


@app.post("/api/mcp-requests/{request_id}/approve-and-register")
async def approve_and_register(request_id: UUID, request: OneClickApproval, user: dict = Depends(admin_caller),
                                authorization: str | None = Header(default=None)):
    # Serialize approval writes across service processes. The status/evidence CAS also detects legacy-API edits.
    async with INTAKE_APPROVAL_LOCK:
        async with db.transaction() as lock:
            await lock.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (f"intake-one-click:{request_id}",))
            row = await approval_row(request_id, user, connection=lock)
            evidence = row.get("evidence") or {}
            proposal = evidence.get("approval_proposal") or {}
            if not proposal or intake_proposal.digest(proposal) != request.proposal_sha256:
                raise HTTPException(409, "검토 화면이 바뀌었습니다. 다시 열어 확인하세요.")
            pending = evidence.get("one_click_pending")
            if datetime.fromisoformat(proposal["expires_at"]) <= datetime.now(UTC):
                raise HTTPException(409, "검토 기한이 지났습니다. 다시 열어 확인하세요.")
            if proposal["blockers"] or proposal["basis"] != intake_proposal.basis(row):
                raise HTTPException(409, "검증을 통과하지 못했습니다. 검사 결과를 확인하세요.")
            default_tools = pending["scope"]["tools"] if pending else proposal["tools"]
            selected = sorted(set(request.tools if "tools" in request.model_fields_set else default_tools))
            if not selected or not set(selected) <= set(proposal["tools"]):
                raise HTTPException(422, "승인 도구 목록이 비어 있거나 신청 범위를 벗어났습니다.")
            if len(selected) > 300:
                raise HTTPException(422, "한 번에 등록할 수 있는 도구는 최대 300개입니다.")
            blocked = approval_blocks(request.blocked_tools if "blocked_tools" in request.model_fields_set
                                      else pending["scope"].get("blocked_tools", []) if pending else [], selected)
            actions = {name: action for name, action in request.actions.items() if action != proposal["tools"].get(name)}
            # 위험 등급은 제안 분류로 산정했다. 올리면 등급이 낮게 남으므로 낮추기만 받는다.
            if not set(actions) <= set(selected) or any("rwx".index(a) > "rwx".index(proposal["tools"][n]) for n, a in actions.items()):
                raise HTTPException(422, "도구 분류는 선택한 도구에서 제안값 이하로만 바꿀 수 있습니다.")
            destinations = {name: sorted({str(h).strip().lower() for h in hosts if str(h).strip()})
                            for name, hosts in request.destinations.items()}
            destinations = {name: hosts for name, hosts in destinations.items()
                            if hosts != (proposal["tool_reviews"].get(name) or {}).get("destinations")}
            if not set(destinations) <= set(selected) or not set(destinations) <= set(proposal.get("address_tools") or []) or any(
                    len(hosts) > 10 or not all(review.DESTINATION.fullmatch(h) for h in hosts) for hosts in destinations.values()):
                raise HTTPException(422, "허용 주소는 주소 인자가 있는 선택 도구에 호스트 이름 10개 이하로 적으세요.")
            # 두 번째 관리자까지 가기 전에, 첫 클릭에서 사용 대상을 확인한다.
            if row.get("requested_org") and "audience" not in request.model_fields_set and not pending:
                request.audience = "departments"
                request.audience_org_ids = [UUID(row["requested_org"]["id"])]
            audience = await resolve_audience(request.audience, request.audience_users, row["submitted_by"], connection=lock,
                                              departments=request.audience_departments, org_ids=request.audience_org_ids)
            units = (await resolve_units(request.audience_org_ids, request.audience_departments, connection=lock)
                     if request.audience == "departments" else [])
            named_departments = [u["name"] for u in units]
            named_org_ids = sorted(u["id"] for u in units)
            assurance = {**proposal["supplier_assurance"], **request.supplier_assurance}
            if set(assurance) - set(supplier_assurance.ASSURANCE_FIELDS):
                raise HTTPException(422, "공급자 정보 항목을 확인하세요.")
            errors = supplier_assurance.validate(assurance, required=False)
            try:
                location = residency.normalize(request.residency)
                residency.require_location(location, proposal["data_class"], {"jurisdiction_pack_enabled": proposal["jurisdiction_pack_enabled"]})
            except ValueError as exc:
                errors.append(str(exc))
            if errors:
                raise HTTPException(422, " / ".join(errors))
            scope = {"proposal_sha256": request.proposal_sha256, "tools": selected, **({"actions": actions} if actions else {}),
                     **({"destinations": destinations} if destinations else {}),
                     **({"blocked_tools": blocked} if blocked else {}),
                     "valid_days": request.valid_days,
                     **({"audience": request.audience, "audience_users": sorted(request.audience_users)}
                        if request.audience != "all" else {}),
                     **({"audience_departments": named_departments, "audience_org_ids": named_org_ids} if named_org_ids else {}),
                     "supplier_assurance": assurance, "residency": location,
                     "valid_until": pending["scope"]["valid_until"] if pending else (
                         datetime.now(UTC) + timedelta(days=request.valid_days)).isoformat()}
            if pending and not same_scope(pending["scope"], scope):
                raise HTTPException(409, "1차 승인 범위와 다릅니다. 같은 범위를 확인하세요.")
            state = await gateway_proxy("/api/registry", authorization)
            if proposal["jurisdiction_pack_enabled"] != residency.enabled(state.get("organization") or {}):
                raise HTTPException(409, "관할 규칙이 바뀌었습니다. 다시 열어 확인하세요.")
            found = await gateway_proxy("/api/registry/discover", authorization, "POST",
                                        discovery(proposal["endpoint"], proposal.get("local"), request_id),
                                        timeout=local_discover_timeout(proposal.get("local")))
            if any(found.get(k) != proposal["catalog"].get(k) for k in ("catalog_hash", "server_name", "version", "protocol_version")):
                raise HTTPException(409, "검토 후 계약이 바뀌었습니다. 다시 열어 확인하세요.")
            current = {**row, "provenance": proposal["provenance"]}
            try:
                keys = (artifact_provenance.trust_keys(os.getenv("MCP_PROVENANCE_TRUST_KEYS_FILE", ""))
                        if (proposal["provenance"].get("verification") or {}).get("attestation") else {})
            except (OSError, ValueError, TypeError) as exc:
                raise HTTPException(409, "출처 증명 신뢰 키를 확인할 수 없습니다.") from exc
            proof = artifact_provenance.verify_source_attestation(
                proposal["provenance"], str(((proposal["provenance"].get("artifact") or {}).get("sha256") or "")), keys)
            if blocker := artifact_provenance.blocking_reason(proof):
                raise HTTPException(409, f"출처 증명 재검증에서 보류했습니다: {blocker}")
            gate = await review.intake_gate(current, connection=lock)
            if (intake_proposal.scan_basis(gate) != proposal["scan_sha256"]
                    or any(b["code"] != "critical" for b in gate["blockers"])):
                raise HTTPException(409, "검사 결과가 유효하지 않습니다. 다시 검사하세요.")
            critical = (gate.get("critical") or {}).get("count", 0)
            reason = request.critical_reason.strip() or (pending or {}).get("critical_reason", "")
            if critical and not reason and review.solo_operator(user):
                reason = "단독 운영 root 승인: 보고서의 치명적 발견을 확인하고 수용"
            if critical and len(reason) < review.RISK_ACCEPTANCE_MIN_REASON:
                raise HTTPException(422, "치명적 발견이 있습니다. 수용 사유를 10자 이상 입력하세요.")
            assessed = proposal["risk"]
            solo_mode, solo = review.solo_mode_enabled(), review.solo_operator(user)  # Recorded per approval.
            approvers = []
            if pending:
                for actor in pending["approvers"]:
                    if not await review.same_person(actor, row["submitted_by"], connection=lock) and not any(
                            [await review.same_person(actor, seen, connection=lock) for seen in approvers]):
                        approvers.append(actor)
            if not any([await review.same_person(user["principal"], seen, connection=lock) for seen in approvers]):
                approvers.append(user["principal"])
            if assessed.get("tier") not in risk_tier.APPROVAL:
                raise HTTPException(409, "위험 등급을 산정하지 못했습니다. 다시 열어 확인하세요.")
            # Very high risk asks for a written reason on every approval click.
            risk_reason = request.risk_reason.strip() or (
                "단독 운영 root 승인: 도구 기본 통과, 필요 시 사후 차단" if solo else "")
            # root in single-operator mode carries out the approval alone (forced); the record keeps solo_operator.
            verdict, message = risk_tier.decide(assessed["tier"], max(len(approvers), risk_tier.APPROVAL[assessed["tier"]]["approvers"])
                                                if solo else len(approvers), risk_reason)
            if verdict == "refuse":
                raise HTTPException(422, message)
            risk_reasons = ({**((pending or {}).get("risk_reasons") or {}), user["principal"]: risk_reason}
                            if risk_tier.APPROVAL[assessed["tier"]]["reason"] == "required" else {})
            if verdict == "cosign":
                pending = {"scope": scope, "approvers": approvers, "critical_reason": reason, "risk_reasons": risk_reasons}
                changed = await review.transition(
                    "UPDATE mcp_intake_requests SET evidence=%s WHERE id=%s AND evidence=%s AND status=%s RETURNING id,status",
                    (Jsonb({**evidence, "one_click_pending": pending}), request_id, Jsonb(evidence), row["status"]),
                    kind="intake-one-click", outcome="recorded", target_kind="intake", target_id=request_id,
                    actor=user["principal"], applicant=row["submitted_by"],
                    scope={**pending, "solo_mode": solo_mode, "solo_operator": solo}, connection=lock)
                if not changed:
                    raise HTTPException(409, "신청이 변경되었습니다. 다시 열어 확인하세요.")
                return {"pending": True, "message": "다른 관리자의 승인을 기다리고 있습니다."}
            if critical and not (gate.get("critical") or {}).get("covered"):
                await review.accept_risk(request_id, user["principal"], reason, min(request.valid_days, review.RISK_ACCEPTANCE_MAX_DAYS), connection=lock)
            tools = {name: actions.get(name, proposal["tools"][name]) for name in selected}
            reviews = {name: {**proposal["tool_reviews"][name], **({"destinations": destinations[name]} if name in destinations else {})}
                       for name in selected}
            registration = IntakeRegistration(server_id=proposal["server_id"], endpoint=proposal["endpoint"],
                catalog_hash=found["catalog_hash"], tools=tools, data_class=proposal["data_class"], valid_days=request.valid_days,
                poisoning_ack=True, tool_reviews=reviews, residency=location, local=proposal.get("local"))
            risk_record = {**assessed, "approvers": approvers, "written_reason": len(risk_reason) >= risk_tier.MIN_REASON,
                           "reasons": risk_reasons, "solo_mode": solo_mode, "solo_operator": solo}
            updated = {**{k: v for k, v in evidence.items() if k not in ("audience_departments", "audience_org_ids")},
                       "supplier_assurance": assurance, "risk_assessment": risk_record, "one_click_scope": scope,
                       "audience_principals": audience,
                       **({"audience_departments": named_departments, "audience_org_ids": named_org_ids} if named_org_ids else {}),
                       "supplier_assurance_unconfirmed": supplier_assurance.unconfirmed(assurance),
                       "one_click_pending": {"scope": scope, "approvers": approvers, "critical_reason": reason,
                                             "risk_reasons": risk_reasons}}
            if updated.pop("provisional", None):
                updated["provisional_ended"] = {"by": user["principal"], "at": datetime.now(UTC).isoformat(), "how": "formal-approval"}
            record = dict(proposal["provenance"])
            internal_url = row.get("internal_repo_url")
            if row["intake_kind"] == "remote-endpoint":
                contract = {"registration": registration.model_dump(), "allowed_principals": audience,
                            **({"allowed_org_ids": named_org_ids} if named_org_ids else {}),
                            "parameter_constraints": {n: review.repin_addresses(proposal["parameter_constraints"][n], destinations[n])
                                                      if n in destinations else proposal["parameter_constraints"][n] for n in selected},
                            "reviewed_by": user["principal"], "reviewed_at": datetime.now(UTC).isoformat(),
                            "valid_until": scope["valid_until"],
                            "advertised_name": found["server_name"], "version": found["version"],
                            "protocol_version": found["protocol_version"], "tools": {t["name"]: t for t in found["tools"] if t["name"] in tools},
                            "code_scan_performed": False}
                updated.update(remote_contract=contract, remote_approval={"actor": user["principal"],
                    "review_digest": canonical_hash(contract), "at": datetime.now(UTC).isoformat(), "code_scan_performed": False})
            else:
                try:
                    internal_url, checked = await publish_internal_repo(current)
                except ProvenanceMismatch as exc:
                    raise HTTPException(409, "배포 파일 대조에 실패했습니다. 다시 검사하세요.") from exc
                # The preview's evidence stays on the record; this click's re-verification outranks the preview's result.
                record["verification"] = {**(record.get("verification") or {}), "provenance_status": proof["status"],
                                          "provenance_reason": proof["reason"], "provenance_keyid": proof.get("keyid"),
                                          **checked, "by": user["principal"], "at": datetime.now(UTC).isoformat()}
            changed = await review.transition(
                """UPDATE mcp_intake_requests SET status='APPROVED', evidence=%s, provenance=%s, risk_input=%s,
                          internal_repo_url=%s, reviewed_by=%s, reviewed_at=now(), updated_at=now()
                     WHERE id=%s AND evidence=%s AND status IN ('HOLD','VALIDATED','REMOTE_REVIEWED','APPROVED') RETURNING id,status""",
                (Jsonb(updated), Jsonb(record), Jsonb(proposal["risk_input"]), internal_url, user["principal"], request_id, Jsonb(evidence)),
                kind="intake-one-click", outcome="approved", target_kind="intake", target_id=request_id,
                actor=user["principal"], applicant=row["submitted_by"], reason=reason or None,
                scope={**scope, "catalog_hash": found["catalog_hash"], "approvers": approvers, "tool_reviews": reviews,
                       "audience": request.audience, "audience_principals": audience,
                       "solo_mode": solo_mode, "solo_operator": solo,
                       "supplier_assurance_unconfirmed": supplier_assurance.unconfirmed(assurance)}, connection=lock)
            if not changed:
                raise HTTPException(409, "신청이 변경되었습니다. 다시 열어 확인하세요.")
            if row["intake_kind"] == "remote-endpoint":
                await review.record_event("contract-review", "recorded", "intake", request_id, user["principal"],
                    applicant=row["submitted_by"], scope={"catalog_hash": found["catalog_hash"], "tools": tools,
                        "parameter_constraints": contract["parameter_constraints"], "allowed_principals": contract["allowed_principals"]}, connection=lock)
        # Registration reads the committed approval; a failed registration leaves it approved for retry.
        return await register_mcp_request(request_id, registration, authorization)


@app.post("/api/mcp-requests/{request_id}/reject")
async def reject_mcp_request(request_id: UUID, request: IntakeRejection, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "요청 거부는 관리자만 할 수 있습니다.")
    row = await review.transition(
        """UPDATE mcp_intake_requests
           SET status='REJECTED', review_note=%s, reviewed_by=%s, reviewed_at=now(), updated_at=now()
           WHERE id=%s AND (status IN ('HOLD','VALIDATION_QUEUED','VALIDATED','REMOTE_REVIEWED','FAILED') OR
              (status='APPROVED' AND registered_server_id IS NULL AND evidence ? 'source_approval'))
           RETURNING id, status, review_note, reviewed_by, reviewed_at, submitted_by""",
        (request.note.strip(), user["principal"], request_id),
        kind="intake-reject", outcome="rejected", target_kind="intake", target_id=request_id,
        actor=user["principal"], reason=request.note.strip(),
    )
    if not row:
        raise HTTPException(409, "심사 중인 요청 또는 배포된 소스 승인을 취소할 수 있습니다.")
    return {"request": row}


@app.get("/api/risk-catalog")
async def risk_catalog(authorization: str | None = Header(default=None)):
    """AI-Infra-Guard 위험 범주와 이 조직 통제의 매핑표.

    로그인한 사람이면 누구나 본다. 발견 내역이 아니라 분류 기준이고, 직원이
    "내가 신청한 서버가 어떤 기준으로 검사되는가"를 알 수 없으면 도입 요청서의
    '도입 목적'은 형식이 된다.
    """
    await current_identity(authorization)
    return await gateway_proxy("/api/risk-catalog", authorization)


@app.get("/api/consents")
async def my_consents(authorization: str | None = Header(default=None)):
    """POL-08: only the person's own consents; nobody decides them on another's behalf."""
    user = await current_identity(authorization)
    return {"consents": await consent.mine(user["principal"])}


class ConsentDecision(StrictModel):
    decision: Literal["grant", "deny", "revoke"]


class ServerConsentDecision(ConsentDecision):
    consent_ids: list[int] = Field(min_length=1)


@app.post("/api/consents/server/{server_id}")
async def decide_server_consent(server_id: str, request: ServerConsentDecision,
                                authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    try:
        rows = await consent.decide_server(server_id, request.consent_ids, user["principal"], request.decision)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"consents": rows}


@app.post("/api/consents/{consent_id}")
async def decide_consent(consent_id: int, request: ConsentDecision, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    row = await consent.decide(consent_id, user["principal"], request.decision)
    if not row:
        raise HTTPException(409, "이미 처리됐거나 본인의 동의 요청이 아닙니다.")
    return row


@app.get("/api/self-confirmations")
async def my_self_confirmations(authorization: str | None = Header(default=None)):
    """POL-E-20: only the person's own confirmation requests; an administrator sees nobody else's."""
    user = await current_identity(authorization)
    return {"confirmations": await self_confirm.mine(user["principal"])}


class SelfConfirmDecision(StrictModel):
    decision: Literal["confirm", "reject"]


@app.post("/api/self-confirmations/{confirmation_id}")
async def decide_self_confirmation(confirmation_id: UUID, request: SelfConfirmDecision,
                                   authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    try:
        row = await self_confirm.decide(str(confirmation_id), user["principal"], request.decision)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    if row.get("forbidden"):
        raise HTTPException(403, "요청한 본인만 확인할 수 있습니다.")
    return row


class ConnectToken(StrictModel):
    token: str = Field(min_length=8, max_length=2000)


class DeviceFlow(StrictModel):
    flow_id: str = Field(min_length=8, max_length=64)


def own_service(server_id: str, user: dict) -> tuple[dict, dict]:
    """A server this employee may use that needs the employee's own account: (registration, service)."""
    spec = registry.server(server_id)
    service = user_credentials.service_for(spec)
    if not service or not registry.usable(server_id, user["principal"]):
        raise HTTPException(404, "직원별 연결이 필요한 서버가 아닙니다.")
    return spec, service


async def release_connection(endpoint: str, principal: str) -> None:
    await upstream.release_pool(endpoint, principal, "credential")


@app.get("/api/my-connections")
async def my_connections(user: dict = Depends(caller)):
    held = await user_credentials.listing(user["principal"])
    rows = []
    for server_id, spec in sorted(registry.servers().items()):
        service = user_credentials.service_for(spec)
        if not service or not registry.usable(server_id, user["principal"]):
            continue
        mine = held.get(spec["endpoint"])
        rows.append({
            "server_id": server_id, "name": spec.get("display_name") or server_id, "service": service["label"],
            "token_url": service["token_url"], "device": bool(user_credentials.device_client_id()),
            "connected": bool(mine), "expired": bool(mine and mine["expires_at"] and mine["expires_at"] <= datetime.now(UTC)),
            "account": mine and mine["account"], "kind": mine and mine["kind"],
            "connected_at": mine and mine["created_at"], "expires_at": mine and mine["expires_at"],
            "last_used_at": mine and mine["last_used_at"]})
    return {"connections": rows, "available": user_credentials.available()}


@app.post("/api/my-connections/{server_id}/token")
async def connect_token(server_id: str, request: ConnectToken, user: dict = Depends(caller)):
    spec, service = own_service(server_id, user)
    token = request.token.strip()
    try:
        account, expires = await user_credentials.verify(service, token)
        row = await user_credentials.save(user["principal"], spec["endpoint"], token, "token", account, expires)
    except user_credentials.Rejected as exc:
        raise HTTPException(422, str(exc)) from exc
    except user_credentials.Unavailable as exc:
        raise HTTPException(503, "직원 연결을 보관할 수 없습니다. 관리자에게 알려 주세요.") from exc
    await release_connection(spec["endpoint"], user["principal"])
    return {"account": row["account"], "expires_at": row["expires_at"], "connected_at": row["created_at"]}


@app.post("/api/my-connections/{server_id}/device/start")
async def connect_device_start(server_id: str, user: dict = Depends(caller)):
    spec, service = own_service(server_id, user)
    if not user_credentials.available():
        raise HTTPException(503, "직원 연결을 보관할 수 없습니다. 관리자에게 알려 주세요.")
    try:
        return await user_credentials.device_start(user["principal"], spec["endpoint"], service)
    except user_credentials.Rejected as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/my-connections/{server_id}/device/poll")
async def connect_device_poll(server_id: str, request: DeviceFlow, user: dict = Depends(caller)):
    spec, service = own_service(server_id, user)
    result = await user_credentials.device_poll(user["principal"], request.flow_id, service)
    if result["state"] == "connected":
        await release_connection(spec["endpoint"], user["principal"])
    return result


@app.delete("/api/my-connections/{server_id}")
async def disconnect(server_id: str, user: dict = Depends(caller)):
    spec = registry.server(server_id)
    if not user_credentials.service_for(spec):
        raise HTTPException(404, "직원별 연결이 필요한 서버가 아닙니다.")
    await user_credentials.remove(user["principal"], spec["endpoint"], "직원이 연결 해제")
    await release_connection(spec["endpoint"], user["principal"])
    return {"connected": False}


@app.get("/approvals")
async def approvals(authorization: str | None = Header(default=None), page: int = Query(default=1, ge=1)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "관리자 권한이 필요합니다.")
    pending, history, pending_summary = await asyncio.gather(db.fetch_all(
        """SELECT a.id, a.requested_by, a.created_at, a.expires_at,
                  (a.requested_by = %s OR p.user_id = %s) AS own,
                  a.request_payload->>'server_id' AS server_id, a.request_payload->>'tool' AS tool,
                  a.request_payload->'arguments' AS arguments, a.request_payload->'client' AS client,
                  p.display_name, p.department, d.summary, d.policy_id, d.reason, d.data_class, d.action,
                  a.explanation, d.residency_targets
             FROM approvals a
             LEFT JOIN principals p ON p.token = a.requested_by
             LEFT JOIN LATERAL (SELECT summary, policy_id, reason, data_class, action,
                                      policy_input#>'{pac,facts,residency,targets}' AS residency_targets FROM decisions
                                 WHERE approval_id = a.id ORDER BY id LIMIT 1) d ON true
            WHERE a.status='PENDING' AND a.expires_at>now()
            ORDER BY a.expires_at, a.created_at, a.id LIMIT 30 OFFSET %s""",
        (user["principal"], user.get("user_id"), (page - 1) * 30)),
        # Decided (or lapsed) requests: what the queue turned into.
        db.fetch_all(
        """SELECT a.id, a.requested_by, a.created_at, a.reviewed_at, a.reviewed_by,
                  CASE WHEN a.revoked_at IS NOT NULL THEN 'REVOKED' WHEN a.status='PENDING' THEN 'EXPIRED' ELSE a.status END AS status,
                  a.request_payload->>'server_id' AS server_id, a.request_payload->>'tool' AS tool,
                  p.display_name, p.department, a.explanation, a.window_minutes, a.valid_until, a.uses,
                  (a.status = 'APPROVED' AND a.revoked_at IS NULL AND a.valid_until > now()
                   AND (a.window_minutes IS NOT NULL OR a.uses = 0)) AS window_open,
                  (a.reviewed_by = %s) AS can_revoke
             FROM approvals a LEFT JOIN principals p ON p.token = a.requested_by
            WHERE a.status <> 'PENDING' OR a.expires_at <= now()
            ORDER BY COALESCE(a.reviewed_at, a.expires_at) DESC LIMIT 50""", (user["principal"],)),
        db.fetch_one("""SELECT count(*) AS total, min(created_at) AS oldest
                         FROM approvals WHERE status='PENDING' AND expires_at>now()"""))
    for row in pending:
        if row.get("explanation"):
            row["arguments"] = row["explanation"]["arguments"]
            row["summary"] = row["explanation"]["summary"]
    return {"approvals": pending, "history": history, "page": page, "page_size": 30,
            "total": int(pending_summary["total"]), "oldest": pending_summary["oldest"]}


class Rejection(StrictModel):
    note: str = Field(min_length=1, max_length=500)


@app.post("/approvals/{approval_id}/reject")
async def reject(approval_id: UUID, request: Rejection, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "관리자 계정이 필요합니다.")
    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.post(f"{GATEWAY_URL}/api/approvals/{approval_id}/reject",
                                     headers={"Authorization": authorization}, json={"note": request.note})
    if response.status_code >= 400:
        raise HTTPException(response.status_code, "거부할 수 없습니다. 이미 처리됐거나 만료된 요청인지 확인하세요.")
    return response.json()


class ApprovalWindow(StrictModel):
    window_minutes: Literal[0, 10, 30] = 30


@app.post("/approvals/{approval_id}/approve")
async def approve(approval_id: UUID, request: ApprovalWindow | None = None, authorization: str | None = Header(default=None)):
    user = await current_identity(authorization)
    if "admin" not in user["roles"]:
        raise HTTPException(403, "관리자 계정이 필요합니다.")
    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.post(f"{GATEWAY_URL}/api/approvals/{approval_id}/approve", headers={"Authorization": authorization},
                                     json=(request or ApprovalWindow()).model_dump())
    if response.status_code >= 400:
        raise HTTPException(response.status_code, "승인할 수 없습니다. 이미 처리됐거나 만료된 요청인지 확인하세요.")
    return response.json()


# ── generic Gateway API proxy for the Console ────────────────────────────────
# The Console lives on :8000 and the Gateway API on :8080; the browser's CSP allows
# only same-origin requests. The proxy forwards the caller's own bearer token, so
# every authorisation decision stays with the Gateway. Only these prefixes pass.
GATEWAY_PROXY_PREFIXES = ("overview", "latency", "activity", "registry", "health", "termination/", "approvals/",
                          "catalog/", "enforcement", "monitor/", "audit/", "policy/", "endpoint/",
                          "supply-chain/", "risk-catalog", "lab/", "dispatch-intents", "suspensions", "user-suspensions/", "org-suspensions", "ops/",
                          "provisional/settings", "provisional/preapprovals")
# Several Gateway read APIs are open to any authenticated caller; the Console adds
# ── Source MCP revisions (stage 2): the same server ID, a new upstream commit ────────────────────────────────
# Here and not in the Gateway: adopting and rolling back re-sign the server's manifest, and the key is only here.

class RevisionAdoption(StrictModel):
    reason: str = Field(min_length=4, max_length=500)
    accepted_risks: dict[str, str] = Field(default_factory=dict, max_length=200)


class RevisionReason(StrictModel):
    reason: str = Field(min_length=4, max_length=500)


class RevisionWatchMode(StrictModel):
    mode: Literal["tags", "head"]


@app.get("/api/registry/revisions/pending")
async def revisions_pending(user: dict = Depends(admin_caller)):
    from . import upstream_watch
    return await upstream_watch.pending()


@app.get("/api/registry/servers/{server_id}/revisions")
async def server_revisions(server_id: str, user: dict = Depends(admin_caller)):
    from . import upstream_watch
    try:
        return await upstream_watch.server_view(server_id)
    except LookupError as exc:
        raise HTTPException(404, "승인되어 운영 중인 소스 서버가 아닙니다.") from exc


@app.post("/api/registry/servers/{server_id}/revisions/check")
async def check_revisions(server_id: str, user: dict = Depends(admin_caller)):
    from . import source_revisions
    return await source_revisions.check(server_id, user["principal"])


@app.post("/api/registry/servers/{server_id}/revisions/watch")
async def set_revision_watch(server_id: str, request: RevisionWatchMode, user: dict = Depends(admin_caller)):
    from . import upstream_watch
    try:
        return await upstream_watch.set_mode(server_id, request.mode, user["principal"])
    except LookupError as exc:
        raise HTTPException(404, "승인되어 운영 중인 소스 서버가 아닙니다.") from exc


@app.post("/api/registry/servers/{server_id}/revisions/{rev}/adopt")
async def adopt_revision(server_id: str, rev: int, request: RevisionAdoption, authorization: str | None = Header(default=None),
                         user: dict = Depends(admin_caller)):
    from . import source_revisions
    async with INTAKE_APPROVAL_LOCK:
        return await source_revisions.adopt(server_id, rev, request.reason.strip(), request.accepted_risks, user, authorization)


@app.post("/api/registry/servers/{server_id}/revisions/{rev}/reject")
async def reject_revision(server_id: str, rev: int, request: RevisionReason, user: dict = Depends(admin_caller)):
    from . import source_revisions
    return await source_revisions.reject(server_id, rev, request.reason.strip(), user)


@app.post("/api/registry/servers/{server_id}/revisions/{rev}/rollback")
async def rollback_revision(server_id: str, rev: int, request: RevisionReason, authorization: str | None = Header(default=None),
                            user: dict = Depends(admin_caller)):
    from . import source_revisions
    async with INTAKE_APPROVAL_LOCK:
        return await source_revisions.rollback(server_id, rev, request.reason.strip(), user, authorization)


# the role boundary here so an employee's session cannot read the organisation's
# registry, policy ledger or endpoint inventory through it.
EMPLOYEE_PROXY_PREFIXES = ("activity", "health")


@app.api_route("/gw/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def gateway_passthrough(path: str, request: Request, authorization: str | None = Header(default=None)):
    if not path.startswith(GATEWAY_PROXY_PREFIXES) or ".." in path:
        raise HTTPException(404, "Console이 중계하지 않는 경로입니다.")
    user = await current_identity(authorization)
    if "admin" not in user["roles"] and not path.startswith(EMPLOYEE_PROXY_PREFIXES):
        raise HTTPException(403, "관리자만 볼 수 있는 화면입니다.")
    body = await request.body()
    try:
        client = connections.shared("gateway", lambda: httpx.AsyncClient(timeout=120))
        response = await client.request(
            request.method, f"{GATEWAY_URL}/api/{path}", params=dict(request.query_params),
            content=body or None, headers={"Authorization": authorization or "",
                                           "Content-Type": request.headers.get("content-type", "application/json")})
    except httpx.HTTPError as exc:
        raise HTTPException(503, "게이트웨이에 연결할 수 없습니다. 잠시 후 다시 시도하세요.") from exc
    forwarded = {name: response.headers[name] for name in ("X-Account-Status", "X-Registry-SHA256") if name in response.headers}
    return Response(response.content, status_code=response.status_code,
                    media_type=response.headers.get("content-type", "application/json"),
                    headers=forwarded or None)
