"""Approved local MCP servers run on the caller's own device.

The gateway keeps one decision path: execute_call judges the call exactly as for a remote
server, and only the transport differs. Each MCP message becomes a row here that the
device's root runner takes over its own outbound long-poll, so the device opens no port and
the managed account never touches the container engine.
"""
from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import json
import os
import posixpath
import re
import uuid
import weakref
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from mcp import types
from psycopg.types.json import Jsonb
from pydantic import ValidationError

from . import db

PREFIX = "local:"
UTC = timezone.utc
# Within a worker, wake a long poll as soon as the corresponding transaction commits.
# Other workers, restarts and cancellations still use the same bounded database poll.
_waiters = weakref.WeakValueDictionary()


def _listen(kind, identity):
    key = (asyncio.get_running_loop(), kind, identity)
    waiter = _waiters.get(key)
    if waiter is None:
        waiter = asyncio.Event()
        _waiters[key] = waiter
    return waiter


def _notify(kind, identity):
    waiter = _waiters.pop((asyncio.get_running_loop(), kind, identity), None)
    if waiter is not None:
        waiter.set()


async def _wait_for_commit(waiter, seconds):
    try:
        await asyncio.wait_for(waiter.wait(), timeout=seconds)
    except asyncio.TimeoutError:
        pass



POLL_SECONDS = 0.05
MAX_RESULT_BODY = 262144
MAX_PARAMS_BYTES = int(os.getenv("LOCAL_PARAMS_MAX_BYTES", "65536"))
# Stored-state ceilings. Defaults are the reviewed values; a deployment value can set the configured boundary.
ACTIVE_TOTAL_LIMIT = int(os.getenv("LOCAL_JOBS_PENDING_MAX", "64"))
ROW_LIMIT = int(os.getenv("LOCAL_JOBS_ROWS_MAX", "10000"))
RESULT_STORE_BYTES = int(os.getenv("LOCAL_RESULTS_STORE_MAX_BYTES", str(64 * 1024 * 1024)))
CLAIM_SECONDS = 5
# 각 호출마다 프로세스를 새로 띄운다: JVM 서버는 기동에 시간이 걸려 도구 실행 시간을 확보해야 한다.
# 철회·정지는 실행기가 0.2초마다 제어를 확인해 끊으므로 이 값은 정지 지연이 아니라 한 호출의 상한이다.
RUN_SECONDS = 60
PREPARE_SECONDS = 180
SOURCE_PREPARE_SECONDS = 1800
QUEUE_LIMIT = 8
ACTIVE_LIMIT = 1
RATE_LIMIT = 30
RETENTION_SECONDS = 300
evidence_context = contextvars.ContextVar("local_job_evidence", default=None)
transport_context = contextvars.ContextVar("local_job_transport", default={})


IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}$")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
# Loader and interpreter hooks would let a manifest run code the image does not contain.
ENV_DENIED = re.compile(r"^(LD_|DYLD_|PYTHON|NODE_OPTIONS$|NODE_PATH$|SYSTEMROOT$|WINDIR$|COMSPEC$|PATHEXT$|BASH_ENV$|ENV$|PATH$|HOME$)")
SECRET_ENV_NAME = re.compile(r"(?i)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)")
REASONS = {"local_file": "로컬 파일", "local_tool": "로컬 도구", "device": "장치"}
# A manifest under review during registration, before the server exists in the registry.
registering: contextvars.ContextVar[dict | None] = contextvars.ContextVar("registering", default=None)


class NotStarted(ConnectionError):
    """The device never took the message: nothing ran."""
    def __init__(self, message, policy_id='MCP-CATALOG-001'):
        super().__init__(message)
        self.local_policy=policy_id


class LocalExecutionError(RuntimeError):
    """Only a persisted, inspected device diagnostic may cross the public error boundary."""


# The Windows statuses a local server most often ends with, in words a person can act on.
WINDOWS_STATUS={0xC0000022:' (접근 거부: 격리 실행 환경이 실행 파일이나 폴더를 읽지 못했습니다)',
                0xC0000135:' (필요한 DLL을 찾지 못했습니다)', 0xC0000142:' (프로그램 초기화에 실패했습니다)',
                0xC0000005:' (메모리 접근 위반)', 0xC000013A:' (중지 요청으로 종료됨)', 0xC0000409:' (프로그램이 스스로 중단했습니다)'}


async def failure_message(error, diagnostics=None):
    from . import poisoning, secret_scan
    if diagnostics is None:
        return error
    messages={'permission':'이미지 실행 파일의 권한 때문에 관리 계정으로 실행할 수 없습니다',
              'exited':'로컬 MCP가 종료되었습니다',
              'timeout':'로컬 MCP 준비 또는 실행 기한이 지났습니다',
              'failed':'로컬 MCP 실행을 완료하지 못했습니다',
              'contract':'엔드포인트의 도구 계약이 승인값과 달라 실행하지 않았습니다',
              'isolation':'격리 실행 환경을 준비하지 못해 로컬 MCP를 시작하지 않았습니다. 관리자에게 알려 주세요'}
    message=messages.get(diagnostics.get('kind'),messages['failed'])
    code=diagnostics.get('exit_code')
    if type(code) is int and 0<=code<=255:
        message+=f' · 종료 코드 {code}'
    elif type(code) is int and code>255:
        # A Windows process that the system stopped reports an NTSTATUS value (QA-SA-018).
        message+=f' · 종료 코드 {code:#010x}'+WINDOWS_STATUS.get(code & 0xFFFFFFFF,'')
    async def inspected(text):
        text=''.join(c for c in text if c in '\n\t' or ord(c)>=32 and ord(c)!=127)
        # Diagnostics also reach MCP callers; keep the existing output inspection boundary.
        try:
            text='[오류 본문 숨김]' if poisoning.result_findings(text) else await secret_scan.redact_error(text)
        except Exception:
            text='[오류 본문 숨김]'
        return '[비밀 숨김]' if text==secret_scan.ERROR_REDACTED else text
    # The MCP's own error first: it names the cause, while stderr may contain only a start banner.
    for key,label in (('mcp_error','MCP 오류'),('stderr_tail','표준 오류')):
        value=diagnostics.get(key)
        if isinstance(value,str) and value:
            message+=f' · {label}: '+await inspected(value)
    return message[:500]


def manifest_errors(manifest: dict, server_id: str) -> list[str]:
    """The same rules the device runner applies again before it starts anything."""
    errors = []
    if set(manifest) - {"approval", "source"} != {"server_id", "image", "command", "mounts", "env", "reason"}:
        return ["매니페스트 항목은 server_id·image·command·mounts·env·reason만 허용합니다."]
    if manifest["server_id"] != server_id:
        errors.append("매니페스트의 서버 id가 등록 id와 다릅니다.")
    if "source" in manifest:
        from .local_sources import source_errors
        errors += source_errors(manifest["source"])
        if manifest["image"] or manifest["mounts"]:
            errors.append('프로세스 실행에는 이미지와 마운트를 지정할 수 없습니다.')
    elif not isinstance(manifest["image"], str) or not IMAGE.fullmatch(manifest["image"]):
        errors.append("이미지는 sha256 digest로 고정해야 합니다.")
    command = manifest["command"]
    if not isinstance(command, list) or len(command) > 32 or not all(
            isinstance(a, str) and 0 < len(a) <= 512 and chr(0) not in a for a in command):
        errors.append("명령은 문자열 목록(32개 이하)이어야 합니다.")
    mounts = manifest["mounts"]
    if not isinstance(mounts, list) or len(mounts) > 8:
        errors.append("마운트는 8개 이하 목록이어야 합니다.")
    else:
        for item in mounts:
            path = item.get("path") if isinstance(item, dict) else None
            parts = path.split("/") if isinstance(path, str) else []
            if (not isinstance(item, dict) or set(item) != {"path", "mode"} or item["mode"] not in {"ro", "rw"} or not path
                    or path.startswith("/") or posixpath.normpath(path) != path
                    or any(p in {"", ".", ".."} or p.startswith(".") for p in parts)):
                errors.append(f"마운트 경로는 홈 아래 점으로 시작하지 않는 상대 경로만 허용합니다: {path!r}")
    env = manifest["env"]
    if not isinstance(env, dict) or len(env) > 32 or not all(
            ENV_NAME.fullmatch(k) and not ENV_DENIED.match(k) and isinstance(v, str) and len(v) <= 256
            for k, v in env.items()):
        errors.append("환경 변수 이름·값이 허용 범위를 벗어났습니다.")
    reason = manifest["reason"]
    if (not isinstance(reason, dict) or reason.get("kind") not in REASONS
            or not isinstance(reason.get("text"), str) or not 10 <= len(reason["text"].strip()) <= 500):
        errors.append("로컬 실행이 필요한 이유(로컬 파일·로컬 도구·장치)와 설명이 필요합니다.")
    return errors


def secret_env_names(env) -> list[str]:
    """Names of environment variables whose value looks like a credential. A warning for the reviewer, never a refusal."""
    from . import classify
    found = []
    for name, value in (env or {}).items() if isinstance(env, dict) else []:
        if not isinstance(value, str):
            continue
        shaped = any(re.search(pattern, value) for pattern in classify.SECRET_PATTERNS.values())
        named = bool(SECRET_ENV_NAME.search(name)) and len(value) >= 8 and not value.startswith(("$", "{{", "<"))
        if shaped or named:
            found.append(name)
    return sorted(found)


def approval_window(manifest: dict) -> tuple[int, datetime]:
    try:
        approval = manifest["approval"]
        generation = approval["generation"]
        expires = datetime.fromisoformat(approval["expires_at"])
        if type(generation) is not int or generation < 1 or expires.tzinfo is None or expires <= datetime.now(UTC):
            raise ValueError
        return generation, expires
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("만료되지 않은 승인 서명 세대가 필요합니다.") from exc


def mirror_image(image: str, mirrors: list[str]) -> bool:
    return bool(IMAGE.fullmatch(image) and any(image.startswith(m.rstrip('/') + '/') for m in mirrors if m))


def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def validate_params(params: dict) -> None:
    try:
        size = len(canonical(params))
    except (TypeError, ValueError) as exc:
        raise NotStarted("로컬 실행 요청 인자를 직렬화할 수 없습니다.", "P-RATE-003") from exc
    if size > MAX_PARAMS_BYTES:
        raise NotStarted("로컬 실행 요청 인자가 크기 상한을 넘었습니다.", "P-RATE-003")


def verify(manifest: dict, signature: str) -> bool:
    """The gateway checks the approver's signature too, but the device trusts only its pinned key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    # A PEM in an env file arrives on one line with literal \n separators.
    pem = os.getenv("LOCAL_MANIFEST_PUBKEY", "").replace("\\n", "\n").strip()
    if not pem:
        raise ValueError("로컬 실행 매니페스트 서명 검증 키가 구성되지 않았습니다.")
    try:
        load_pem_public_key(pem.encode()).verify(base64.b64decode(signature, validate=True), canonical(manifest))
    except (InvalidSignature, ValueError):
        return False
    return True


ACTIVE_PC = """SELECT endpoint_id FROM endpoint_agents WHERE status='active' AND managed_state='active'
           AND (local_uid IS NOT NULL OR detail->>'local_sid' IS NOT NULL)"""


async def applicant_device(token: str, intake_id: str) -> str:
    """The contract is observed where the applicant will run it: their active managed PC. An administrator who
    applies without a PC of their own (root) has it observed on an active employee PC, where the approved server
    runs anyway once employees use it."""
    admin = await db.fetch_one("SELECT 1 FROM principals WHERE token=%s AND role='admin'", (token,)) is not None
    bound = await db.fetch_one("SELECT local_observer_device FROM mcp_intake_requests WHERE id=%s", (intake_id,))
    if bound and bound.get("local_observer_device"):
        try:
            device = await _device(bound["local_observer_device"])
        except NotStarted:
            device = None  # 키트 재설치로 장치가 바뀌었다. 신청자의 현재 장치로 다시 묶는다(새 서명 세대로 관찰).
        if device:
            if device["owner_token"] != token and not admin:
                raise ValueError("관찰 엔드포인트의 소유자가 신청자와 다릅니다.")
            return device["endpoint_id"]
    row = await db.fetch_one(ACTIVE_PC + " AND owner_token=%s ORDER BY heartbeat_at DESC NULLS LAST LIMIT 1", (token,))
    if not row and admin:
        row = await db.fetch_one(ACTIVE_PC + " ORDER BY heartbeat_at DESC NULLS LAST LIMIT 1")
    if not row:
        raise ValueError("신청자의 활성 관리형 PC가 없어 로컬 실행 계약을 확인할 수 없습니다."
                         if not admin else "활성 관리형 PC가 한 대도 없어 로컬 실행 계약을 확인할 수 없습니다. 직원 PC를 연결하세요.")
    bound = await db.fetch_one(
        """UPDATE mcp_intake_requests SET local_observer_device=%s WHERE id=%s RETURNING local_observer_device""",
        (row["endpoint_id"], intake_id))
    return bound["local_observer_device"]


def local_block(manifest: dict, signature: str, observer_device: str, server_id: str) -> dict:
    errors = manifest_errors(manifest, server_id)
    if errors:
        raise ValueError(" / ".join(errors))
    if not verify(manifest, signature):
        raise ValueError("매니페스트 서명이 승인 키와 맞지 않습니다.")
    return {"manifest": manifest, "signature": signature, "observer_device": observer_device,
            "manifest_sha256": hashlib.sha256(canonical(manifest)).hexdigest(), "image_signature": "확인 안 됨"}


async def approve_manifest(local: dict, intake_id: str, *, observed: bool = False) -> dict:
    """The review pins the observer and signed generation; a withdrawn generation cannot be revived."""
    generation, expires = approval_window(local["manifest"])
    mirrors = [m.strip() for m in os.getenv("LOCAL_IMAGE_MIRRORS", "").split(',') if m.strip()]
    if "source" not in local["manifest"] and not mirror_image(local["manifest"]["image"], mirrors):
        raise ValueError("사전 반입한 내부 미러 digest 이미지만 허용합니다.")
    async with db.transaction() as connection:
        await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ('local-approval:' + local['manifest']['server_id'],))
        if "source" in local['manifest']:
            from . import local_sources
            row = await (await connection.execute("SELECT * FROM mcp_intake_requests WHERE id=%s FOR SHARE", (intake_id,))).fetchone()
            if not row or local['manifest']['source'] != local_sources.source_for(row):
                raise ValueError('검증한 승인 소스가 아닙니다.')
        old = await (await connection.execute("SELECT * FROM local_approvals WHERE server_id=%s FOR UPDATE",
                                             (local['manifest']['server_id'],))).fetchone()
        if old and (generation < old['signature_generation'] or
                    (generation == old['signature_generation'] and
                     (old['revoked'] or old['manifest_sha256'] != local['manifest_sha256'] or
                      old['observer_device'] != local['observer_device'] or str(old['intake_id']) != str(intake_id)))):
            raise ValueError("철회되었거나 이전 세대의 매니페스트입니다.")
        await connection.execute(
            """INSERT INTO local_approvals(server_id,intake_id,observer_device,manifest_sha256,signature_generation,expires_at,observed)
               VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(server_id) DO UPDATE SET
                 intake_id=EXCLUDED.intake_id,observer_device=EXCLUDED.observer_device,
                 manifest_sha256=EXCLUDED.manifest_sha256,signature_generation=EXCLUDED.signature_generation,
                 expires_at=EXCLUDED.expires_at,observed=EXCLUDED.observed,revoked=false,
                 policy_generation=local_approvals.policy_generation+1""",
            (local['manifest']['server_id'],intake_id,local['observer_device'],local['manifest_sha256'],generation,expires,observed))
        if old and generation>old['signature_generation']:
            await connection.execute("DELETE FROM local_run_stops WHERE server_id=%s AND user_token='' AND device_id=''",
                                     (local['manifest']['server_id'],))
    return local


def server_of(endpoint: str | None) -> str | None:
    value = (endpoint or "").strip()
    return value[len(PREFIX):] if value.startswith(PREFIX) and value[len(PREFIX):] else None


# Renewal moves only the deadline of an approval; it is not a change of what the job may do.
RENEWAL_FIELDS = ('valid_until', 'approval_days')
# Who else may use the server, who is stopped and how units are named change no job's control: each job's own
# person is judged in authorized() (audience, unit, stops) at admission, start and every lease renewal.
PEOPLE_FIELDS = ('allowed_principals', 'allowed_org_ids', 'withheld_principals', 'allowed_departments')


def control_generation(server_id: str) -> str:
    """What a job's own server may do: its registration (renewal aside), the reviewed catalog and policy capabilities.

    Hash only the relevant control so another server's registration or renewal does not stop this job."""
    from . import pac, registry
    reviewed = registry.CATALOG_PATH.read_bytes() if registry.CATALOG_PATH.exists() else b''
    spec = {key: value for key, value in (registry.server(server_id) or {}).items() if key not in RENEWAL_FIELDS + PEOPLE_FIELDS}
    return hashlib.sha256(canonical({'catalog': hashlib.sha256(reviewed).hexdigest(), 'server': spec,
                                     'capabilities': pac.capabilities()})).hexdigest()


async def _device(device_id: str | None) -> dict:
    device = await db.fetch_one("SELECT * FROM endpoint_agents WHERE endpoint_id=%s", (device_id,)) if device_id else None
    # Windows는 platform 열이 아니라 local_sid로 안다: 관측기 등록 보고가 platform을 「Windows 11」로 덮어쓸 수 있다(managed_platform).
    if not device or device["status"] != "active" or device["managed_state"] != "active" or not (device.get("local_uid") or (device.get("detail") or {}).get("local_sid")):
        raise NotStarted("로컬 실행을 맡을 활성 관리형 엔드포인트가 없습니다.")
    if not device.get('heartbeat_at') or (datetime.now(UTC)-device['heartbeat_at']).total_seconds() >= 180:
        raise NotStarted("엔드포인트 점검 보고가 만료됐습니다.")
    return device


async def _device_control(device: dict) -> str:
    """A job is bound to the control in force, not to the server list: an approval elsewhere keeps it."""
    from . import endpoint_plane
    return (await endpoint_plane.managed_policy(device))['control_hash']


async def _read_conversation(connection, device, server, local, method, params, allowed):
    """Only a real, live MCP conversation may keep a read-only source process."""
    from . import upstream_sessions
    conversation = upstream_sessions.downstream.get()
    manifest = local["manifest"]
    if (not conversation or method != "tools/call" or not manifest.get("source")
            or not allowed["observed"] or allowed["handover"] or manifest.get("env")
            or conversation[1] != transport_context.get().get("jti")):
        return None
    digest = hashlib.sha256(conversation[0].encode()).hexdigest()
    permitted = await (await connection.execute("""
        SELECT 1 FROM mcp_client_sessions c JOIN mcp_tools t ON t.server_id=c.server_id
        WHERE c.session_hash=%s AND c.principal=%s AND c.device_id=%s AND c.server_id=%s
          AND c.token_jti=%s AND c.terminated_at IS NULL AND t.name=%s AND t.enabled AND t.action='r'
        """, (digest, device["owner_token"], device["endpoint_id"], server, conversation[1], params["name"]))).fetchone()
    return digest if permitted else None


async def exchange(device_id: str, local: dict, method: str, params: dict, timeout: float, *, handover: bool = True) -> dict:
    from . import db_outage
    if db_outage.active.get() is not None:
        # A call allowed while the database is down: its queue is in this process (db_outage).
        return await db_outage.local_exchange(device_id, local, method, params, timeout)
    validate_params(params)
    device = await _device(device_id)
    control = await _device_control(device)
    principal=transport_context.get().get('_principal')
    if (principal is not None and principal!=device['owner_token']) or (method=='tools/call' and principal is None):
        raise NotStarted('전송 신원과 실행 엔드포인트 소유자가 다릅니다.')
    if handover:
        local = await handover_local(device, local)
    approval_window(local['manifest'])
    job = str(uuid.uuid4())
    run_timeout = min(timeout, RUN_SECONDS)
    # Registration's HTTP proxy already reserves 240 seconds for the first image. Ordinary
    # calls/checks keep their caller's total timeout (and therefore their reservation bound).
    prepare_timeout=0
    if method=='initialize':
        prepare_timeout=(SOURCE_PREPARE_SECONDS if 'source' in local['manifest'] else PREPARE_SECONDS) if registering.get() else min(PREPARE_SECONDS,max(0,timeout-run_timeout))
    timeout = run_timeout + prepare_timeout
    server = local['manifest']['server_id']
    event = evidence_context.get()
    async with db.transaction() as connection:
        # One small admission transaction bounds all three dimensions, including two devices of one owner.
        await admission_locks(connection,device,server)
        await lock_execution(connection,{'user_token':device['owner_token'],'device_id':device_id,
                                        'server_id':server,'token_jti':transport_context.get().get('jti')})
        await cleanup(connection)
        allowed = await authorized(connection, device, server, local['manifest_sha256'], method)
        if not allowed:
            raise NotStarted("로컬 실행 승인 또는 정책이 변경됐습니다.")
        # A job that arrives while another runs waits in the queue; claim() hands a device one job at a time
        # (ACTIVE_LIMIT). Refusing it here turned a harness's parallel tool calls, and an approval observing the
        # contract while the employee worked, into P-RATE-003.
        for column, value in [('user_token', device['owner_token']), ('device_id',device_id), ('server_id', server)]:
            counts = await (await connection.execute(
                f"""SELECT count(*) FILTER(WHERE state='queued') AS queued,
                     count(*) FILTER(WHERE created_at>clock_timestamp()-interval '60 seconds') AS rate
                     FROM local_jobs WHERE {column}=%s""", (value,))).fetchone()
            if counts['queued'] >= QUEUE_LIMIT or counts['rate'] >= RATE_LIMIT:
                raise NotStarted("로컬 실행 대기열 또는 생성률 상한입니다.", 'P-RATE-003')
        if (await (await connection.execute('SELECT count(*) AS n FROM local_jobs')).fetchone())['n'] >= ROW_LIMIT:
            raise NotStarted("로컬 실행 저장 상한입니다.", 'P-RATE-003')
        if (await (await connection.execute("SELECT count(*) AS n FROM local_jobs WHERE state IN ('queued','claimed')")).fetchone())['n']>=ACTIVE_TOTAL_LIMIT:
            raise NotStarted('로컬 실행 전체 대기열 상한입니다.','P-RATE-003')
        conversation = await _read_conversation(connection, device, server, local, method, params, allowed)
        await connection.execute(
            """INSERT INTO local_jobs(id,device_id,user_token,server_id,manifest_sha256,manifest,signature,method,params,deadline,
                                     policy_generation,device_epoch,device_policy,request_id,token_jti,control_sha256,policy_version,run_seconds,conversation_hash)
               SELECT %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
                 local_execution_policy_version(),%s,%s""",
            (job,device_id,device['owner_token'],server,local['manifest_sha256'],Jsonb(local['manifest']),local['signature'],
             method,Jsonb(params),datetime.now(UTC)+timedelta(seconds=timeout),allowed['policy_generation'],device['device_epoch'],control,
             (event or {}).get('request_id'),transport_context.get().get('jti'),control_generation(server),run_timeout,conversation))
    _notify("device", device_id)
    if event is not None and method=='tools/call':
        # An unreadable job is uncertain until a durable row proves it was never claimed.
        event['upstream_attempted']=True
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        wake = _listen("job", job)
        row = await db.fetch_one("SELECT * FROM local_jobs WHERE id=%s", (job,))
        if row['state'] in ('done','expired') and row.get('stop_requested') and (row.get('error') or row['state']=='expired'):
            # 관리 조치로 멈춘 실행을 시간 초과로 보이게 하면 직원이 이유를 모른 채 재시도한다.
            reason = await stop_reason(row)
            if reason:
                await record_evidence(row, event)
                raise LocalExecutionError(reason)
        if row["state"] == "done":
            await record_evidence(row, event)
            if row["error"]:
                diagnostic=await db.fetch_one("""SELECT evidence->>'failure' AS failure FROM local_job_events
                    WHERE job_id=%s AND evidence ? 'failure' ORDER BY id DESC LIMIT 1""",(job,))
                if diagnostic:
                    raise LocalExecutionError(diagnostic['failure'])
                raise RuntimeError(row["error"])
            return row["result"]
        if row['state'] == 'expired':
            await record_evidence(row,event)
            if row['claimed_at'] is None:
                raise NotStarted("로컬 실행 전에 요청이 취소됐습니다.")
            raise TimeoutError("수령 뒤 로컬 실행 결과를 확인하지 못했습니다.")
        await _wait_for_commit(wake, POLL_SECONDS)
    expired = await db.fetch_one(
        """UPDATE local_jobs SET state='expired',stop_requested=true,finished_at=clock_timestamp()
           WHERE id=%s AND state IN ('queued','claimed') RETURNING *""", (job,))
    row = expired or await db.fetch_one('SELECT * FROM local_jobs WHERE id=%s',(job,))
    await record_evidence(row,event)
    if row['claimed_at'] is None:
        raise NotStarted("엔드포인트가 로컬 실행 요청을 받지 않았습니다.")
    # Taken but unanswered: it may have run. The caller records the outcome as unknown.
    raise TimeoutError("로컬 실행 결과가 기한 안에 오지 않았습니다.")


def remember(row: dict, event: dict | None):
    if event is None:
        return
    view = {key: str(row[key]) if row.get(key) is not None else None for key in
            ('id','request_id','device_id','server_id','method','manifest_sha256','claimed_at','started_at','finished_at','stopped_at','state','result_sha256')}
    if row.get("process_group"):
        view["process_group"] = str(row["process_group"])
    event.setdefault('client', {}).setdefault('local_jobs', []).append(view)
    if row['method'] == 'tools/call':
        # The runner starts its container only after /start succeeds: a job refused before that never ran, so it
        # holds no write reservation and its retry is not a duplicate.
        event['upstream_attempted'] = row.get('started_at') is not None


async def record_evidence(row, event=None, connection=None):
    remember(row,event)
    snapshot={key:str(row[key]) if row.get(key) is not None else None for key in
              ('state','claimed_at','started_at','finished_at','stopped_at','result_sha256','manifest_sha256','method')}
    if row.get('process_group'):
        snapshot['process_group'] = str(row['process_group'])
    execute=connection.execute if connection else db.execute
    await execute('INSERT INTO local_job_events(job_id,request_id,device_id,server_id,evidence) VALUES(%s,%s,%s,%s,%s)',
                  (row['id'],row.get('request_id'),row['device_id'],row['server_id'],Jsonb(snapshot)))


async def cleanup(connection):
    await connection.execute("""UPDATE local_jobs SET state='expired',stop_requested=true,finished_at=clock_timestamp()
        WHERE state IN ('queued','claimed') AND
        (deadline<=clock_timestamp() OR (state='claimed' AND lease_until<=clock_timestamp()))""")
    await connection.execute("""UPDATE local_jobs SET finished_at=clock_timestamp()
        WHERE state='expired' AND finished_at IS NULL""")
    await connection.execute("""INSERT INTO local_job_events(job_id,request_id,device_id,server_id,evidence)
        SELECT j.id,j.request_id,j.device_id,j.server_id,jsonb_build_object('state',j.state,'claimed_at',j.claimed_at,
        'started_at',j.started_at,'finished_at',j.finished_at,'stopped_at',j.stopped_at,'result_sha256',j.result_sha256)
        FROM local_jobs j WHERE j.state IN ('done','expired') AND (j.started_at IS NULL OR j.stopped_at IS NOT NULL)
        AND j.finished_at<clock_timestamp()-make_interval(secs=>%s)
        AND NOT EXISTS(SELECT 1 FROM local_job_events e WHERE e.job_id=j.id)""",(RETENTION_SECONDS,))
    # Operational payloads expire; append-only dispatch/decision evidence is never deleted here.
    await connection.execute("""DELETE FROM local_jobs j WHERE state IN ('done','expired')
        AND (started_at IS NULL OR stopped_at IS NOT NULL)
        AND finished_at<clock_timestamp()-make_interval(secs=>%s)
        AND EXISTS(SELECT 1 FROM local_job_events e WHERE e.job_id=j.id)""", (RETENTION_SECONDS,))


HANDOVER_MINUTES = 30


async def authorized(connection, device, server, digest, method, *, generation=None):
    # The current approval, or during its window the handover of the revision an adoption replaced (source_revisions):
    # a PC that has not yet prepared the new revision keeps running the previous one instead of failing the call.
    # The handover is only as good as the current approval: a revoked one ends it.
    row = await (await connection.execute("""SELECT a.*,s.lifecycle,s.status AS server_status,s.deployment,p.status AS account_status,
        e.managed_state,e.status AS device_status,e.policy_hash,e.device_epoch,e.owner_token,e.local_uid,
        EXISTS(SELECT 1 FROM user_server_suspensions x WHERE x.user_token=e.owner_token
               AND x.server_id=a.server_id AND x.resumed_at IS NULL) AS suspended,
        EXISTS(SELECT 1 FROM org_server_suspensions x WHERE x.org_unit_id=p.org_unit_id
               AND x.server_id=a.server_id AND x.resumed_at IS NULL) AS org_suspended,
        (NOT EXISTS(SELECT 1 FROM server_org_audiences g WHERE g.server_id=a.server_id)
         OR EXISTS(SELECT 1 FROM server_org_audiences g WHERE g.server_id=a.server_id AND g.org_unit_id=p.org_unit_id)) AS org_permitted,
        EXISTS(SELECT 1 FROM local_run_stops x WHERE (x.server_id='' OR x.server_id=a.server_id)
               AND (x.user_token='' OR x.user_token=e.owner_token) AND (x.device_id='' OR x.device_id=e.endpoint_id)) AS stopped,
        EXISTS(SELECT 1 FROM disposal_blocks x WHERE x.server_id=a.server_id AND x.kind IN ('server','credential')) AS disposed,
        EXISTS(SELECT 1 FROM local_manifest_revocations r WHERE r.server_id=a.server_id
               AND r.signature_generation>=a.signature_generation) AS withdrawn
        FROM (SELECT server_id,intake_id,observer_device,manifest_sha256,signature_generation,policy_generation,expires_at,
                     revoked,observed,false AS handover FROM local_approvals WHERE server_id=%s AND manifest_sha256=%s
              UNION ALL
              SELECT h.server_id,h.intake_id,h.observer_device,h.manifest_sha256,h.signature_generation,h.policy_generation,
                     h.expires_at,c.revoked,h.observed,true AS handover FROM local_approval_handover h
                JOIN local_approvals c ON c.server_id=h.server_id
               WHERE h.server_id=%s AND h.manifest_sha256=%s AND h.until>clock_timestamp()) a
        JOIN endpoint_agents e ON e.endpoint_id=%s JOIN principals p ON p.token=e.owner_token
        JOIN mcp_intake_requests i ON i.id=a.intake_id AND i.local_observer_device=a.observer_device
             -- 원클릭 승인은 승인 전에 신청자 PC에서 계약을 관찰한다. 운영 실행은 아래 observed·OPERATING 조건이 막는다.
             AND (i.status='APPROVED' OR (NOT a.observed AND i.status IN ('HOLD','VALIDATED')))
        LEFT JOIN mcp_servers s ON s.id=a.server_id WHERE a.server_id=%s
        AND EXISTS(SELECT 1 FROM policy_versions WHERE status='ACTIVE')""",
        (server, digest, server, digest, device['endpoint_id'], server))).fetchone()
    if not row or row['revoked'] or row['withdrawn'] or row['expires_at']<=datetime.now(UTC) or row['manifest_sha256']!=digest:
        return None
    if (row['account_status']!='active' or row['device_status']!='active' or row['managed_state']!='active'
            or row['suspended'] or row['org_suspended'] or not row['org_permitted']
            or row['stopped'] or row['disposed'] or row['policy_hash']!=device['policy_hash']
            or row['device_epoch']!=device['device_epoch'] or row['owner_token']!=device['owner_token']
            or row['local_uid']!=device['local_uid'] or (generation is not None and row['policy_generation']!=generation)):
        return None
    from . import registry
    spec = registry.server(server) or {}
    # The owner's own place in the audience, now (a unit audience was judged from the database above).
    if (row['observed'] and spec.get('intake_id') and not spec.get('allowed_org_ids')
            and not registry.permits(registry.allowed_principals(server), row['owner_token'])):
        return None
    if row['observed']:
        return row if row['lifecycle']=='OPERATING' and row['server_status'] in ('READY','DRIFT') else None
    # 솔루션 실행기로 등록됐다 멈춘 서버의 엔드포인트 실행 재승인: 승인 전 관찰만 같은 관찰 PC에서 허용한다.
    reapproval = row['server_status'] == 'DISABLED' and (row['deployment'] or '') != 'local'
    if row['lifecycle'] is not None and (row['lifecycle']!='OPERATING'
                                         or (row['server_status'] not in ('PENDING','READY','DRIFT') and not reapproval)):
        return None
    return row if method in ('initialize','tools/list') and row['observer_device']==device['endpoint_id'] else None


async def handover_local(device: dict, local: dict) -> dict:
    """The manifest this PC runs now: the current one, or the handover while the PC has not reported the current one
    prepared and the window is open. Registration and discovery (their own server IDs) never have a handover."""
    server = local['manifest']['server_id']
    row = await db.fetch_one(
        """SELECT h.local FROM local_approval_handover h JOIN local_approvals c ON c.server_id=h.server_id
            WHERE h.server_id=%s AND c.manifest_sha256=%s AND NOT c.revoked AND h.until>clock_timestamp()
              AND NOT EXISTS(SELECT 1 FROM local_prepared p WHERE p.device_id=%s AND p.server_id=h.server_id
                               AND p.manifest_sha256=c.manifest_sha256)""",
        (server, local['manifest_sha256'], device['endpoint_id']))
    return row['local'] if row else local


async def open_handover(server_id: str, previous: dict, *, minutes: int = HANDOVER_MINUTES) -> None:
    """Keep the replaced revision's approval for `minutes` (called before the new manifest is approved)."""
    old = await db.fetch_one("SELECT * FROM local_approvals WHERE server_id=%s", (server_id,))
    if not old or old['revoked'] or old['manifest_sha256'] != previous.get('manifest_sha256'):
        return
    await db.execute(
        """INSERT INTO local_approval_handover(server_id,intake_id,observer_device,manifest_sha256,signature_generation,
                                               policy_generation,expires_at,observed,local,until)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,clock_timestamp()+make_interval(mins=>%s))
           ON CONFLICT (server_id) DO UPDATE SET intake_id=EXCLUDED.intake_id,observer_device=EXCLUDED.observer_device,
             manifest_sha256=EXCLUDED.manifest_sha256,signature_generation=EXCLUDED.signature_generation,
             policy_generation=EXCLUDED.policy_generation,expires_at=EXCLUDED.expires_at,observed=EXCLUDED.observed,
             local=EXCLUDED.local,until=EXCLUDED.until""",
        (server_id, old['intake_id'], old['observer_device'], old['manifest_sha256'], old['signature_generation'],
         old['policy_generation'], old['expires_at'], old['observed'],
         Jsonb({k: previous[k] for k in ('manifest', 'signature', 'manifest_sha256', 'observer_device')}), minutes))


async def close_handover(server_id: str) -> None:
    await db.execute("DELETE FROM local_approval_handover WHERE server_id=%s", (server_id,))


async def record_prepared(device: dict, server_id: str, digest: str) -> bool:
    """A PC says it holds the approved source of this manifest, installed. Only the current or handover manifest counts."""
    known = await db.fetch_one(
        """SELECT 1 FROM local_approvals WHERE server_id=%s AND manifest_sha256=%s
           UNION ALL SELECT 1 FROM local_approval_handover WHERE server_id=%s AND manifest_sha256=%s""",
        (server_id, digest, server_id, digest))
    if not known:
        return False
    await db.execute(
        """INSERT INTO local_prepared(device_id,server_id,manifest_sha256) VALUES (%s,%s,%s)
           ON CONFLICT (device_id,server_id) DO UPDATE SET manifest_sha256=EXCLUDED.manifest_sha256,prepared_at=clock_timestamp()""",
        (device['endpoint_id'], server_id, digest))
    return True


class LocalClient:
    """The subset of the SDK client _call_upstream and discovery use."""

    def __init__(self, device_id: str, local: dict, timeout: float, *, discovery: bool = True):
        self.device_id, self.local, self.timeout = device_id, local, timeout
        self.discovery = discovery
        self.protocol_version = None
        self.server_info = None
        self.reused = False

    def bind_evidence(self, event, claims=None):
        self.event = event
        self.claims=claims or {}
        event.setdefault('client',{})['local_execution']=True

    async def _send(self, method: str, params: dict) -> dict:
        token = evidence_context.set(getattr(self, 'event', None))
        transport = transport_context.set({**getattr(self,'claims',{}),'_principal':getattr(self,'principal',None)})
        try:
            # Observation (catalog refresh, registration) always reads the current revision: a handover answer would
            # report the replaced server version and hold the server under POL-O-09. Calls may run the handover.
            return await exchange(self.device_id, self.local, method, params, self.timeout, handover=not self.discovery)
        finally:
            evidence_context.reset(token)
            transport_context.reset(transport)

    # A call's own container initializes and checks the approved contract (description, input and output
    # schema hashes, protocol) on the device before it calls (local-runner execute_job). Answering a call's
    # initialize and tools/list from that approval here avoids two container starts per call, preserving time for execution.
    # Observation still asks the server.
    async def start(self) -> None:
        if not self.discovery:
            from . import registry
            self.protocol_version = registry.pinned_protocol(self.local["manifest"]["server_id"])
            self.server_info = types.Implementation(name="", version="")
            return
        hello = await self._send("initialize", {})
        self.protocol_version = hello.get("protocolVersion")
        self.server_info = types.Implementation.model_validate(hello.get("serverInfo") or {"name": "", "version": ""})

    async def list_tools(self, cursor=None, **_):
        if not self.discovery:
            from . import db_outage
            outage = db_outage.active.get()
            if outage is not None:
                rows = sorted((t for t in outage["snapshot"].get("tools") or []
                               if t["server_id"] == self.local["manifest"]["server_id"]), key=lambda t: t["name"])
            else:
                rows = await db.fetch_all("SELECT name, description, input_schema, output_schema FROM mcp_tools"
                                          " WHERE server_id=%s AND enabled ORDER BY name", (self.local["manifest"]["server_id"],))
            return types.ListToolsResult.model_validate({"tools": [
                {"name": r["name"], "description": r["description"], "inputSchema": r["input_schema"],
                 **({"outputSchema": r["output_schema"]} if r["output_schema"] is not None else {})} for r in rows]})
        return types.ListToolsResult.model_validate(await self._send("tools/list", {"cursor": cursor} if cursor else {}))

    async def call_tool(self, name: str, arguments: dict):
        from .output_contract import WireRejected
        if getattr(self,'event',None) is not None:
            self.event['upstream_attempted']=False
        result = await self._send("tools/call", {"name": name, "arguments": arguments})
        try:
            return types.CallToolResult.model_validate(result)
        except ValidationError as exc:
            raise WireRejected("도구 응답이 협상된 출력 형식과 일치하지 않습니다.") from exc


@asynccontextmanager
async def session(endpoint: str, timeout: float, device_id: str | None, *, discovery: bool, principal=None):
    from . import registry
    server_id = server_of(endpoint)
    pending = registering.get()
    local = (pending if discovery and pending and pending["manifest"]["server_id"] == server_id
             else (registry.server(server_id) or {}).get("local") or {})
    if not local.get("manifest_sha256"):
        raise NotStarted("승인된 로컬 실행 매니페스트가 없습니다.")
    # Discovery has no caller; the contract is observed on the device the applicant named. A call
    # runs only on the caller's own device and never falls back to another one.
    target = local.get("observer_device") if discovery else device_id
    if not target:
        raise NotStarted("로컬 실행은 관리형 엔드포인트에서 호출해야 합니다.")
    client = LocalClient(target, local, timeout, discovery=discovery)
    client.principal=principal
    await client.start()
    yield client


# ── device side ──────────────────────────────────────────────────────────────

def same_process(first, next_job):
    """A process never crosses a client, account, policy generation or source version."""
    return (bool(first.get('conversation_hash')) and next_job['method'] == 'tools/call'
            and all(first[k] == next_job[k] for k in (
                "device_id", "user_token", "server_id", "token_jti", "conversation_hash",
                "manifest_sha256", "device_policy", "device_epoch", "policy_version",
                "control_sha256", "policy_generation")))


async def claim(device: dict, wait: float, *, resume=None) -> dict | None:
    loop = asyncio.get_running_loop()
    end = loop.time() + wait
    while True:
        wake = _listen("device", device["endpoint_id"])
        device = await _device(device['endpoint_id'])
        async with db.transaction() as connection:
            await connection.execute("SELECT pg_advisory_xact_lock(hashtext('local:admission'))")
            await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ('local:claim:'+device['endpoint_id'],))
            await cleanup(connection)
            previous = None
            if resume:
                previous = await (await connection.execute("""
                    SELECT j.* FROM local_jobs j JOIN mcp_client_sessions c
                    ON c.session_hash=j.conversation_hash AND c.terminated_at IS NULL
                    WHERE j.id=%s AND j.device_id=%s AND j.state='done' AND j.process_group=j.id
                      AND j.stopped_at IS NULL AND NOT j.stop_requested
                      AND j.started_at>clock_timestamp()-interval '60 seconds'
                      AND NOT EXISTS(SELECT 1 FROM local_jobs x WHERE x.process_group=j.id AND x.stop_requested)
                      AND NOT EXISTS(SELECT 1 FROM local_jobs q WHERE q.state='queued'
                          AND q.device_id<>j.device_id AND (q.user_token=j.user_token OR q.server_id=j.server_id))
                    """, (resume, device['endpoint_id']))).fetchone()
                if not previous:
                    return None
            row = await (await connection.execute(
                """SELECT * FROM local_jobs WHERE device_id=%s AND state='queued' AND deadline>clock_timestamp()
                   AND NOT EXISTS(SELECT 1 FROM local_jobs a WHERE a.device_id=%s AND
                       (a.state='claimed' OR (a.started_at IS NOT NULL AND a.stopped_at IS NULL
                         AND (a.process_group IS NULL OR a.process_group IS DISTINCT FROM %s::uuid))))
                   ORDER BY created_at LIMIT 1""", (device['endpoint_id'],device['endpoint_id'],resume))).fetchone()
            if previous and row and not same_process(previous, row):
                return None
            if row:
                # Lock order: execution locks first, the job row last. The candidate was chosen without a
                # lock, so it is read again under the locks; if it was cancelled or changed meanwhile, nothing is claimed.
                # The per-device claim lock above already serializes claimers, so SKIP LOCKED is not needed.
                await admission_locks(connection,device,row['server_id'])
                await lock_execution(connection,row)
                row = await (await connection.execute(
                    """SELECT * FROM local_jobs WHERE id=%s AND state='queued' AND deadline>clock_timestamp()
                       AND NOT stop_requested AND started_at IS NULL FOR UPDATE""", (row['id'],))).fetchone()
            if row:
                allowed = await authorized(connection,device,row['server_id'],row['manifest_sha256'],row['method'],
                                           generation=row['policy_generation'])
                active = await (await connection.execute("""SELECT count(*) AS n FROM local_jobs WHERE
                   (device_id=%s OR user_token=%s OR server_id=%s) AND
                   (state='claimed' OR (started_at IS NOT NULL AND stopped_at IS NULL
                      AND (process_group IS NULL OR process_group IS DISTINCT FROM %s::uuid)))""",
                   (device['endpoint_id'],device['owner_token'],row['server_id'],resume))).fetchone()
                if active['n']>=ACTIVE_LIMIT:
                    row=None
                elif not allowed or not await current_job(connection,row,device):
                    await connection.execute("UPDATE local_jobs SET state='expired',stop_requested=true,finished_at=clock_timestamp() WHERE id=%s",(row['id'],))
                    row=None
                else:
                    row = await (await connection.execute("""UPDATE local_jobs SET state='claimed',claimed_at=clock_timestamp(),process_group=%s,
                        lease_until=LEAST(deadline,clock_timestamp()+make_interval(secs=>%s)) WHERE id=%s RETURNING *""",
                        (resume,CLAIM_SECONDS,row['id']))).fetchone()
        if row or loop.time() >= end:
            return row and {**row, "id": str(row["id"]), "deadline": row["deadline"].isoformat(),
                            'lease_until':row['lease_until'].isoformat(), 'device_epoch':device['device_epoch'],
                            'account_uid':device['local_uid']}
        await _wait_for_commit(wake, min(0.1, end - loop.time()))


async def lock_execution(connection, row):
    # These locks conflict with every state mutation covered by the database transition guard.
    await connection.execute("SELECT pg_advisory_xact_lock(hashtext('local:policy'))")
    if row.get('token_jti'):
        await connection.execute('SELECT pg_advisory_xact_lock(hashtext(%s))',('local:token:'+str(row['token_jti']),))
    await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))",(row['user_token'],))
    for query,value in [("SELECT id FROM mcp_servers WHERE id=%s FOR SHARE",row['server_id']),
                        ("SELECT token FROM principals WHERE token=%s FOR SHARE",row['user_token']),
                        ("SELECT endpoint_id FROM endpoint_agents WHERE endpoint_id=%s FOR SHARE",row['device_id']),
                        ("SELECT server_id FROM local_approvals WHERE server_id=%s FOR SHARE",row['server_id'])]:
        await connection.execute(query,(value,))


async def admission_locks(connection,device,server):
    await connection.execute("SELECT pg_advisory_xact_lock(hashtext('local:admission'))")
    for scope in sorted(['local:account:'+device['owner_token'],
                         'local:device:'+device['endpoint_id'],'local:server:'+server]):
        await connection.execute('SELECT pg_advisory_xact_lock(hashtext(%s))',(scope,))


async def current_job(connection,row,device):
    from . import disposal
    if await asyncio.to_thread(disposal.blocked, jti=row.get('token_jti'),server_id=row['server_id'],raise_errors=True):
        return False
    policy=await (await connection.execute("SELECT local_execution_policy_version() AS version")).fetchone()
    revoked=await (await connection.execute('SELECT jti FROM agent_revoked_tokens WHERE jti=%s',(row['token_jti'],))).fetchone() if row['token_jti'] else None
    return (policy['version'] is not None and row['policy_version']==policy['version'] and not revoked
            and row['control_sha256']==control_generation(row['server_id'])
            and row['device_epoch']==device['device_epoch'] and await _same_control(row,device,connection=connection))


async def _same_control(row,device,*,connection=None):
    """The job's control is still in force and the device holds it; server-list changes elsewhere keep the job."""
    from . import endpoint_plane
    policy=await endpoint_plane.managed_policy(device,connection=connection)
    return endpoint_plane.control_matches(policy,row['device_policy']) and await endpoint_plane.policy_accepted(device,policy,connection=connection)


async def validate_job(device: dict, job_id: str, *, start=False) -> dict:
    from . import registry
    device = await _device(device['endpoint_id'])
    stop = await db.fetch_one('SELECT stop_requested FROM local_jobs WHERE id=%s AND device_id=%s',
                              (job_id, device['endpoint_id']))
    if stop and stop['stop_requested']:
        raise NotStarted("중지 요청이 기록된 로컬 작업입니다.")
    async with db.transaction() as connection:
        row = await (await connection.execute('SELECT * FROM local_jobs WHERE id=%s AND device_id=%s',
                                              (job_id,device['endpoint_id']))).fetchone()
        if not row:
            raise NotStarted("이 엔드포인트의 요청이 아닙니다.")
        await lock_execution(connection,row)
        # Read the row again under the locks: a /control that arrived with /start would otherwise judge the
        # pre-start row, fail its lease renewal against the started job and stop a healthy run.
        row = await (await connection.execute('SELECT * FROM local_jobs WHERE id=%s AND device_id=%s',
                                              (job_id,device['endpoint_id']))).fetchone()
        allowed = await authorized(connection,device,row['server_id'],row['manifest_sha256'],row['method'],
                                   generation=row['policy_generation'])
        if row.get('process_group'):
            root = await (await connection.execute("""
                SELECT j.* FROM local_jobs j
                JOIN mcp_client_sessions c ON c.session_hash=j.conversation_hash
                    AND c.principal=j.user_token AND c.token_jti=j.token_jti::text
                    AND c.device_id=j.device_id AND c.server_id=j.server_id
                WHERE j.id=%s AND j.process_group=j.id AND j.state='done'
                    AND j.stopped_at IS NULL AND NOT j.stop_requested
                    AND c.terminated_at IS NULL FOR SHARE OF j,c""", (row['process_group'],))).fetchone()
            if not root or not same_process(root, row):
                raise NotStarted("이전 로컬 읽기 연결이 종료되거나 변경됐습니다.")
        # The job was made under the control still in force (current_job). Servers added or removed elsewhere keep
        # the job; a change to its control stops it.
        if (not allowed or row['stop_requested'] or row['state']!='claimed' or row['deadline']<=datetime.now(UTC)
                or row['lease_until']<=datetime.now(UTC) or not await current_job(connection,row,device)):
            raise NotStarted("정책·서명 세대·철회 상태가 바뀌었거나 실행 기한이 지났습니다.")
        if start:
            run_seconds=min(RUN_SECONDS,row['run_seconds'])
            started = await (await connection.execute("""UPDATE local_jobs SET started_at=clock_timestamp(),
                deadline=LEAST(deadline,clock_timestamp()+make_interval(secs=>%s)),
                lease_until=LEAST(deadline,clock_timestamp()+make_interval(secs=>%s))
                WHERE id=%s AND started_at IS NULL AND state='claimed' AND NOT stop_requested
                AND lease_until>clock_timestamp() AND deadline>clock_timestamp() RETURNING *""",
                (run_seconds,run_seconds,job_id))).fetchone()
            if not started:
                raise NotStarted("이미 실행을 시작한 요청입니다. 다시 실행하지 않습니다.")
            row=started
        elif row['started_at'] is None:
            # A renewal is valid only after every authorization/epoch/expiry check above passed.
            renewed=await connection.execute("""UPDATE local_jobs SET lease_until=LEAST(deadline,
                clock_timestamp()+make_interval(secs=>%s)) WHERE id=%s AND state='claimed'
                AND started_at IS NULL AND NOT stop_requested AND lease_until>clock_timestamp()
                AND deadline>clock_timestamp()""",(CLAIM_SECONDS,job_id))
            if renewed.rowcount!=1:
                raise NotStarted('로컬 실행 수령 임대를 갱신하지 못했습니다.')
        spec = registry.server(row['server_id']) or {}
        if allowed['observed'] and not allowed['handover'] and (spec.get('local') or {}).get('manifest_sha256')!=row['manifest_sha256']:
            raise NotStarted("현재 승인 매니페스트와 다릅니다.")
        return {'policy_generation':allowed['policy_generation'],'manifest_sha256':allowed['manifest_sha256'],
                'signature_generation':allowed['signature_generation'],'revoked':False,'lifecycle':allowed['lifecycle'] or 'OBSERVING',
                'device_epoch':device['device_epoch'],'device_policy':row['device_policy'],
                'account_uid':device['local_uid'],
                'policy_version':row['policy_version'],
                'control_sha256':row['control_sha256'],
                'protocol_version':registry.pinned_protocol(row['server_id']) if allowed['observed'] else None,
                'expires_at':allowed['expires_at'].isoformat(),'deadline':row['deadline'].isoformat(),
                'contracts':{t['name']:{'description_sha256':t['approved_description_hash'],'schema_sha256':t['approved_schema_hash'],'output_schema_sha256':t['approved_output_schema_hash'],
                                        'description_clean_sha256':clean_description_hash(t)} for t in await (await connection.execute('SELECT * FROM mcp_tools WHERE server_id=%s AND enabled',(row['server_id'],))).fetchall()} if allowed['observed'] else {}}


def clean_description_hash(tool: dict) -> str | None:
    """Normalize the approved description indentation before comparing its hash.

    Only the stored text that still matches the approved hash is normalized; any other change still refuses.
    """
    import inspect
    text = tool.get('description')
    if not isinstance(text, str) or hashlib.sha256(canonical(text)).hexdigest() != tool.get('approved_description_hash'):
        return None
    return hashlib.sha256(canonical(inspect.cleandoc(text))).hexdigest()


async def process_stopped(device, group):
    """Apply one real stop receipt to all the calls made by this OS process."""
    async with db.transaction() as connection:
        # Serialize the receipt with resume admission. A receipt can never leave
        # a new claimed row pointing at a process already recorded as stopped.
        await connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ('local:claim:'+device['endpoint_id'],))
        rows = await (await connection.execute("""
            UPDATE local_jobs SET stopped_at=clock_timestamp(),
                state=CASE WHEN state='claimed' THEN 'expired' ELSE state END,
                finished_at=COALESCE(finished_at,clock_timestamp())
            WHERE device_id=%s AND process_group=%s AND stopped_at IS NULL RETURNING *
            """, (device['endpoint_id'], group))).fetchall()
        for row in rows:
            await record_evidence(row, connection=connection)
    for row in rows:
        _notify('job', row['id'])
    return len(rows)


async def complete(device: dict, job_id: str, result: dict | None, error: str | None, *, stopped: bool = False, retained=False, isolation=None, diagnostics=None) -> bool:
    if (result is None) == (error is None):
        raise ValueError("결과와 오류 중 하나만 보냅니다.")
    if result is not None and len(json.dumps(result)) > MAX_RESULT_BODY:
        result, error = None, "로컬 실행 결과가 상한을 넘었습니다."
    if stopped == retained or (retained and (error or result is None or result.get('isError'))):
        raise ValueError("컨테이너 정지 확인이 필요합니다.")
    if error is not None and diagnostics is not None:
        error=await failure_message(error,diagnostics)
    if isolation is not None and len(canonical(isolation))>4096:
        raise ValueError('사용자 매핑 증거 상한입니다.')
    async with db.transaction() as connection:
        await connection.execute("SELECT pg_advisory_xact_lock(hashtext('local:results'))")
        stored=await (await connection.execute('SELECT COALESCE(sum(pg_column_size(result)),0) AS bytes FROM local_jobs')).fetchone()
        if result is not None and stored['bytes']+len(canonical(result))>RESULT_STORE_BYTES:
            result,error=None,'로컬 실행 결과 저장 상한입니다.'
        digest = hashlib.sha256(canonical(result if result is not None else {'error':error})).hexdigest()
        row = await (await connection.execute(
        """UPDATE local_jobs SET state=CASE WHEN state='claimed' AND deadline>clock_timestamp() AND NOT stop_requested
                      THEN 'done' ELSE 'expired' END,result=%s,error=%s,result_sha256=%s,
                      finished_at=clock_timestamp(),stopped_at=CASE WHEN %s THEN clock_timestamp() END,
                      process_group=CASE WHEN %s THEN COALESCE(process_group,id) ELSE process_group END
           WHERE id=%s AND device_id=%s AND claimed_at IS NOT NULL AND stopped_at IS NULL AND state<>'done'
             AND (NOT %s OR (conversation_hash IS NOT NULL AND method='tools/call' AND manifest ? 'source'
                         AND state='claimed' AND started_at IS NOT NULL AND NOT stop_requested
                         AND deadline>clock_timestamp())) RETURNING *""",
            (Jsonb(result) if result is not None else None, error and error[:500],digest,stopped,retained,
             job_id,device['endpoint_id'],retained))).fetchone()
        if row:
            await record_evidence(row,connection=connection)
            if diagnostics is not None and error is not None:
                await connection.execute("""INSERT INTO local_job_events(job_id,request_id,device_id,server_id,evidence)
                    VALUES(%s,%s,%s,%s,%s)""",(job_id,row['request_id'],row['device_id'],row['server_id'],Jsonb({'failure':error})))
            if isolation:
                await connection.execute("""INSERT INTO local_job_events(job_id,request_id,device_id,server_id,evidence)
                     VALUES(%s,%s,%s,%s,%s)""",(job_id,row['request_id'],row['device_id'],row['server_id'],Jsonb({'isolation':isolation})))
    if row:
        _notify("job", str(job_id))
    return row is not None


def is_local(server_id: str) -> bool:
    from . import registry
    return bool((registry.server(server_id) or {}).get('local'))


async def stop_reason(row):
    stop = await db.fetch_one("""SELECT server_id,user_token,device_id FROM local_run_stops
        WHERE (server_id='' OR server_id=%s) AND (user_token='' OR user_token=%s) AND (device_id='' OR device_id=%s)
        ORDER BY server_id DESC LIMIT 1""", (row['server_id'], row['user_token'], row['device_id']))
    if not stop:
        return None
    if stop['server_id']:
        return '관리자가 이 MCP 서버의 사용을 중지하거나 등록을 철회해 실행을 멈췄습니다.'
    if stop['device_id']:
        return '이 PC의 연결이 중지되어 실행을 멈췄습니다.'
    return '계정 사용이 중지되어 실행을 멈췄습니다.'


async def quiesce(*, server_id='', user_token='', device_id=''):
    """Close admission first, then require a device stop receipt before the final state transition."""
    if not any((server_id,user_token,device_id)):
        raise ValueError('중지 범위가 필요합니다.')
    if server_id and not is_local(server_id):
        return  # a remote server has nothing running on a device: no stop row, no wait
    async with db.transaction() as connection:
        await connection.execute("""INSERT INTO local_run_stops(server_id,user_token,device_id) VALUES(%s,%s,%s)
            ON CONFLICT DO NOTHING""",(server_id,user_token,device_id))
        await connection.execute("""UPDATE local_jobs SET stop_requested=true,
            state=CASE WHEN started_at IS NULL THEN 'expired' ELSE state END,
            finished_at=CASE WHEN started_at IS NULL THEN clock_timestamp() ELSE finished_at END
            WHERE (%s='' OR server_id=%s) AND (%s='' OR user_token=%s) AND (%s='' OR device_id=%s)
              AND (state IN ('queued','claimed') OR (process_group IS NOT NULL AND stopped_at IS NULL))""",
            (server_id,server_id,user_token,user_token,device_id,device_id))
    until = asyncio.get_running_loop().time()+RUN_SECONDS+5
    while await db.fetch_one("""SELECT id FROM local_jobs WHERE started_at IS NOT NULL AND stopped_at IS NULL
        AND (%s='' OR server_id=%s) AND (%s='' OR user_token=%s) AND (%s='' OR device_id=%s) LIMIT 1""",
        (server_id,server_id,user_token,user_token,device_id,device_id)):
        if asyncio.get_running_loop().time()>=until:
            raise RuntimeError('로컬 실행 정지가 확인되지 않아 상태 전환을 보류했습니다.')
        await asyncio.sleep(.1)


async def resume(*, server_id='', user_token='', device_id=''):
    if server_id and not is_local(server_id):
        return
    await db.execute('DELETE FROM local_run_stops WHERE server_id=%s AND user_token=%s AND device_id=%s',
                     (server_id,user_token,device_id))


async def resume_user_stop(connection, server_id: str, user_token: str) -> None:
    """Reopen exactly one pair in the same transaction that resumes its suspension row."""
    if not server_id or not user_token:
        raise ValueError('로컬 재개 범위가 올바르지 않습니다.')
    # The catalog may have changed since suspension. An exact-pair delete is
    # idempotent and never clears a server-wide, user-wide or device stop.
    await connection.execute(
        "DELETE FROM local_run_stops WHERE server_id=%s AND user_token=%s AND device_id=''",
        (server_id,user_token))


async def prepare_token_revocation(connection, tokens):
    """Hold the same token locks as start until the signed revocation and its DB row commit."""
    identities=sorted({str(t['jti']) for t in tokens})
    for identity in identities:
        await connection.execute('SELECT pg_advisory_xact_lock(hashtext(%s))',('local:token:'+identity,))
    if not identities:
        return
    # A committed stop must reach the device without locking the row complete() needs for its receipt.
    await db.execute("""UPDATE local_jobs SET stop_requested=true,
        state=CASE WHEN started_at IS NULL THEN 'expired' ELSE state END,
        finished_at=CASE WHEN started_at IS NULL THEN clock_timestamp() ELSE finished_at END
        WHERE token_jti=ANY(%s::uuid[]) AND (state IN ('queued','claimed') OR
             (process_group IS NOT NULL AND stopped_at IS NULL))""",(identities,))
    until=asyncio.get_running_loop().time()+RUN_SECONDS+5
    while await (await connection.execute('SELECT id FROM local_jobs WHERE token_jti=ANY(%s::uuid[]) AND started_at IS NOT NULL AND stopped_at IS NULL LIMIT 1',(identities,))).fetchone():
        if asyncio.get_running_loop().time()>=until:
            raise RuntimeError('로컬 실행 정지가 확인되지 않아 토큰 철회를 보류했습니다.')
        await asyncio.sleep(.1)


async def recoverable(device):
    # 받아 가고 시작하지 못한 채 임대가 끝난 작업은 더는 시작 허가를 받을 수 없다(시작은 lease_until>now만 받는다).
    # 실행된 것이 없으니 여기서 정지로 닫는다. PC에 넘기면 신원 파일이 없어 복구가 영원히 실패하고 새 작업도 못 받는다.
    await db.execute("""UPDATE local_jobs SET stopped_at=clock_timestamp(), state='expired', stop_requested=true,
        finished_at=COALESCE(finished_at, clock_timestamp())
        WHERE device_id=%s AND claimed_at IS NOT NULL AND started_at IS NULL AND stopped_at IS NULL
          AND lease_until<=clock_timestamp()""", (device['endpoint_id'],))
    return await db.fetch_all("""SELECT id, (manifest ? 'source') AS process, process_group IS NOT NULL AS retained
        FROM local_jobs WHERE device_id=%s AND claimed_at IS NOT NULL AND (process_group IS NULL OR process_group=id)
        AND stopped_at IS NULL AND (started_at IS NOT NULL OR lease_until<=clock_timestamp()) ORDER BY created_at LIMIT 16""",
        (device['endpoint_id'],))


async def device_manifests(device):
    """The approved local servers this device may prepare before the employee's first call (folders, image pull).

    Each server passes the same `authorized` check a job does, so a withdrawn, expired, stopped or unobserved approval
    is never listed. The device re-verifies the signature and digest with its own pinned key; this only says what to prepare."""
    from . import pac, registry
    device = await _device(device['endpoint_id'])
    owner = await db.fetch_one("SELECT * FROM principals WHERE token=%s", (device['owner_token'],))
    listed = []
    async with db.transaction() as connection:
        for server_id in sorted(pac.servers_for(owner)) if owner else []:
            local = (registry.server(server_id) or {}).get('local')
            if local and await authorized(connection, device, server_id, local['manifest_sha256'], 'tools/call'):
                listed.append({'server_id': server_id, 'manifest': local['manifest'], 'signature': local['signature'],
                               'manifest_sha256': local['manifest_sha256']})
    return listed
