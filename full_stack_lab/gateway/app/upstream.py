"""Connections from the Gateway to the registered MCP servers.

Upstreams are registered Streamable HTTP endpoints. The Gateway never forwards the
employee's token upstream. Internal servers use their own downstream credentials;
remote SaaS credentials must be separately provisioned and bound to resource and caller.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import json
import logging
import time
import math
import re
from collections import OrderedDict
from contextlib import AsyncExitStack, asynccontextmanager
from contextvars import ContextVar
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx2
from mcp import Client, types
from mcp.client.streamable_http import streamable_http_client
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS
from pydantic import ValidationError

from . import db, output_contract, registry, upstream_sessions, user_credentials
from .destination import DestinationBlocked, PlaintextBlocked, pin_transport, refuse_redirect, transport_secure

# Certificate verification is not configurable: no environment variable or setting turns it off.
TLS_VERIFY = True
CONNECT_TIMEOUT = float(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "90"))


class CredentialUnavailable(ValueError):
    pass


# Credentials employees connected themselves, by (principal, endpoint). A copy of the database row for the
# synchronous header choice: refresh_connected() fills it before each dispatch and every pool maintenance round, and
# close_pool() drops what it closes, so a disconnect reaches a warm session within one sweep.
_connected: dict[tuple[str, str], tuple[str, float]] = {}


async def refresh_connected(endpoint: str, principal: str | None) -> None:
    if not principal or not user_credentials.service_for({"endpoint": endpoint}):
        return
    try:
        found = await user_credentials.lookup(principal, endpoint)
    except Exception:
        # An unreadable store is "not connected", never a reason to reuse a copy that may have been removed.
        found = None
    if found:
        _connected[(principal, endpoint)] = (found["secret"], found["expires_at"])
    else:
        _connected.pop((principal, endpoint), None)


def _private_file(path: Path) -> bool:
    return not path.stat().st_mode & 0o077


def _bearer(endpoint: str, token: object, expiry: object) -> dict:
    url = urlsplit(endpoint)
    if url.scheme != 'https' or url.username or url.password or url.fragment:
        raise ValueError('credential transport')
    if type(expiry) not in (int, float) or not math.isfinite(expiry) or expiry < 0 or (expiry and expiry <= time.time()):
        raise ValueError('credential expiration')
    if not isinstance(token, str) or not token or any(c in token for c in '\r\n'):
        raise ValueError('credential format')
    return {'Authorization': 'Bearer ' + token}


def credential_choice(endpoint: str, principal: str | None = None) -> tuple[dict, str]:
    """The headers for one call and where they come from: "employee", "operator" or "none".

    1. the credential this employee connected for exactly this endpoint,
    2. the operator's file row bound to this principal (an exact name beats "*"; several rows per endpoint are fine),
    3. nothing - the caller decides whether a service that needs an employee credential may be called without one.
    None is reserved for control-plane metadata discovery. Dispatch always supplies the transport-authenticated
    principal. No request header or SSO token enters here, and a connected value is only ever sent to its own endpoint.
    """
    try:
        mine = _connected.get((principal, endpoint)) if principal else None
        if mine:
            return _bearer(endpoint, mine[0], mine[1]), 'employee'
        location = os.getenv('MCP_UPSTREAM_CREDENTIALS_FILE', '')
        if not location:
            return {}, 'none'
        path = Path(location)
        if not _private_file(path):
            raise ValueError('credential file permissions')
        rows = [r for r in json.loads(path.read_text())['credentials'] if r['endpoint'] == endpoint]
        if not rows:
            return {}, 'none'
        for r in rows:
            names = r['allowed_principals']
            if not isinstance(names, list) or not names or any(not isinstance(p, str) or not p for p in names):
                raise ValueError('principal binding format')
        # "*": the operator shares this credential with every caller the server's approval admits.
        if principal is None:
            row = next((r for r in rows if '*' in r['allowed_principals']), rows[0])
        else:
            exact = [r for r in rows if principal in r['allowed_principals']]
            shared = [r for r in rows if '*' in r['allowed_principals']]
            matches = exact or shared
            if len(matches) > 1:
                raise ValueError('ambiguous resource binding')
            if not matches:
                raise ValueError('principal binding')
            row = matches[0]
        return _bearer(endpoint, row['access_token'], row['expires_at']), 'operator'
    except (OSError, ValueError, TypeError, KeyError) as exc:
        # Do not include the file content, path, vendor error or token in audit/logs.
        raise CredentialUnavailable('Upstream credential is unavailable, expired, or outside its binding') from exc


def credential_headers(endpoint: str, principal: str | None = None) -> dict:
    return credential_choice(endpoint, principal)[0]


def credential_source(endpoint: str, principal: str) -> str:
    try:
        return credential_choice(endpoint, principal)[1]
    except CredentialUnavailable:
        return 'none'


async def missing_connection(spec: dict, principal: str) -> bool:
    """True when this server needs the employee's own account and the employee has no usable connection."""
    if not user_credentials.service_for(spec):
        return False
    await refresh_connected(spec["endpoint"], principal)
    try:
        return not credential_headers(spec["endpoint"], principal)
    except CredentialUnavailable:
        return True


class _Lease:
    __slots__ = ("client", "loop", "users", "evicted")

    def __init__(self, client: httpx2.AsyncClient, loop: asyncio.AbstractEventLoop) -> None:
        self.client, self.loop, self.users, self.evicted = client, loop, 0, False


# Dispatch connections are reused per (endpoint, principal, credential): a tools/call
# avoids paying a TCP and TLS handshake every time. Conversation-bound MCP sessions
# have their own lifetime, and a pool entry is never shared between
# principals, so nothing an upstream ties to a connection crosses callers. Cookies are
# not kept at all, as with a fresh client per call.
POOL_SIZE = int(os.getenv("UPSTREAM_POOL_SIZE", "32"))
_pool: OrderedDict[tuple, _Lease] = OrderedDict()
_sessions = upstream_sessions.Pool(POOL_SIZE)


def credential_hash(headers: dict) -> str:
    return hashlib.sha256(json.dumps(headers, sort_keys=True).encode()).hexdigest()


# The SDK runs HTTP requests in child tasks and can surface a generic MCPError.
# A mutable value shares the local redirect evidence with the caller of that tool only.
_tool_redirect: ContextVar[list[str] | None] = ContextVar("upstream_tool_redirect", default=None)


async def _refuse_redirect(response: httpx2.Response) -> None:
    try:
        await refuse_redirect(response)
    except DestinationBlocked as exc:
        reasons = _tool_redirect.get()
        if reasons is not None and response.request.method == "POST":
            reasons.append(str(exc))
        raise


def _client(timeout: float, headers: dict, endpoint: str, internal: bool) -> httpx2.AsyncClient:
    # trust_env=False: a proxy variable in the Gateway's environment must not reroute
    # policy-approved calls to somewhere the registry never approved.
    if not TLS_VERIFY:
        raise PlaintextBlocked("TLS 인증서 검증이 꺼져 있어 원격 연결을 차단했습니다.")
    url = httpx2.URL(endpoint)
    target = (url.raw_host.decode("ascii"), url.port or (443 if url.scheme == "https" else 80))
    transport = pin_transport(httpx2.AsyncHTTPTransport(trust_env=False, verify=True,
                              limits=httpx2.Limits(max_keepalive_connections=4, keepalive_expiry=60)),
                              target=target, internal=[target] if internal else [])
    return httpx2.AsyncClient(timeout=timeout, trust_env=False, follow_redirects=False, headers=headers,
                              transport=transport, event_hooks={"response": [_refuse_redirect]},
                              cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])))


async def _internal_endpoint(endpoint: str) -> bool:
    host = urlsplit(endpoint).hostname or ""
    # deployment describes the termination contract, not the server's network location.
    if re.fullmatch(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", host):
        if any(spec.get("endpoint") == endpoint for spec in registry.servers().values()):
            return True
        return False
    return False


async def close_pool(endpoint: str | None = None, principal: str | None = None) -> int:
    """Drop the warm connections of one endpoint and/or one principal (None = any).

    An idle one is closed now; one a call is using is closed by that call when it lets go,
    and nothing new can be borrowed from either. The client holds the credential header
    it was built with, so this is also how a removed credential leaves memory.
    """
    sessions = await _sessions.close(endpoint, principal)
    for held in [k for k in _connected if (endpoint is None or k[1] == endpoint) and (principal is None or k[0] == principal)]:
        del _connected[held]
    doomed = [key for key in _pool if (endpoint is None or key[0] == endpoint) and (principal is None or key[1] == principal)]
    loop = asyncio.get_running_loop()
    for key in doomed:
        lease = _pool.pop(key)
        lease.evicted = True
        if not lease.users and lease.loop is loop:
            await lease.client.aclose()
    return len(doomed) + sessions


async def release_pool(endpoint: str | None, principal: str | None, reason: str) -> int:
    """close_pool here, and tell the other gateway processes through the database."""
    closed = await close_pool(endpoint, principal)
    try:
        await db.execute("INSERT INTO upstream_pool_events(endpoint, principal, reason) VALUES (%s,%s,%s)",
                         (endpoint, principal, reason))
        await db.execute("DELETE FROM upstream_pool_events WHERE created_at < now() - interval '1 day'")
    except Exception:
        # The announcement is for warm sockets in other processes. The cutover and the revocation
        # already stand, and the dispatch boundary refuses on its own, so a failed note is logged only.
        logging.getLogger(__name__).exception("pool closure announcement failed")
    return closed


async def close_downstream(principal: str, conversation: tuple[str, str]) -> None:
    from . import db_outage, mcp_sessions
    digest = upstream_sessions.conversation_id(conversation)
    await _sessions.close(principal=principal, conversation=digest)
    if db_outage.down():
        # The client closed it; nothing else can be recorded until the database answers.
        mcp_sessions.forget(conversation[0])
        return
    await db.execute("INSERT INTO upstream_pool_events(endpoint, principal, reason) VALUES (NULL,%s,%s)",
                     (principal, "downstream:" + digest))
    from . import mcp_sessions
    await mcp_sessions.terminate(reason="client-delete", principal=principal, session_id=conversation[0])


async def active_downstream(session_id: str, principal: str, device_id: str | None,
                            server_id: str | None) -> bool:
    from . import mcp_sessions
    return await mcp_sessions.active(session_id, principal, device_id, server_id)


async def downstream_refusal(session_id: str) -> dict | None:
    from . import mcp_sessions
    return await mcp_sessions.refusal(session_id)


async def register_downstream(session_id: str, principal: str, jti: str, device_id: str | None,
                              server_id: str | None) -> None:
    from . import mcp_sessions
    await mcp_sessions.register(session_id, principal, jti, device_id, server_id)


SWEEP_SECONDS = 2.0
_swept: dict = {"at": 0.0, "id": None}
_sweep_lock = asyncio.Lock()


async def _sweep() -> None:
    """Apply closures another process announced. Read at most every SWEEP_SECONDS, so a call
    pays one query per interval, and never fails a call: the dispatch boundary refuses a
    cut-off principal or server on its own, a stale connection only costs a warm socket."""
    async with _sweep_lock:
        now = time.monotonic()
        if _swept["id"] is not None and now - _swept["at"] < SWEEP_SECONDS:
            return
        try:
            if _swept["id"] is None:
                # Every dispatch awaits this lock before opening; no session predates this cursor.
                _swept["id"] = (await db.fetch_one(
                    "SELECT COALESCE(max(id), 0) AS last FROM upstream_pool_events"))["last"]
            else:
                for row in await db.fetch_all("SELECT id, endpoint, principal, reason FROM upstream_pool_events WHERE id > %s ORDER BY id",
                                              (_swept["id"],)):
                    if row["reason"].startswith("downstream:"):
                        await _sessions.close(principal=row["principal"], conversation=row["reason"].split(":", 1)[1])
                    else:
                        await close_pool(row["endpoint"], row["principal"])
                    _swept["id"] = row["id"]
            _swept["at"] = now
        except Exception:
            if _swept["id"] is None:
                raise  # Opening before the initial cursor is known could lose a concurrent revocation.


async def maintain_pool() -> None:
    """Expire sessions and apply cross-process closure signals even without traffic."""
    while True:
        try:
            await _sweep()
            for key in list(_sessions.entries):
                try:
                    await refresh_connected(key.endpoint, key.principal)
                    changed = credential_hash(credential_headers(key.endpoint, key.principal)) != key.credential
                    valid = await _dispatch_allowed(key.principal, key.server, key.endpoint)
                    if changed or not valid:
                        await close_pool(key.endpoint, key.principal)
                except Exception:
                    await close_pool(key.endpoint, key.principal)
            await _sessions.prune()
        except Exception:
            logging.getLogger(__name__).exception("upstream session maintenance failed")
        await asyncio.sleep(SWEEP_SECONDS)


async def _dispatch_allowed(principal: str, server_id: str, endpoint: str) -> bool:
    from . import db_outage, registry
    if db_outage.active.get():
        return db_outage.dispatch_allowed(principal, server_id, endpoint)
    spec = registry.server(server_id)
    if not spec or spec["endpoint"] != endpoint:
        return False
    intake = spec.get("intake_id") or None
    return bool(await db.fetch_one(
        """SELECT 1 FROM principals p, mcp_servers s
           WHERE p.token=%s AND p.status='active' AND s.id=%s AND s.endpoint=%s
             AND COALESCE(s.lifecycle,'OPERATING')='OPERATING'
             AND s.status NOT IN ('DISABLED','BLOCKED_SUPPLY_CHAIN','DRIFT')
             AND EXISTS (SELECT 1 FROM mcp_tools t WHERE t.server_id=s.id AND t.enabled)
             AND NOT EXISTS (SELECT 1 FROM mcp_tools t WHERE t.server_id=s.id AND t.enabled
                 AND t.approval_valid_until<=now())
             AND (%s::uuid IS NULL OR EXISTS (SELECT 1 FROM mcp_intake_requests i
                 WHERE i.id=%s::uuid AND i.status='APPROVED'))""", (principal, server_id, endpoint, intake, intake)))


@asynccontextmanager
async def _dispatch_client(endpoint: str, principal: str, headers: dict, timeout: float, internal: bool = False):
    loop = asyncio.get_running_loop()
    key = (endpoint, principal, timeout, credential_hash(headers), internal)
    lease = _pool.get(key)
    if lease is None or lease.loop is not loop or lease.client.is_closed:
        # A rotated or removed credential changes the key, another event loop or a closed client
        # replaces the entry: the client built before must not stay behind holding the credential.
        # One still in use on its own loop is closed there by its last user.
        for stale in [k for k in _pool if k[:2] == key[:2]]:
            old = _pool.pop(stale)
            old.evicted = True
            if not old.users and old.loop is loop:
                await old.client.aclose()
        lease = _pool[key] = _Lease(_client(timeout, headers, endpoint, internal), loop)
    _pool.move_to_end(key)
    lease.users += 1
    try:
        while len(_pool) > POOL_SIZE:
            _, old = _pool.popitem(last=False)
            old.evicted = True
            if not old.users and old.loop is loop:
                await old.client.aclose()
        yield lease.client
    finally:
        lease.users -= 1
        if lease.evicted and not lease.users:
            await lease.client.aclose()


@asynccontextmanager
async def _session(endpoint: str, timeout: float, principal: str | None, protocol: str | None,
                   headers: dict, internal: bool):
    async with AsyncExitStack() as stack:
        if principal is None:
            http_client = await stack.enter_async_context(_client(timeout, headers, endpoint, internal))
        else:
            http_client = await stack.enter_async_context(_dispatch_client(endpoint, principal, headers, timeout, internal))
        client = await stack.enter_async_context(
            Client(streamable_http_client(endpoint, http_client=http_client), read_timeout_seconds=timeout,
                   mode=connect_mode(protocol), cache=None))
        yield ContractClient(client)


class ContractClient:
    """Keep SDK wire validation; MINT validates the approved output after receipt.

    Client.call_tool validates the mutable advertised schema before returning and
    treats explicit null as missing. send_request preserves receipt and field presence.
    No input-required retries or extension resolvers may execute extra calls here.
    """
    def __init__(self, client):
        self.client = client

    @property
    def protocol_version(self):
        return self.client.protocol_version

    @property
    def server_info(self):
        return self.client.server_info

    async def list_tools(self, **kwargs):
        return await self.client.list_tools(**kwargs)

    async def call_tool(self, name, arguments):
        request = types.CallToolRequest(params=types.CallToolRequestParams(name=name, arguments=arguments))
        redirect_reasons: list[str] = []
        context = _tool_redirect.set(redirect_reasons)
        try:
            return await self.client.session.send_request(request, types.CallToolResult)
        except ValidationError as exc:
            raise output_contract.WireRejected("도구 응답이 협상된 출력 형식과 일치하지 않습니다.") from exc
        except Exception as exc:
            if redirect_reasons:
                raise DestinationBlocked(redirect_reasons[0]) from exc
            raise
        finally:
            _tool_redirect.reset(context)


@asynccontextmanager
async def session(endpoint: str, timeout: float = CONNECT_TIMEOUT, principal: str | None = None,
                  protocol: str | None = None, server_id: str | None = None, device_id: str | None = None):
    if endpoint.startswith("local:"):
        # An approved local server runs on the caller's own device; there is no HTTP session to pool.
        from . import local_jobs
        async with local_jobs.session(endpoint, timeout, device_id, discovery=principal is None, principal=principal) as client:
            yield client
        return
    if not transport_secure(endpoint, registered=endpoint in registry.runtime_endpoints()):
        raise PlaintextBlocked("암호화되지 않은 http 주소로는 원격 MCP 서비스에 연결하지 않습니다. HTTPS 주소로 다시 등록하세요.")
    from . import db_outage
    if principal and not db_outage.active.get():  # announced closures live in the database that is down
        await _sweep()
    generation = _sessions.generation
    try:
        await refresh_connected(endpoint, principal)
        headers = credential_headers(endpoint, principal)
        internal = await _internal_endpoint(endpoint)
    except Exception:
        if principal:
            await close_pool(endpoint, principal)
        raise
    conversation = upstream_sessions.downstream.get()
    factory = lambda: _session(endpoint, timeout, principal, protocol, headers, internal)
    # Modern MCP has no session. Unknown versions must first be reviewed before reuse.
    if principal and server_id and conversation and protocol in HANDSHAKE_PROTOCOL_VERSIONS:
        key = upstream_sessions.Key(principal, conversation, server_id, credential_hash(headers),
                                    endpoint, protocol, timeout, internal)
        async with _sessions.borrow(key, factory, lambda: credential_hash(credential_headers(endpoint, principal))
                                    == key.credential, generation=generation) as client:
            yield client
    else:
        async with factory() as client:
            yield client


def connect_mode(protocol: str | None) -> str:
    if protocol in HANDSHAKE_PROTOCOL_VERSIONS:
        return "legacy"
    return protocol if protocol in MODERN_PROTOCOL_VERSIONS else "auto"


def session_terminated(exc: BaseException) -> bool:
    from mcp.shared.exceptions import MCPError
    if isinstance(exc, BaseExceptionGroup):
        return bool(exc.exceptions) and all(session_terminated(error) for error in exc.exceptions)
    # SDK translates a session's HTTP 404 to this exact protocol error, not a tool error.
    return isinstance(exc, MCPError) and exc.code == -32600 and exc.message == "Session terminated"


MAX_TOOL_PAGES = 50


async def list_all_tools(client: Client) -> list:
    """Every page of tools/list. A contract compared on the first page alone misses tools the server
    puts on later pages, and an enabled tool there blocks every call to the server."""
    tools, cursor = [], None
    for _ in range(MAX_TOOL_PAGES):
        page = await client.list_tools(cursor=cursor, cache_mode="bypass")
        tools.extend(page.tools)
        cursor = page.next_cursor
        if not cursor:
            return tools
    raise ValueError("tools/list did not finish within the page limit")


def tool_view(tool: Any) -> dict:
    annotations = getattr(tool, "annotations", None)
    output_schema = getattr(tool, "output_schema", None)
    if output_schema is not None:
        output_contract.check_schema_bounds(output_schema)
    return {
        "name": tool.name,
        "description": tool.description or "",
        "input_schema": tool.input_schema,
        "output_schema": output_schema,
        "annotations": annotations.model_dump(exclude_none=True) if annotations else None,
    }


async def discover(endpoint: str, principal: str | None = None) -> dict:
    async with session(endpoint, timeout=30, principal=principal) as client:
        listed = await list_all_tools(client)
        info = client.server_info
        return {
            "advertised_name": (info.name if info else "") or "",
            "version": (info.version if info else "") or "unknown",
            "protocol_version": str(client.protocol_version),
            "tools": [tool_view(tool) for tool in listed],
        }


INITIALIZE = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mint-intake", "version": "1"}}}
UNREACHABLE = "서버에 연결하지 못했거나 응답이 없습니다. 주소의 호스트 이름과 철자를 확인하세요."


async def discovery_failure(endpoint: str, exc: BaseException) -> str:
    """Why an address gave no tool list, in words the applicant can act on (QA-UX-001).

    The SDK reports every HTTP error alike, so the status comes from one more initialize through the same pinned,
    redirect-refusing client. Nothing the remote side wrote is passed on."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    if isinstance(exc, (OSError, httpx2.TransportError)) or isinstance(exc.__cause__, OSError):
        return UNREACHABLE
    try:
        async with _client(10, {"accept": "application/json, text/event-stream"}, endpoint,
                           await _internal_endpoint(endpoint)) as client:
            response = await client.post(endpoint, json=INITIALIZE)
    except DestinationBlocked as blocked:
        return UNREACHABLE if isinstance(blocked.__cause__, OSError) else \
            "다른 주소로 이동하거나 연결이 허용되지 않는 주소입니다. 제공자 문서에 있는 MCP 주소를 입력하세요."
    except (httpx2.HTTPError, OSError):
        return UNREACHABLE
    if response.status_code in (401, 403):
        return "인증이 필요한 MCP 서버라 신청 화면에서 도구 목록을 불러올 수 없습니다. 관리자에게 도입을 요청하세요."
    if response.status_code >= 500:
        return "MCP 서버가 오류로 응답했습니다. 잠시 뒤 다시 시도하세요."
    if response.is_success and response.headers.get("content-type", "").startswith(("application/json", "text/event-stream")):
        return "MCP 서버에 연결했지만 도구 목록을 받지 못했습니다. 잠시 뒤 다시 시도하세요."
    return "MCP 서버 주소가 아닙니다. 제공자 문서에 있는 MCP 주소(보통 /mcp로 끝남)를 입력하세요."


async def handshake(endpoint: str, timeout: float = 5) -> dict:
    """Open one MCP session and close it: the server speaks the protocol, nothing more.

    No tools/list, so this says nothing about the contract - refresh_catalog does that.
    """
    async with session(endpoint, timeout=timeout) as client:
        info = client.server_info
        return {
            "advertised_name": (info.name if info else "") or "",
            "version": (info.version if info else "") or "unknown",
            "protocol_version": str(client.protocol_version),
        }


def content_items(result: Any) -> list[dict]:
    """Upstream content as plain dicts, preserved item by item for the client."""
    items = []
    for item in result.content or []:
        try:
            items.append(item.model_dump(mode="json", by_alias=True, exclude_none=True))
        except AttributeError:
            items.append({"type": "text", "text": str(item)})
    return items


def text_of(items: list[dict]) -> str:
    return "\n".join(str(item.get("text", "")) for item in items if item.get("type") == "text")
