"""The Gateway as an MCP server: what employee harnesses connect to instead of the real servers.

Two shapes of the same policy path:
- `/mcp/<server>/` - one registered server, tools under their own names. The managed
  config of Claude Code, Codex, Gemini CLI and OpenCode lists these, so a harness sees
  `filesystem`, `git`, ... exactly as if it had connected to them directly.
- `/mcp/` - every operating server at once as `<server>__<tool>` (clients that take one URL).

tools/list returns the approved schema, not whatever the server says today.
tools/call runs through execute_call(). Identity comes from the transport (Bearer token
on HTTP/SSE, the spawn-time principal on stdio) and never from tool arguments.

Only initialize/ping/tools/list/tools/call are handled; resources, prompts,
sampling and the rest are not mediated, so the server does not register them and
the SDK answers "method not found" (MCP-METHOD-001).
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any
from urllib.parse import urlsplit

from mcp import types
from mcp.server.lowlevel.server import Server
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS
from pydantic import model_serializer

from . import call_replay, db, dispatch, local_jobs, output_contract, pac, registry, self_confirm, tool_sunset, upstream_sessions
from .agent_contract import authenticated_user
from .core import execute_call, response_disposition

SEPARATOR = "__"
logger = logging.getLogger(__name__)
STDIO_PRINCIPAL = os.getenv("GATEWAY_STDIO_PRINCIPAL", "")
# A call that needs an administrator stays open this long; approved in time, it runs and answers in place,
# otherwise it answers with the approval id. The managed Codex config gives gateway tools 300 s and Claude Code
# waits longer; a client whose read timeout is not longer than the hold gets no answer, so 0 turns the hold off.
APPROVAL_HOLD_SECONDS = float(os.getenv("APPROVAL_HOLD_SECONDS", "120"))


async def _await_approval(approval_id: str, seconds: float) -> str | None:
    """APPROVED, REJECTED or EXPIRED once decided within `seconds`; None if still waiting. No lock is held."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    while loop.time() < deadline:
        await asyncio.sleep(min(2.0, max(0.0, deadline - loop.time())))
        row = await db.fetch_one("SELECT status, expires_at <= now() AS lapsed FROM approvals WHERE id=%s", (approval_id,))
        if not row:
            return None
        if row["status"] != "PENDING":
            return row["status"]
        if row["lapsed"]:
            return "EXPIRED"
    return None


DECISION_LABEL = {"Allow": "허용", "Alert": "허용·경보", "Restrict": "제한 실행", "Approval": "승인 대기", "Block": "차단"}


def _headers(ctx: Any) -> Any:
    return getattr(getattr(ctx, "request", None), "headers", None)


async def _caller(ctx: Any) -> dict:
    """Verified principal for this request. stdio has no headers and uses the
    principal bound when the process was spawned; unset fails closed."""
    headers = _headers(ctx)
    if headers is None:
        if not STDIO_PRINCIPAL:
            raise ValueError("stdio ingress에 신원이 바인딩되지 않았습니다. GATEWAY_STDIO_PRINCIPAL을 설정하세요.")
        row = await db.fetch_one("SELECT token, role FROM principals WHERE token=%s", (STDIO_PRINCIPAL,))
        return {"principal": STDIO_PRINCIPAL, "roles": [row["role"] if row else "unknown"], "claims": {}}
    user = await authenticated_user(headers.get("authorization"), require_mcp=True)
    return user


def _conversation(ctx: Any, user: dict) -> tuple[str, str] | None:
    headers = _headers(ctx) or {}
    session_id = headers.get("mcp-session-id")
    jti = (user.get("claims") or {}).get("jti")
    # The SDK admitted this legacy session before invoking the handler; a body/task id cannot bind it.
    if getattr(ctx, "protocol_version", "") in HANDSHAKE_PROTOCOL_VERSIONS and session_id and jti:
        return session_id, jti
    return None


def _scope(ctx: Any) -> str | None:
    """The registered server this connection was opened for (`/mcp/<server>/`), or
    None on the aggregate endpoint. Set by main.ServerPath from the URL, never the body."""
    request = getattr(ctx, "request", None)
    return getattr(request, "scope", {}).get("mcp_server") if request is not None else None


def _harness(ctx: Any, headers: Any) -> dict:
    """Which MCP client is calling: the initialize clientInfo (claude-code,
    codex-mcp-client, gemini-cli-mcp-client, opencode, ...) and the User-Agent.
    Client-reported, so it describes the call and never decides it."""
    params = getattr(getattr(ctx, "session", None), "client_params", None)
    info = getattr(params, "client_info", None)
    return {
        "name": (getattr(info, "name", None) or "")[:60] or None,
        "version": (getattr(info, "version", None) or "")[:30] or None,
        "user_agent": (headers.get("user-agent") or "")[:120] or None,
    }


TRACEPARENT = re.compile(r"00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}")


def _traceparent(headers: Any) -> str | None:
    """W3C trace context the harness sent, kept for correlation only. It never decides a call."""
    value = (headers.get("traceparent") or "").strip().lower()
    return value if TRACEPARENT.fullmatch(value) else None


def _client_context(ctx: Any, user: dict) -> dict:
    """What the workstation says about itself. Client-reported, recorded as such.
    The OAuth client of the token is the workstation that signed in (password grant
    with client_id = workstation id), so harnesses that send no custom header still
    land on the right PC."""
    headers = _headers(ctx) or {}
    claims = user.get("claims") or {}
    harness = _harness(ctx, headers)
    return {
        "workstation": (headers.get("x-workstation-id") or claims.get("client_id") or "")[:64] or None,
        "agent": (headers.get("x-agent-name") or harness["name"] or harness["user_agent"] or "")[:80] or None,
        "harness": harness,
        "protocol_version": getattr(ctx, "protocol_version", None),
        "endpoint": _scope(ctx) or "aggregate",
        "task_id": (headers.get("x-agent-task-id") or "")[:64] or None,
        "token_jti": claims.get("jti"),
        "oauth_client": claims.get("client_id"),
        "device_id": claims.get("device_id"),
        "traceparent": _traceparent(headers),
        "delegation_headers": [name for name in pac.DELEGATION_HEADERS if name in headers],
    }


async def _approved_tools(role: str, server: str | None = None, principal: str = "",
                          protocol_version: str | None = None) -> list[types.Tool]:
    from . import db_outage
    if db_outage.down():
        return _tool_entries(db_outage.approved_tools(server, principal), server, protocol_version)
    try:
        return await _listed_tools(role, server, principal, protocol_version)
    except Exception as exc:
        if not db_outage.is_outage(exc):
            raise
        return _tool_entries(db_outage.approved_tools(server, principal), server, protocol_version)


async def _listed_tools(role: str, server: str | None, principal: str, protocol_version: str | None) -> list[types.Tool]:
    rows = await db.fetch_all(
        """SELECT t.server_id, t.name, t.action, t.description, t.input_schema,
               CASE WHEN t.approved_output_schema_hash IS NULL THEN NULL ELSE t.output_schema END AS output_schema, s.display_name
             FROM mcp_tools t JOIN mcp_servers s ON s.id = t.server_id
            WHERE t.enabled AND t.input_schema IS NOT NULL
              AND t.approved_schema_hash=t.observed_schema_hash
               AND (t.approved_output_schema_hash IS NULL OR t.approved_output_schema_hash=t.observed_output_schema_hash)
              AND t.approved_description_hash=t.observed_description_hash
              AND EXISTS (SELECT 1 FROM (SELECT exact_match,restricted_tools FROM catalog_snapshots
                          WHERE server_id=s.id ORDER BY id DESC LIMIT 1) c
                          WHERE c.exact_match OR (c.restricted_tools IS NOT NULL AND NOT t.name=ANY(c.restricted_tools)))
              AND COALESCE(s.lifecycle, 'OPERATING') = 'OPERATING'
              AND s.status NOT IN ('DISABLED', 'BLOCKED_SUPPLY_CHAIN')
              AND (%s::text IS NULL OR t.server_id = %s)
            ORDER BY t.server_id, t.name""", (server, server))
    person = await db.fetch_one("SELECT * FROM principals WHERE token=%s", (principal,))
    grouped = {}
    for row in rows:
        if not registry.usable(row["server_id"], principal):
            continue
        if row["name"] not in registry.reviewed_tools(row["server_id"]):
            continue  # a tool nobody scoped is neither listed here nor callable
        grouped.setdefault(row["server_id"], []).append(row)
    states = {}
    for server_id, server_rows in grouped.items():
        states[server_id] = await tool_sunset.check_many(server_id, [row["name"] for row in server_rows])
    tools = []
    for row in rows:
        if row["name"] not in states.get(row["server_id"], {}):
            continue
        sunset = states[row["server_id"]][row["name"]]
        try:
            listable = tool_sunset.listable(sunset)
        except RuntimeError as exc:
            logger.error("도구 이용 상태 조회 실패로 목록에서 제외: %s/%s (%s)",
                         row["server_id"], row["name"], exc)
            continue
        if not listable:
            continue
        if not person or not pac.visible(person, row["server_id"], row["name"], row["action"]):
            continue
        tools.append(row)
    return _tool_entries(tools, server, protocol_version)


def _tool_entries(rows: list[dict], server: str | None, protocol_version: str | None) -> list[types.Tool]:
    tools = []
    for row in rows:
        if server:
            # A per-server endpoint is the server as the harness would see it directly:
            # its own tool names and descriptions.
            name, description = row["name"], row["description"] or ""
        else:
            name = f"{row['server_id']}{SEPARATOR}{row['name']}"
            description = f"[{row['display_name']} · {row['action']}] {row['description'] or ''}"
        schema = row.get("output_schema") if row.get("approved_output_schema_hash", True) else None
        if protocol_version not in output_contract.JSON_PROTOCOLS:
            # An array/scalar output contract cannot be advertised to object-era clients.
            if protocol_version not in output_contract.OBJECT_PROTOCOLS or (schema is not None and schema.get("type") != "object"):
                schema = None
        tools.append(types.Tool(name=name, description=description[:1500], inputSchema=row["input_schema"],
                                outputSchema=schema))
    return tools


class _NullStructuredResult(types.CallToolResult):
    @model_serializer(mode="wrap")
    def _with_explicit_null(self, handler, info):
        # SDK runner uses exclude_none=True, which otherwise loses a valid JSON null.
        data = handler(self)
        data["structuredContent" if info.by_alias else "structured_content"] = None
        return data


def _render(outcome: dict, protocol_version: str | None = None) -> types.CallToolResult:
    decision = outcome.get("decision", "Block")
    gateway = {
        "decision": decision, "policy_id": outcome.get("policy_id"), "decision_id": outcome.get("decision_id"),
        "trace_id": outcome.get("trace_id"), "approval_id": outcome.get("approval_id"),
        "confirmation_id": outcome.get("confirmation_id"),
        "data_class": outcome.get("data_class"), "action": outcome.get("action"),
        "upstream_attempted": bool(outcome.get("upstream_attempted")),
        "upstream_executed": bool(outcome.get("upstream_executed")),
        "execution_status": ("executed" if outcome.get("upstream_executed") else
                             "unconfirmed" if outcome.get("upstream_attempted") else "not_dispatched"),
        "response_disposition": response_disposition(outcome),
        "response_withheld": response_disposition(outcome) == "withheld",
        "restrictions_applied": outcome.get("restrictions_applied") or [],
        **({"replay_of": outcome["result_evidence"].get("replay_of")} if outcome.get("replayed") else {}),
    }
    # The supplier did not answer: the ledger keeps Block (fail-closed), but "차단" reads as a policy refusal
    # and the model then stops or reports a block, so the employee sees an error instead.
    unanswered = decision == "Block" and outcome.get("policy_id") == "MCP-UPSTREAM-001" and not outcome.get("upstream_executed")
    label = "오류" if unanswered else DECISION_LABEL.get(decision, decision)
    if outcome.get("policy_id") == "P-RATE-003" and outcome.get("reason") == dispatch.IN_PROGRESS_REASON:
        label = "실행 중"
        gateway["request_status"] = "in_progress"
    header = f"[MCP Gateway · {label} · {outcome.get('policy_id')}] {outcome.get('reason', '')}"
    result = outcome.get("result")
    if ((outcome.get("upstream_executed") or outcome.get("replayed")) and result and decision in {"Allow", "Alert", "Restrict"}
            and gateway["response_disposition"] in {"returned", "masked"}):
        result = output_contract.for_protocol(result, protocol_version)
        # The tool's own output comes first. A notice at the top of an allowed result
        # ("허용·경보 ...") reads like a refusal to small models; they then tell the
        # user the call was blocked when it ran. The note goes last, phrased as done.
        # core._guarded_result passes only text items; anything else was withheld there.
        content = [types.TextContent(type="text", text=item["text"]) for item in result.get("content") or []]
        structured = result.get("structured")
        # Both representations use core's inspected payload, including privacy masking.
        if not content and "structured" in result:
            content = [types.TextContent(type="text", text=json.dumps(structured, ensure_ascii=False, allow_nan=False))]
        if decision != "Allow":
            applied = outcome.get("restrictions_applied") or []
            restricted_by = f"({', '.join(applied)})" if applied else ""
            note = {"Alert": "실행되었으며 보안 경보로 기록되었습니다",
                    "Restrict": f"제한을 적용해 실행되었습니다{restricted_by}"}.get(decision, "실행되었습니다")
            content.append(types.TextContent(type="text", text=f"\n(MCP Gateway: {note} · {outcome.get('policy_id')})"))
        result_type = _NullStructuredResult if "structured" in result and structured is None else types.CallToolResult
        return result_type(content=content or [types.TextContent(type="text", text="(빈 결과)")],
                                    structuredContent=structured, isError=bool(result.get("is_error")),
                                    _meta={"gateway": gateway})
    if decision == "Approval":
        text = (f"{header}\n관리자 승인이 필요합니다. 승인 요청 ID {outcome.get('approval_id')}. 아직 실행하지 않았습니다. "
                "승인 완료를 확인한 뒤 같은 작업을 다시 요청하세요. 승인된 범위·기간 안에서 현재 정책을 다시 검사한 뒤 실행합니다.")
    elif outcome.get("confirmation_id"):
        text = (f"{header}\n아직 실행하지 않았습니다. 사용자에게 확인 화면에서 본인 확인을 요청하세요: {self_confirm.confirm_url()}\n"
                "확인한 내용과 똑같은 요청만 한 번 실행됩니다.")
    elif gateway["response_withheld"]:
        text = (f"{header}\n도구는 공급자에서 이미 실행됐고 결과만 반환하지 않았습니다. "
                "쓰기·전송 효과는 이 보류로 되돌려지지 않습니다.")
    else:
        text = header + (f"\n오류: {outcome['error']}" if outcome.get("error") else "")
        if unanswered:
            text += ("\n정책이 막은 것이 아니라 공급자의 응답을 받지 못했습니다. 조회 요청은 한 번 더 시도할 수 있고, "
                     "쓰기·전송 요청은 실행 여부를 확인한 뒤에 다시 시도하세요. 반복되면 관리자에게 알려 주세요.")
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=True,
                                _meta={"gateway": gateway})


def build_mcp() -> Server:
    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        try:
            user = await _caller(ctx)
            return types.ListToolsResult(tools=await _approved_tools(
                user["roles"][0], _scope(ctx), user["principal"], getattr(ctx, "protocol_version", None)))
        except Exception:
            raise ValueError("도구 목록 요청을 완료하지 못했습니다.") from None

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        try:
            user = await _caller(ctx)
            name = params.name or ""
            server_id = _scope(ctx)
            if server_id:
                tool = name
            else:
                server_id, _, tool = name.partition(SEPARATOR)
            if (registry.server(server_id) or {}).get("local"):
                local_jobs.validate_params({"name": name, "arguments": params.arguments or {}})
            token = upstream_sessions.downstream.set(_conversation(ctx, user))
            try:
                payload = {
                    "server_id": server_id, "tool": tool, "arguments": dict(params.arguments or {}),
                    "_response_protocol": getattr(ctx, "protocol_version", None),
                    "idempotency_key": call_replay.explicit_key(params.meta),
                    # params._meta: where a harness states the purpose of a transfer (POL-E-08).
                    "request_meta": params.meta if isinstance(params.meta, dict) else {},
                    "user_token": user["principal"], "client": _client_context(ctx, user), "transport_claims": user.get("claims") or {},
                }
                outcome = await execute_call(payload)
                if outcome.get("decision") == "Approval" and outcome.get("approval_id") and APPROVAL_HOLD_SECONDS > 0:
                    # Wait for the administrator instead of ending the agent's turn. Approved: the same request
                    # goes through every check again and runs here, so the answer reaches the one who asked.
                    decided = await _await_approval(outcome["approval_id"], APPROVAL_HOLD_SECONDS)
                    if decided == "APPROVED":
                        outcome = await execute_call(payload)
                    elif decided in ("REJECTED", "EXPIRED"):
                        outcome = {**outcome, "decision": "Block", "policy_id": outcome.get("policy_id"),
                                   "reason": "관리자가 거부했습니다. 실행하지 않았습니다. 같은 요청을 반복하지 말고 사용자에게 알려 주세요."
                                   if decided == "REJECTED" else "승인 요청이 처리되지 않고 만료됐습니다. 실행하지 않았습니다."}
            finally:
                upstream_sessions.downstream.reset(token)
        except Exception:
            raise ValueError("도구 호출을 완료하지 못했습니다.") from None
        return _render(outcome, getattr(ctx, "protocol_version", None))

    return Server(
        "mcp-governance-security-gateway",
        version="3.0.0",
        instructions=("BoB Corp MCP Gateway. 모든 도구 호출은 신원·계약·자원 분류·OPA 정책으로 판정됩니다. "
                      "차단·승인 대기 응답의 사유를 사용자에게 그대로 알려 주세요."),
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )


def transport_security() -> TransportSecuritySettings:
    hosts = ["gateway:*", "gateway-sse:*", "localhost:*", "127.0.0.1:*"]
    # 사내망 배치: PC의 하네스는 공개 주소로 부르고 Caddy가 그 Host를 그대로 넘긴다.
    # DNS 리바인딩 방어는 유지하되, 배포자가 정한 그 이름 하나만 더한다(포트 없는 Host도 오므로 둘 다).
    # 포트 없는 Host(기본 443)는 "이름:*"과 별개 항목이다. 공개 이름이 위 기본 목록의 이름과 같아도
    # 포트 없는 항목은 따로 더해야 한다.
    public = urlsplit(os.getenv("GATEWAY_PUBLIC_MCP_URL", "")).hostname
    for name in (public, os.getenv("FIELD_PUBLIC_NAME", "")):
        for host in ((name, f"{name}:*") if name else ()):
            if host not in hosts:
                hosts.append(host)
    return TransportSecuritySettings(
        allowed_hosts=hosts,
        allowed_origins=["http://localhost:*", "http://127.0.0.1:*"],
    )
