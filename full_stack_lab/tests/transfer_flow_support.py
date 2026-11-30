"""Shared harness for the POL-E-04/08/11 checks: execute_call with the outside services replaced.

The policy engine answers Allow (so what is judged is the Gateway's own control), the upstream returns a
fixed result, and the registry holds the tool review under test. With real_db the principals, reservations
and the audit chain are the real PostgreSQL ones."""
from __future__ import annotations

from contextlib import ExitStack
from unittest.mock import AsyncMock, Mock, patch

from app import classify, core, endpoint_plane

TOKEN = "transfer-flow-user"
SERVER = "transfer-flow-server"
RESULT = {"content": [{"type": "text", "text": "ok"}], "is_error": False}
ALLOW = {"decision": "Allow", "policy_id": "P-AUTHZ-ALLOW-001", "reason": "lab"}


def external(host: str = "api.example.com") -> classify.Destination:
    return classify.Destination("url", f"https://{host}/x", host, "external")


async def call(tool_review: dict, *, tool: str = "send", action: str = "w", destinations=(), dlp=(), intent: str = "", data_class: str = "nonimportant", server: str = SERVER,
               arguments: dict | None = None, request_meta: dict | None = None, flow_sources=None, flow_observed=None,
               policy: dict | None = None, mode: str = "enforce", real_db: bool = False):
    """Returns (response, upstream mock)."""
    cls = classify.Classification(server, tool, base_action=action, action=action, destinations=list(destinations),
                                  dlp=list(dlp), intent=intent,
                                  resources=[classify.Resource("service", f"{server}:{tool}", data_class)])
    upstream = AsyncMock(return_value=RESULT)
    payload = {"server_id": server, "tool": tool, "arguments": arguments or {"text": "hello"}, "user_token": TOKEN,
               "request_meta": request_meta or {}}
    spec = {"endpoint": "http://internal", "tool_reviews": {tool: tool_review}}

    async def fetch(query, params=()):
        return {"role": "employee", "status": "active", "synthetic": True} if "principals" in query else None

    async def record(event, laps):
        return {**event, "decision_id": 7}

    changes = [
        (core.registry, {"server": Mock(return_value=spec), "allowed_principals": Mock(return_value=None),
                         "catalog_version": Mock(return_value="test")}),
        (core.classify, {"classify": Mock(return_value=cls), "apply_restrictions": Mock(return_value=({}, [])),
                         "remember_navigation": Mock()}),
        (endpoint_plane, {"managed_failure": AsyncMock(return_value=None), "shadow_count_for": AsyncMock(return_value=0),
                          "shadow_listener_count_for": AsyncMock(return_value=0)}),
        (core.pac, {"build": AsyncMock(return_value={}), "digest": Mock(return_value="lab")}),
        (core.user_suspend, {"expire": AsyncMock(return_value=None)}),
        (core.tool_sunset, {"check": AsyncMock(return_value=None), "call_verdict": Mock(return_value=None)}),
        (core.consent, {"missing": AsyncMock(return_value=None)}),
        # Controls of other policies on the same path are judged by their own checks.
        (core.self_confirm, {"gate": AsyncMock(return_value=(None, None))}),
        (core.requester_acl, {"check": AsyncMock(return_value=None)}),
        (core.file_scope, {"check": Mock(return_value=None)}),
        (core.call_replay, {"lookup": AsyncMock(return_value=("none", None)), "keep": AsyncMock()}),
        (core.volume, {"used": AsyncMock(return_value=0)}),
        (core.privacy, {"analyze": AsyncMock(return_value=[])}),
        (core.secret_scan, {"labels": AsyncMock(return_value=[])}),
        (core, {"policy_ledger": AsyncMock(), "_privacy_ignore": Mock(return_value=None),
                "_contract": AsyncMock(return_value={}), "_relationship_scope": AsyncMock(return_value={}),
                "_sequence_flags": AsyncMock(return_value=[]),
                "_policy": AsyncMock(return_value=policy or ALLOW), "enforcement_mode": AsyncMock(return_value=mode),
                "_call_upstream": upstream, "_inspected_result": AsyncMock(return_value=(RESULT, [])),
                "_remember_flow": AsyncMock()}),
    ]
    if not real_db:
        changes += [(core.db, {"fetch_one": AsyncMock(side_effect=fetch), "fetch_all": AsyncMock(return_value=[]),
                               "execute": AsyncMock(return_value=1)}),
                    (core, {"_reserve_call": AsyncMock(return_value={"duplicate_in_flight": False, "duplicate_unsettled": False}),
                           "_decision_payload": record})]
    if flow_sources is not None:
        changes[-1][1]["_flow_sources"] = AsyncMock(side_effect=_with_observed(list(flow_sources), flow_observed or {}))
    with ExitStack() as stack:
        for target, attributes in changes:
            for name, value in attributes.items():
                stack.enter_context(patch.object(target, name, value))
        return await core.execute_call(payload), upstream


def _with_observed(sources, observed):
    async def fake(user_token, server_id, cls, provider_hosted=False, outbound_text=None, seen=None, **_):
        if seen is not None:
            seen.update(observed)
        return sources
    return fake


def ran(upstream) -> bool:
    return upstream.await_count > 0
