"""POL-E-11: content passed from one server to another needs an approved source, a purpose, and no credentials.

Runs through runpg.sh. The flow ledger (decisions of important reads) and the pre-send recheck use the real
PostgreSQL; the policy engine, upstream and inspection services are replaced (transfer_flow_support)."""
from __future__ import annotations

from unittest.mock import AsyncMock, Mock, patch

from app import core, db
from termination_lab_support import Checks, add_principal, apply_schema, run
from transfer_flow_support import SERVER, TOKEN, call, ran

CHECKS = Checks("POL-E-11 cross-server transfer")
REVIEW = {"purpose": "주간 보고 작성", "grade": "nonimportant", "accepts_from": ["source-server"]}
TOKEN_TEXT = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


async def judged(review: dict, sources: list[str], dlp=(), meta=None, policy=None):
    response, upstream = await call(review, action="w", flow_sources=sources, dlp=dlp, request_meta=meta, policy=policy, real_db=True)
    return response, ran(upstream)


async def decisions() -> None:
    response, sent = await judged(REVIEW, ["source-server"])
    CHECKS.ok("approved source and purpose: sent", response["decision"] == "Allow" and sent, policy=response["policy_id"])
    response, sent = await judged(REVIEW, [])
    CHECKS.ok("no content from another server: sent", response["decision"] == "Allow" and sent)
    response, sent = await judged(REVIEW, ["other-server"], policy={"decision": "Block", "policy_id": "P-FLOW-001", "reason": "x"})
    CHECKS.ok("unapproved source: blocked as POL-E-11 (the engine's P-FLOW-001 is renamed)",
              response["decision"] == "Block" and response["policy_id"] == "POL-E-11" and not sent
              and "other-server" in response["reason"], reason=response["reason"])
    response, sent = await judged({**REVIEW, "accepts_from": []}, ["source-server"])
    CHECKS.ok("unapproved source the engine let through: blocked", response["policy_id"] == "POL-E-11" and not sent)
    response, sent = await judged(REVIEW, ["source-server"], dlp=["github-token"])
    CHECKS.ok("credential mixed into approved content: blocked although approved",
              response["decision"] == "Block" and response["policy_id"] == "POL-E-11" and not sent and "인증정보" in response["reason"])
    response, sent = await judged(REVIEW, [], dlp=["github-token"])
    CHECKS.ok("a credential in content that came from no other server is not this control's", response["policy_id"] != "POL-E-11")
    response, sent = await judged({**REVIEW, "purposes": ["감사 대응"]}, ["source-server"])
    CHECKS.ok("two purposes, none stated: blocked", response["policy_id"] == "POL-E-11" and not sent and "지정" in response["reason"])
    response, sent = await judged({**REVIEW, "purposes": ["감사 대응"]}, ["source-server"], meta={"purpose": "감사 대응"})
    CHECKS.ok("two purposes, one stated: sent", response["decision"] == "Allow" and sent)
    response, sent = await judged(REVIEW, ["source-server"], meta={"purpose": "다른 목적"})
    CHECKS.ok("stated purpose differs: blocked", response["policy_id"] == "POL-E-11" and not sent)
    response, sent = await judged({k: v for k, v in REVIEW.items() if k != "purpose"}, ["source-server"])
    CHECKS.ok("no purpose recorded for the transfer: blocked", response["policy_id"] == "POL-E-11" and not sent)


async def recheck() -> None:
    # An important read on another server is recorded for real, so the ledger query has something to find.
    await call({"purpose": "자료 열람", "grade": "public"}, tool="read", action="r", data_class="important",
               server="source-server", real_db=True)
    policy_input = {"tool": {"name": "send", "base_action": "w", "action": "w", "provider_hosted": False},
                    "request": {"flow_sources": []}}
    spec = {"tool_reviews": {"send": REVIEW}}
    quiet = AsyncMock(return_value=[])

    async def run_recheck(inp: dict, arguments: dict, review_spec: dict = spec):
        with patch.object(core.registry, "server", Mock(return_value=review_spec)), \
                patch.object(core.secret_scan, "labels", quiet):
            async with db.transaction() as connection:
                return await core._dispatch_flow_recheck(connection, TOKEN, SERVER, inp, arguments)

    CHECKS.ok("a read that appeared between the decision and the send invalidates it",
              await run_recheck(policy_input, {"text": "hi"}) == "flow")
    known = {**policy_input, "request": {"flow_sources": ["source-server"]}}
    CHECKS.ok("same sources, approved, clean text: unchanged", await run_recheck(known, {"text": "hi"}) is None)
    CHECKS.ok("a credential in the text about to leave: blocked at the send",
              await run_recheck(known, {"text": "token " + TOKEN_TEXT}) == "flow")
    CHECKS.ok("approval withdrawn after the decision: blocked at the send",
              await run_recheck(known, {"text": "hi"}, {"tool_reviews": {"send": {**REVIEW, "accepts_from": []}}}) == "flow")
    with patch.object(core.secret_scan, "labels", AsyncMock(side_effect=core.privacy.InspectionUnavailable("lab"))), \
            patch.object(core.registry, "server", Mock(return_value=spec)):
        async with db.transaction() as connection:
            outcome = await core._dispatch_flow_recheck(connection, TOKEN, SERVER, known, {"text": "hi"})
    CHECKS.ok("scan unavailable while content crosses servers: blocked", outcome == "flow")


async def main() -> int:
    await apply_schema()
    await add_principal(TOKEN)
    await decisions()
    await recheck()
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
