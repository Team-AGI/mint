"""A typed input to the deployed OPA policy, never an executable policy source."""
from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
from typing import Literal

import httpx
from fastapi import HTTPException
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import core, db, review
from .policy_probes import self_test_cases


class EditorModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)


class Condition(EditorModel):
    field: Literal["tool.server", "tool.name", "tool.action", "principal.role",
                   "principal.department", "resource.data_class"]
    value: str = Field(min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f]+$")

    @model_validator(mode="after")
    def known_value(self):
        allowed = {"tool.action": ("r", "w", "x"), "resource.data_class": ("public", "nonimportant", "important")}
        if self.field in allowed and self.value not in allowed[self.field]:
            raise ValueError("선택한 조건에 맞는 값을 입력하세요.")
        return self


class Rule(EditorModel):
    base: str = Field(default="", max_length=120)
    name: str = Field(min_length=1, max_length=140, pattern=r"^[^\x00-\x1f\x7f]+$")
    when: list[Condition] = Field(max_length=6)
    action: Literal["Allow", "Alert", "Block"]


class Draft(EditorModel):
    mode: Literal["overlay", "replace"]
    rules: list[Rule] = Field(max_length=64)

    @model_validator(mode="after")
    def unique_rules(self):
        bases = set()
        for rule in self.rules:
            if (self.mode == "overlay") != bool(rule.base):
                raise ValueError("부분 수정에서만 기본 규칙을 선택하세요.")
            if rule.base and rule.base in bases:
                raise ValueError("같은 기본 규칙은 한 번만 수정할 수 있습니다.")
            bases.add(rule.base)
            if len({item.field for item in rule.when}) != len(rule.when):
                raise ValueError("한 규칙에서 같은 조건을 두 번 사용할 수 없습니다.")
        return self


class Change(EditorModel):
    revision: int = Field(ge=0)
    draft: Draft | None = None


def editable(entry: dict, pid: str) -> bool:
    return (entry.get("enforced_by") == "opa" and entry.get("status") in ("운영", "제한")
            and core.GATEWAY_ENVIRONMENT in entry.get("environments", [])
            and pid not in {"P-CONTROL-DEFAULT-001", "P-CONTROL-LEDGER-001"})


async def state() -> dict:
    return await db.fetch_one("SELECT * FROM policy_editor_state WHERE singleton")


async def verify(candidate: dict | None) -> list[dict]:
    """Exercise the same schema and enforceability checks as dispatch without calling tools."""
    if candidate and candidate["mode"] == "overlay":
        ledger = await core.opa_document("policy_ledger")
        if not isinstance(ledger, dict):
            raise HTTPException(503, "실행 중인 정책 관리대장을 읽지 못했습니다.")
        for rule in candidate["rules"]:
            pid = rule["base"]
            if not editable(ledger.get(pid, {}), pid):
                raise HTTPException(422, f"현재 환경에서 수정할 수 없는 규칙입니다. {pid}")
    baseline = json.loads(Path(__file__).with_name("self_test_baseline.json").read_text(encoding="utf-8"))
    cases = self_test_cases(baseline, mode="replace")
    if candidate and candidate["rules"]:
        sample = copy.deepcopy(baseline)
        sample["synthetic"] = True
        for condition in candidate["rules"][0]["when"]:
            parent, key = condition["field"].split(".")
            sample[parent][key] = condition["value"]
        cases.insert(0, {"name": "first-rule", "input": sample})
    try:
        results = await asyncio.gather(*(core.evaluate_policy(case["input"], candidate) for case in cases))
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:
        raise HTTPException(503, "정책 엔진 검증에 실패했습니다. 배포본과 연결 상태를 확인하세요.") from exc
    return [{"case": case["name"], "decision": result["decision"], "policy_id": result["policy_id"],
             "reason": result["reason"]} for case, result in zip(cases, results)]


async def _release_idle_reads() -> None:
    """Request actual process termination before switching policy.

    Never cancel an executing call here. The database guard still protects
    the final transaction if a new execution races this check.
    """
    rows = await db.fetch_all("""
        UPDATE local_jobs j SET stop_requested=true
         WHERE j.process_group=j.id AND j.state='done' AND j.stopped_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM local_jobs x WHERE x.process_group=j.id AND x.state='claimed')
         RETURNING j.id""")
    if not rows:
        return
    groups = [row['id'] for row in rows]
    end = asyncio.get_running_loop().time() + 5
    while await db.fetch_one(
            "SELECT 1 FROM local_jobs WHERE id=ANY(%s::uuid[]) AND stopped_at IS NULL LIMIT 1", (groups,)):
        if asyncio.get_running_loop().time() >= end:
            raise HTTPException(409, "PC에서 이전 연결의 종료를 확인 중입니다. 잠시 후 다시 적용하세요.")
        await asyncio.sleep(.1)


async def change(action: str, request: Change, actor: str) -> dict:
    current = await state()
    stale = HTTPException(409, "다른 변경이 저장됐습니다. 화면을 새로 고친 뒤 다시 시도하세요.")
    if current["revision"] != request.revision:
        raise stale
    next_revision = request.revision + 1
    draft = current["draft"]
    if action in ("save", "validate", "apply"):
        if request.draft is None:
            raise HTTPException(422, "편집할 초안을 입력하세요.")
        draft = request.draft.model_dump()
        candidate = {**draft, "revision": next_revision}
    elif action == "rollback":
        if not current["rollback_ready"]:
            raise HTTPException(409, "되돌릴 적용 이력이 없습니다.")
        candidate = current["previous"]
    elif action == "restore":
        candidate = None
    else:
        raise HTTPException(404, "지원하지 않는 편집 작업입니다.")

    samples = [] if action == "save" else await verify(candidate)
    if action == "validate":
        return {"state": current, "samples": samples}

    switching = action != "save"
    active = candidate if switching else current["active"]
    previous = current["active"] if switching else current["previous"]
    if switching and active != current["active"]:
        await _release_idle_reads()
    # Compare and swap after the OPA requests. Concurrent saves cannot silently
    # change the draft under validation or overwrite a newer applied version.
    async with db.transaction() as connection:
        updated = await db.fetch_one(
            """UPDATE policy_editor_state SET revision=revision+1, draft=%s, active=%s, previous=%s,
                       rollback_ready=%s, updated_at=now(), updated_by=%s
                 WHERE singleton AND revision=%s RETURNING *""",
            (Jsonb(draft) if draft else None, Jsonb(active) if active else None, Jsonb(previous) if previous else None,
             switching or current["rollback_ready"],
             actor, request.revision), connection=connection)
        if not updated:
            raise stale
        await review.record_event(
            "policy-editor-" + action, "recorded", "policy", next_revision, actor,
            scope={"active_revision": (active or {}).get("revision"), "mode": (active or {}).get("mode"),
                   "rules": len((draft or {}).get("rules", []))}, connection=connection)
    return {"state": updated, "samples": samples}
