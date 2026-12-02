"""Tunable values an administrator sets in the console instead of the deployment file.

The deployment value (environment) stays the default; a console value replaces it in the running gateway at
once and is kept in gateway_settings, so a restart applies it again. Reset drops every console value. The
gateway runs as one process, so setting the module attribute is the whole change; every reader looks the
attribute up at call time."""
from __future__ import annotations

import json

from . import alert_delivery, core, db, review, volume

SETTING = "tunable_overrides"
# key -> fields: (module, attribute, label, unit, minimum, maximum)
FIELDS = {
    "call_limit": [(core, "RATE_LIMIT_CALLS", "호출 수", "회", 1, 100_000), (core, "RATE_LIMIT_WINDOW_SECONDS", "시간창", "초", 1, 86_400)],
    "concurrency_limit": [(core, "CONCURRENCY_LIMIT", "동시 실행", "건", 1, 1_000)],
    "window_documents": [(volume, "DEFAULT_LIMIT", "문서 수", "건", 1, 1_000_000), (volume, "DEFAULT_MINUTES", "시간창", "분", 1, 1_440)],
    "result_limit": [(core, "MAX_RESULT_ITEMS", "결과 건수", "건", 1, 100_000), (core, "MAX_RESULT_BYTES", "결과 크기", "바이트", 1_024, 16_777_216)],
    "important_burst": [(core, "IMPORTANT_BURST_LIMIT", "접근 수", "회", 1, 10_000), (core, "IMPORTANT_BURST_MINUTES", "시간창", "분", 1, 1_440)],
    "block_streak": [(core, "BLOCK_STREAK_LIMIT", "차단 수", "회", 1, 10_000), (core, "BLOCK_STREAK_MINUTES", "시간창", "분", 1, 1_440)],
    "auto_suspend": [(core, "AUTO_SUSPEND_THRESHOLD", "차단 수", "회", 1, 1_000), (core, "AUTO_SUSPEND_WINDOW_SECONDS", "시간창", "초", 60, 86_400),
                     (core, "AUTO_SUSPEND_DURATION_SECONDS", "중지 시간", "초", 60, 604_800)],
    "alert_escalate": [(alert_delivery, "ESCALATE_SECONDS", "재알림 간격", "초", 60, 86_400)],
}
# The deployment values, captured before any console value is applied.
DEFAULTS = {attr: getattr(module, attr) for fields in FIELDS.values() for module, attr, *_ in fields}
_MODULES = {attr: module for fields in FIELDS.values() for module, attr, *_ in fields}


def _apply(values: dict) -> None:
    for attr, default in DEFAULTS.items():
        setattr(_MODULES[attr], attr, values.get(attr, default))


async def stored() -> dict:
    row = await db.fetch_one("SELECT value FROM gateway_settings WHERE key=%s", (SETTING,))
    try:
        values = json.loads(row["value"]) if row else {}
    except ValueError:
        values = {}
    return {k: v for k, v in values.items() if k in DEFAULTS and type(v) is int}


async def load() -> None:
    _apply(await stored())


def describe(key: str, values: dict) -> dict | None:
    fields = FIELDS.get(key)
    if not fields:
        return None
    return {"fields": [{"name": attr, "label": label, "unit": unit, "min": low, "max": high,
                        "value": getattr(module, attr), "default": DEFAULTS[attr]} for module, attr, label, unit, low, high in fields],
            "overridden": any(attr in values for _m, attr, *_ in fields)}


async def update(key: str, given: dict, actor: str) -> dict:
    fields = FIELDS.get(key)
    if not fields:
        raise LookupError(key)
    allowed = {attr: (label, low, high) for _m, attr, label, _u, low, high in fields}
    if set(given) - set(allowed) or not given:
        raise ValueError("이 값에서 바꿀 수 있는 항목이 아닙니다.")
    for attr, value in given.items():
        label, low, high = allowed[attr]
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"{label}는 {low:,} 이상 {high:,} 이하의 정수로 적으세요.")
    values = await stored()
    merged = {**values, **{attr: value for attr, value in given.items()}}
    # A value equal to the deployment default is not kept, so a later change of the deployment default applies.
    merged = {attr: value for attr, value in merged.items() if value != DEFAULTS[attr]}
    before = {attr: getattr(_MODULES[attr], attr) for attr in given}
    await _save(merged, actor)
    await review.record_event("tunable-change", "recorded", "settings", key, actor,
                              scope={"from": before, "to": {attr: merged.get(attr, DEFAULTS[attr]) for attr in given}})
    return describe(key, merged)


async def reset(actor: str) -> dict:
    values = await stored()
    await _save({}, actor)
    await review.record_event("tunable-reset", "recorded", "settings", "all", actor, scope={"from": values})
    return {"reset": sorted(values)}


async def _save(values: dict, actor: str) -> None:
    await db.execute(
        """INSERT INTO gateway_settings(key, value, updated_by) VALUES (%s,%s,%s)
           ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_by=EXCLUDED.updated_by, updated_at=now()""",
        (SETTING, json.dumps(values, sort_keys=True), actor))
    _apply(values)
