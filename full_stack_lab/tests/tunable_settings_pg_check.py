"""Tuning values set in the console apply to the running gateway at once, survive a restart and reset to the
deployment defaults; values outside the bounds are refused."""
from __future__ import annotations

import asyncio

from app import core, tunable_settings, volume
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("조정 값 화면 변경·초기화")


async def refused(coro) -> bool:
    try:
        await coro
    except (ValueError, LookupError):
        return True
    return False


async def main() -> int:
    await apply_schema()
    default_calls, default_docs = tunable_settings.DEFAULTS["RATE_LIMIT_CALLS"], tunable_settings.DEFAULTS["DEFAULT_LIMIT"]
    out = await tunable_settings.update("call_limit", {"RATE_LIMIT_CALLS": default_calls + 40}, "lab-admin")
    CHECKS.ok("저장 즉시 실행 중인 값이 바뀜", core.RATE_LIMIT_CALLS == default_calls + 40 and out["overridden"], out=out)
    await tunable_settings.update("window_documents", {"DEFAULT_LIMIT": 1234}, "lab-admin")
    CHECKS.ok("시간창 기본 문서 수도 바뀜", volume.terms({}) == (1234, tunable_settings.DEFAULTS["DEFAULT_MINUTES"]))
    CHECKS.ok("범위를 넘는 값은 거부", await refused(tunable_settings.update("call_limit", {"RATE_LIMIT_CALLS": 0}, "lab-admin")))
    CHECKS.ok("다른 값의 항목은 거부", await refused(tunable_settings.update("call_limit", {"DEFAULT_LIMIT": 10}, "lab-admin")))
    CHECKS.ok("화면에서 못 바꾸는 값은 거부", await refused(tunable_settings.update("self_confirm", {"X": 1}, "lab-admin")))
    core.RATE_LIMIT_CALLS = default_calls  # what a restart starts from
    await tunable_settings.load()
    CHECKS.ok("재시작 뒤에도 저장한 값이 다시 적용됨", core.RATE_LIMIT_CALLS == default_calls + 40)
    await tunable_settings.reset("lab-admin")
    CHECKS.ok("초기화하면 배포 기본 값으로 돌아감", core.RATE_LIMIT_CALLS == default_calls and volume.DEFAULT_LIMIT == default_docs
              and await tunable_settings.stored() == {})
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
