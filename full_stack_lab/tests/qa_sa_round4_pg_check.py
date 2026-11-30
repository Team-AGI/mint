"""QA-SA-018: a Windows local server stopped by the system is reported with its status, not refused as 422."""
from __future__ import annotations

import asyncio

from app import local_jobs, main
from termination_lab_support import Checks, apply_schema

CHECKS = Checks("QA-SA 4차 수정")


async def run() -> int:
    await apply_schema()
    report = main.LocalJobResult(error="x", stopped=True,
                                 diagnostics={"kind": "exited", "exit_code": 0xC0000022, "stderr_tail": ""})
    CHECKS.ok("NTSTATUS 종료 코드를 받음", report.diagnostics.exit_code == 0xC0000022)
    text = await local_jobs.failure_message("로컬 MCP 실행을 완료하지 못했습니다", report.diagnostics.model_dump())
    CHECKS.ok("접근 거부를 사람이 읽는 말로", "0xc0000022" in text and "접근 거부" in text, text=text)
    posix = await local_jobs.failure_message("x", {"kind": "exited", "exit_code": 1, "stderr_tail": ""})
    CHECKS.ok("POSIX 종료 코드는 그대로", posix.endswith("종료 코드 1"), text=posix)
    return CHECKS.finish()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run()))
