"""Offline checks for standalone employee terminal navigation and intake."""
import contextlib
import io
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "endpoint-agent"))
import kit_access
import kit_screen


class TerminalTest(unittest.TestCase):
    def test_narrow_monochrome_bar_keeps_active_tab(self):
        for index, name in enumerate(kit_screen.PAGES):
            bar = kit_screen.tab_bar(index, "none", 42)
            self.assertIn(f"[{index + 1} {name}]", bar.text)
            self.assertLessEqual(kit_screen.width(bar.text), 42)

    def test_scroll_reaches_the_second_request_table(self):
        moment = "2026-12-13T12:00:00+09:00"
        data = {
            "requests": [{"name": f"시험 요청 {i:02}", "status": "OPEN", "created_at": moment} for i in range(12)],
            "applications": [{"name": "확인문서", "status": "APPROVED", "created_at": moment}],
        }
        screen = SimpleNamespace(page=3, access=kit_access, data=data, language="ko", summary={},
                                 scroll=0, scroll_max=0, notice="")
        screen.keys = kit_screen.page_keys(screen, None, None)
        tabs = kit_screen.tab_bar(screen.page, "none", 42, data)

        def rendered():
            rows = kit_screen.console_page(screen, 44, 12, "none", kit_screen.UTF, tabs)
            self.assertLessEqual(len(rows), 11)
            self.assertTrue(all(kit_screen.width(row.text) <= 44 for row in rows))
            return "\n".join(row.text for row in rows)

        self.assertIn("스크롤", rendered())
        self.assertGreater(screen.scroll_max, 0)
        screen.scroll = screen.scroll_max
        self.assertIn("확인문서", rendered())

    def test_narrow_call_selection_fits_inside_the_card(self):
        columns = ("번호", *kit_access.CALL_COLUMNS)
        rows = [(1, "시간 정보", "Codex", "경로 정보", "긴 서버와 도구의 이름", "허용", "응답 정보")]
        table = kit_screen.table_rows(columns, rows, 38, "none", selected=0)
        self.assertTrue(table[1].text.startswith("> "))
        self.assertTrue(all(kit_screen.width(row.text) <= 38 for row in table))

    def test_intake_asks_only_for_address_and_purpose(self):
        address = "https://docs.example.invalid/mcp"
        purpose = "사내 업무용 문서를 검색합니다"
        with (patch("builtins.input", side_effect=(address, purpose, "")) as entered,
              patch.object(kit_access, "mint_request", return_value="요청함") as request,
              contextlib.redirect_stdout(io.StringIO())):
            kit_screen.new_request(kit_access, "offline")
        request.assert_called_once_with("offline", "docs.example.invalid/mcp", address, purpose)
        self.assertIn("대상 주소", entered.call_args_list[0].args[0])
        self.assertIn("사용 목적", entered.call_args_list[1].args[0])


if __name__ == "__main__":
    unittest.main()
