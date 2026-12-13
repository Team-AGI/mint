"""Test the helper with a child-process fake PC CLI and no network."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import intake


def fake_cli(root, list_args, submit_response, show_response=None, flavor="sa"):
    fake = root / (flavor + "_mint.py")
    fake.write_text(
        f"""import json
import os
import sys
from pathlib import Path
args = sys.argv[1:]
with Path(os.environ["MINT_FAKE_LOG"]).open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\\n")
if args[-1:] == ["--help"]:
    helps = {{("request",): "--source --purpose", ("requests",): "--json"}}
    if {flavor!r} != "sa" or tuple(args[:-1]) not in helps:
        sys.exit(2)
    print(helps[tuple(args[:-1])])
elif args == {list_args!r}:
    print(os.environ["MINT_FAKE_LIST"])
elif args[:2] == ["request", "show"]:
    print({show_response!r})
elif os.environ.get("MINT_FAKE_FAIL"):
    sys.exit(1)
else:
    print({submit_response!r})
""", encoding="utf-8",
    )
    return [sys.executable, "-X", "utf8", "-B", str(fake)]


class IntakeTest:
    address = "https://docs.example.com/mcp"
    purpose = '정책 문장 "검토" & $(example) %PATH%를 검색합니다'

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.log = self.root / "argv.jsonl"

    def run_helper(self, argv, document=None, fail=False, candidates=None):
        env = {
            "MINT_FAKE_LOG": str(self.log),
            "MINT_FAKE_LIST": json.dumps(self.empty if document is None else document),
            "MINT_FAKE_FAIL": "yes" if fail else "",
        }
        selector = (patch.object(intake, "cli_prefix", return_value=self.cli) if candidates is None else
                    patch.object(intake, "executable_prefix", side_effect=candidates.__getitem__))
        out = io.StringIO()
        err = io.StringIO()
        with (patch.dict(os.environ, env), patch.object(sys, "argv", ["intake.py", *argv]),
              selector,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            code = intake.main()
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def submit(self, address=None, purpose=None, **settings):
        return self.run_helper([
            "submit", "--address=" + (self.address if address is None else address),
            "--purpose=" + (self.purpose if purpose is None else purpose),
        ], **settings)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text("utf-8").splitlines()] if self.log.exists() else []

    def test_invalid_inputs_do_not_call_cli(self):
        for address in (
            "https://employee:secret@docs.example.com/mcp", self.address + "?token=private", "not-url"
        ):
            self.assertEqual(self.submit(address=address)[0], 1)
        self.assertEqual(self.submit(purpose="업무 목적입니다 password=secret")[0], 1)
        self.assertEqual(self.calls(), [])

    def test_submit_failure_does_not_repeat_mutation(self):
        code, response, error = self.submit(fail=True)
        self.assertEqual(code, 1)
        self.assertIsNone(response)
        self.assertIn("상태를 조회", error)
        self.assertEqual(len(self.calls()), 2)



class StandaloneIntakeTest(IntakeTest, unittest.TestCase):
    empty = {"requests": [], "applications": []}

    def setUp(self):
        super().setUp()
        self.list_args = ["requests", "--json"]
        self.cli = fake_cli(self.root, self.list_args, "요청함 · 관리자 검토 대기")

    def test_submit_and_preserve_literal_arguments(self):
        code, reply, _ = self.submit()
        self.assertEqual((code, reply), (0, {"state": "접수", "name": "docs.example.com/mcp"}))
        self.assertEqual(self.calls(), [
            self.list_args,
            ["request", "docs.example.com/mcp", "--source=" + self.address, "--purpose=" + self.purpose],
        ])
        self.assertEqual(intake.target_name("https://github.com/example/repo/tree/main/src/doc"),
                         "github.com/example/repo/src/doc")

    def test_current_approved_revision_is_success_without_a_new_request(self):
        self.cli = fake_cli(self.root, self.list_args, "이미 최신 승인 판을 쓰고 있습니다.")
        address = "https://github.com/example/repo"
        code, reply, error = self.submit(address=address)
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(reply, {"name": "github.com/example/repo",
                                 "state": "최신 승인 판 사용 중", "next": "mint servers"})
        self.assertEqual(self.calls(), [
            self.list_args,
            ["request", "github.com/example/repo", "--source=" + address, "--purpose=" + self.purpose],
        ])

    def test_revision_review_is_distinct_from_an_unknown_success_message(self):
        address = "https://github.com/example/repo"
        self.cli = fake_cli(self.root, self.list_args, "이미 승인된 서버입니다. 새 판 검토를 관리자에게 요청했습니다.")
        self.assertEqual(self.submit(address=address)[1]["state"], "새 판 검토 안내")
        self.cli = fake_cli(self.root, self.list_args, "처리 결과를 알 수 없습니다.")
        code, reply, error = self.submit(address=address)
        self.assertEqual((code, reply), (1, None))
        self.assertIn("상태를 조회", error)

    def test_existing_request_and_status_are_reads(self):
        row = {"name": "docs.example.com/mcp", "status": "VALIDATION_QUEUED"}
        document = {"requests": [row], "applications": [row]}
        self.assertEqual(self.submit(document=document)[1], {"state": "기존 신청", "requests": [row]})
        self.assertEqual(self.run_helper(["status", "--address=" + self.address], document)[1],
                         {"requests": [row]})
        self.assertEqual(self.calls(), [self.list_args, self.list_args])

    def test_wrong_mint_cli_shape_does_not_submit(self):
        self.assertEqual(self.submit(document={"requests": []})[0], 1)
        self.assertEqual(self.calls(), [self.list_args])

    def test_explicit_renamed_cli_is_verified_before_any_write(self):
        mfl = fake_cli(self.root, [], "wrong", flavor="mfl")
        args = ["--cli=renamed", "submit", "--address=" + self.address, "--purpose=" + self.purpose]
        self.assertEqual(self.run_helper(args, candidates={"renamed": mfl})[0], 1)
        self.assertEqual(self.run_helper(args, candidates={"renamed": self.cli})[0], 0)
        self.assertEqual(self.calls(), [
            ["request", "--help"], ["request", "--help"], ["requests", "--help"], self.list_args,
            ["request", "docs.example.com/mcp", "--source=" + self.address, "--purpose=" + self.purpose],
        ])

    def test_windows_uses_installed_python_entry(self):
        shim = self.root / "bin" / "mint.cmd"
        python = self.root / "python" / "python.exe"
        entry = self.root / "windows_status.py"
        python.parent.mkdir()
        python.touch()
        entry.touch()
        self.assertEqual(intake.windows_prefix(shim),
                         [str(python), "-X", "utf8", "-B", "-I", "-S", str(entry)])


if __name__ == "__main__":
    unittest.main()
