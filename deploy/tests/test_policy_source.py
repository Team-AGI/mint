import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from deploy import policy_source
from full_stack_lab.gateway.app.policy_probes import self_test_cases

FAKE_FCNTL = SimpleNamespace(flock=Mock(), LOCK_EX=1)


class PolicySourceTests(unittest.TestCase):
    def test_default_overlay_and_explicit_replacement(self):
        examples = policy_source.REPO / "policy" / "examples"
        default = policy_source.prepare("default", None)
        overlay = policy_source.prepare("overlay", examples / "overlay")
        replacement = policy_source.prepare("replace", examples / "replace")

        base = json.loads(default["data.json"])
        patched = json.loads(overlay["data.json"])
        self.assertEqual(patched["restrictions"], {**base["restrictions"], "max_chars": 1500})
        self.assertEqual(patched["egress"], base["egress"])
        self.assertEqual(overlay["policy.rego"], default["policy.rego"])
        self.assertEqual(set(replacement), {"policy.rego", "policy_ledger.json"})

    def test_empty_replacement_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "no organization policy"):
                policy_source.prepare("replace", Path(folder))

    def test_failed_rollout_reinstates_previous_selection(self):
        with tempfile.TemporaryDirectory() as folder:
            runtime = Path(folder)
            previous = "a" * 64
            (runtime / previous).mkdir()
            (runtime / "active").write_text(previous + "\n")
            stage = runtime / "stage"
            policy = stage / "policy"
            policy.mkdir(parents=True)
            files = {"policy.rego": b"package mcp.authz\n"}
            (policy / "policy.rego").write_bytes(files["policy.rego"])
            policy_source.write_files(stage / "source", files)
            running = subprocess.CompletedProcess([], 0, stdout="opa\ngateway\n")
            rollout = Mock(side_effect=[RuntimeError("not ready"), None])
            with (
                patch.dict(sys.modules, {"fcntl": FAKE_FCNTL}),
                patch.object(policy_source, "RUNTIME", runtime),
                patch.object(policy_source, "compose", return_value=running),
                patch.object(policy_source, "rollout", rollout),
                patch.dict(policy_source.os.environ, {}, clear=True),
                self.assertRaisesRegex(RuntimeError, "not ready"),
            ):
                policy_source.select(stage, files, "apply", "replace")

            self.assertEqual(rollout.call_count, 2)
            rollout.assert_called_with(str(runtime / previous), "replace")
            self.assertEqual((runtime / "active").read_text().strip(), previous)

    def test_refresh_and_restore_rebuild_overlay_on_the_checked_out_default(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base = root / "default"
            runtime = root / "runtime"
            shutil.copytree(policy_source.DEFAULT, base)
            request = root / "request"
            policy_source.write_files(request, {
                "data.json": b'{"restrictions":{"max_chars":1500}}',
                "tests/rule_test.rego": b"package mcp.organization_test\ntest_example := true\n",
            })
            image = Mock()
            validator = Mock()
            with (
                patch.dict(sys.modules, {"fcntl": FAKE_FCNTL}),
                patch.object(policy_source, "DEFAULT", base),
                patch.object(policy_source, "RUNTIME", runtime),
                patch.object(policy_source, "prepare_opa_image", image),
                patch.object(policy_source, "validate", validator),
            ):
                policy_source.prepare_selection("restore", "overlay", request)
                original = policy_source.read_active()
                backup_source = root / "backup" / "opa-source"
                shutil.copytree(runtime / f"source-{original[2]}", backup_source)
                (request / "data.json").write_bytes(b'{"restrictions":{"max_chars":10}}')
                new_rule = (base / "policy.rego").read_bytes() + b"\n# updated shipping policy\n"
                (base / "policy.rego").write_bytes(new_rule)
                validator.side_effect = ValueError("invalid updated bundle")
                with self.assertRaisesRegex(ValueError, "invalid updated bundle"):
                    policy_source.prepare_selection("refresh", "default", None)
                self.assertEqual(policy_source.read_active(), original)

                validator.side_effect = None
                policy_source.prepare_selection("refresh", "default", None)
                refreshed = policy_source.read_active()
                self.assertNotEqual(refreshed[0], original[0])
                self.assertEqual(refreshed[1:], original[1:])
                self.assertEqual((runtime / refreshed[0] / "policy.rego").read_bytes(), new_rule)
                data = json.loads((runtime / refreshed[0] / "data.json").read_bytes())
                self.assertEqual(data["restrictions"]["max_chars"], 1500)
                self.assertTrue((runtime / f"source-{refreshed[2]}" / "tests/rule_test.rego").is_file())

                policy_source.prepare_selection("restore", "default", None)
                self.assertEqual(policy_source.read_active(), ("", "default", ""))
                policy_source.prepare_selection("restore", "overlay", backup_source)
                self.assertEqual(policy_source.read_active(), refreshed)
                self.assertEqual(image.call_count, 5)

    def test_nested_policy_files_are_rejected_before_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "subdirectory").mkdir()
            (path / "subdirectory" / "rules.rego").write_bytes(b"package mcp.authz\n")
            with self.assertRaisesRegex(ValueError, "unsupported policy directory"):
                policy_source.prepare("overlay", path)

    def test_prepare_opa_pulls_only_the_pinned_image_when_it_is_missing(self):
        image = policy_source.opa_image()
        result = subprocess.CompletedProcess([], 1)
        with (
            patch.object(policy_source.shutil, "which", return_value=None),
            patch.object(policy_source.subprocess, "run", return_value=result) as run,
        ):
            policy_source.prepare_opa_image()
        self.assertEqual(run.call_args_list[0].args[0], ["docker", "image", "inspect", image])
        self.assertEqual(run.call_args_list[1].args[0], ["docker", "pull", image])

    def test_overlay_retains_the_builtin_self_test_expectations(self):
        base = json.loads((policy_source.GATEWAY / "self_test_baseline.json").read_bytes())
        default = self_test_cases(base)
        self.assertEqual(self_test_cases(base, mode="overlay"), default)
        replacement = self_test_cases(base, mode="replace")
        self.assertTrue(all(case["expected"] for case in default))
        self.assertTrue(all(not case["expected"] for case in replacement))
        self.assertEqual([case["input"] for case in replacement], [case["input"] for case in default])

    def test_validator_uses_host_uid_and_checks_a_range_of_gateway_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            stage = Path(folder)

            def opa(command, **kwargs):
                if "--current" in command:
                    return b'{"builtins":[{"name":"json.match_schema"}]}'
                value = [{"decision": "Allow", "restrictions": {}}, True]
                return json.dumps({"result": [{"expressions": [{"value": value}]}]}).encode()

            with (
                patch.object(policy_source.shutil, "which", return_value=None),
                patch.object(policy_source.os, "getuid", return_value=1234, create=True),
                patch.object(policy_source.os, "getgid", return_value=1235, create=True),
                patch.object(policy_source.subprocess, "check_output", side_effect=opa) as evaluate,
                patch.object(policy_source.subprocess, "run"),
            ):
                policy_source.validate(stage)
            calls = [call for call in evaluate.call_args_list if "eval" in call.args[0]]
            samples = [json.loads(call.kwargs["input"])["sample"] for call in calls]
            self.assertEqual(len(samples), 7)
            self.assertIn({}, samples)
            self.assertTrue(any(s.get("principal", {}).get("shadow_listeners") == 1 for s in samples))
            self.assertTrue(any(s.get("contract", {}).get("registered") is False for s in samples))
            self.assertIn("1234:1235", calls[0].args[0])


if __name__ == "__main__":
    unittest.main()
