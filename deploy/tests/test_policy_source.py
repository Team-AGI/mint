import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from deploy import policy_source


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
            running = subprocess.CompletedProcess([], 0, stdout="opa\ngateway\n")
            rollout = Mock(side_effect=[RuntimeError("not ready"), None])
            with (
                patch.dict(sys.modules, {"fcntl": SimpleNamespace(flock=Mock(), LOCK_EX=1)}),
                patch.object(policy_source, "RUNTIME", runtime),
                patch.object(policy_source, "compose", return_value=running),
                patch.object(policy_source, "rollout", rollout),
                patch.dict(policy_source.os.environ, {}, clear=True),
                self.assertRaisesRegex(RuntimeError, "not ready"),
            ):
                policy_source.select(stage, files, "apply", "replace")

            self.assertEqual(rollout.call_count, 2)
            rollout.assert_called_with(str(runtime / previous))
            self.assertEqual((runtime / "active").read_text().strip(), previous)


if __name__ == "__main__":
    unittest.main()
