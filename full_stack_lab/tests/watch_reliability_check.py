"""Device reporting regression tests. System APIs and network replies are simulated."""
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2] / "endpoint-agent"


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


queue = module("offline_buffer")
win = module("windows_watch")
agent = module("agent")
if sys.platform.startswith("linux"):
    linux = module("managed-linux")
    kw = module("kernel_watch")


class Delivery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "watch.jsonl"
        self.send, self.error = Mock(), Mock()
        self.box = queue.WatchOutbox(self.path, self.send, self.error)
        self.event = {"event_id": "test-report-01", "provenance": {"raw_sha256": "e" * 64}}

    def test_disconnect_restart_and_duplicate_receipt(self):
        self.box.put(self.event)
        self.send.side_effect = OSError
        with self.assertRaises(OSError):
            self.box.drain()
        reply = Mock(return_value={"received": 1, "accepted": 0, "duplicates": 1})
        reboot = queue.WatchOutbox(self.path, reply, self.error)
        self.assertTrue(reboot.wake.is_set())
        reboot.drain()
        reply.assert_called_once_with([self.event])
        self.assertEqual(reboot.buffer.pending(), [])

    def test_missing_or_incomplete_ack_keeps_record(self):
        self.box.put(self.event)
        for response in (None, {}, {"received": True}, {"received": 0}):
            self.send.return_value = response
            with self.assertRaises(ValueError):
                self.box.drain()
            self.assertEqual(len(self.box.buffer.pending()), 1)

    def test_concurrent_enqueue_during_transmission(self):
        self.box.put(self.event)
        other = {"event_id": "test-report-02", "provenance": {"raw_sha256": "a" * 64}}

        def receive(batch):
            if batch == [self.event]:
                self.box.put(other)
            return {"received": 1}

        self.send.side_effect = receive
        self.box.drain()
        self.assertEqual(self.send.call_count, 2)
        self.send.assert_called_with([other])

    def test_refuse_raw_fields_even_when_logger_fails(self):
        self.error.side_effect = OSError
        self.box.put(dict(self.event, raw="must not persist"))
        self.error.assert_called_once_with("ValueError")
        self.assertEqual(self.box.buffer.pending(), [])


class Windows(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.watch = win.Watch("sample", "", None, None, self.events.extend)

    def test_health_requires_successful_scan(self):
        with patch.object(win, "process_ids", return_value={99}), \
                patch.object(win, "processes", return_value={99: (0, 42, "demo")}), \
                patch.object(win, "descends", return_value=False), \
                patch.object(win, "examine", side_effect=[OSError, None]) as examine:
            with self.assertRaises(OSError):
                self.watch.scan()
            self.assertFalse(self.watch.alive())
            self.watch.scan()
            self.assertTrue(self.watch.alive())
            self.assertEqual(examine.call_count, 2)

    def test_outcome_and_metadata(self):
        api = Mock()
        with patch.object(win, "kernel", api, create=True), patch.object(win, "owner", return_value="sample"), \
                patch.object(win, "command_line", return_value="private arguments"), \
                patch.object(win, "current_directory", return_value=""), \
                patch.object(win, "image_path", return_value=r"C:\user\app.exe"):
            for enforce, result, action in [(False, 0, "observed"), (True, 0, "block_failed"), (True, 1, "blocked")]:
                api.TerminateProcess.return_value = result
                found = win.examine(100, "sample", lambda *_: {
                    "transport": "sse", "target": "https://example.org/private", "evidence": "shape"}, enforce)
                self.watch.record(100, 123, found, "")
                self.assertEqual(self.events[-1]["details"]["action"], action)
                self.assertEqual(self.events[-1]["details"]["target"], "example.org")
                self.assertEqual(self.events[-1]["details"]["process"], "app.exe")
            self.assertEqual(api.TerminateProcess.call_count, 2)
        self.assertEqual([e["denial_class"] for e in self.events], ["unknown", "unknown", "blocked_attempt"])
        self.assertNotIn("private", json.dumps(self.events))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux service")
class Linux(unittest.TestCase):
    def test_restart_and_distinct_reports(self):
        report = kw.Reporter(None)
        report.agent, report.outbox = agent, Mock()
        with contextlib.redirect_stdout(io.StringIO()):
            for _ in range(2):
                report({"method": "restart", "action": "restarted"}, {"t": 12, "tid": 0}, "kill-attempt")
        a, b = [call.args[0] for call in report.outbox.put.call_args_list]
        self.assertEqual(a["kind"], "kill-attempt")
        self.assertNotEqual(a["provenance"]["raw_sha256"], b["provenance"]["raw_sha256"])

    def test_signal_failure_is_not_a_receipt(self):
        watcher = kw.Watch(SimpleNamespace(mode="block", exempt=[], gateway_host=[]), Mock())
        watcher.notice, watcher.resume = Mock(), Mock()
        with patch.object(kw.os, "kill", side_effect=PermissionError):
            self.assertFalse(watcher.block(123, "fixture"))
            watcher.resume.assert_not_called()
            watcher.pending[123] = 1
            self.assertFalse(watcher.block(123, "fixture"))
            watcher.resume.assert_called_once_with(123)

    def test_health_validates_sensor_parent_and_image(self):
        state = json.dumps({"ready": True, "sensor_pid": 2, "pid": 1})
        with patch.object(Path, "read_bytes", return_value=b"kernel_watch.py"), \
                patch.object(Path, "read_text", side_effect=[state, "PPid: 9", state, "PPid: 1", state, "PPid: 1", "[]"]), \
                patch.object(Path, "resolve", side_effect=[Path("/other"), linux.KWATCH]):
            self.assertFalse(linux.kernel_watch_alive(1, 0))
            self.assertFalse(linux.kernel_watch_alive(1, 0))
            self.assertTrue(linux.kernel_watch_alive(1, 0))
            self.assertFalse(linux.kernel_watch_alive(1, 0))


if __name__ == "__main__":
    unittest.main()
