"""Local runner checks without a gateway, device identity, installer or MCP process."""
import contextlib
import hashlib
import http.client
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


AGENT = Path(__file__).resolve().parents[2] / "endpoint-agent"
spec = importlib.util.spec_from_file_location("runner_under_test", AGENT / "local-runner.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
source = runner.helper("stdio_source")
JOBS = "/api/endpoint/local-jobs"
CONTROL = JOBS + "/sample/control"
START = JOBS + "/sample/start"


class Reply(io.BytesIO):
    def __init__(self, payload=b'{"ok":true}', status=200, closing=False):
        super().__init__(payload)
        self.status, self.will_close = status, closing
        self.reason, self.headers = "test", {}


class Transport(unittest.TestCase):
    def setUp(self):
        self.config = {"gateway_url": "https://gateway.example:8443", "device_key": "fixture",
                       "ca_certificate": "certificate", "ca_sha256": "digest", "tailscale_node_id": "device"}
        self.verify = Mock(return_value=object())
        self.fallback = Mock(return_value={"fallback": True})
        self.send = runner.JobTransport(self.fallback, self.verify)
        self.opened = []

        def connect(*args, **kwargs):
            conn = Mock()
            conn.getresponse.side_effect = Reply
            self.opened.append(conn)
            return conn

        factory = patch.object(http.client, "HTTPSConnection", side_effect=connect)
        self.connect = factory.start()
        self.addCleanup(factory.stop)
        self.addCleanup(self.send.close)

    def test_verified_transport_reuses_connection_but_sends_current_identity_and_body(self):
        self.assertEqual(self.send(self.config, CONTROL), {"ok": True})
        self.connect.assert_called_once_with("gateway.example", 8443, timeout=15, context=self.verify.return_value)
        self.verify.assert_called_once_with(self.config)
        conn = self.opened[0]
        conn.getresponse.side_effect = lambda: Reply(b'{"generation":2}')
        current = {**self.config, "device_key": "rotated"}
        self.assertEqual(self.send(current, START, {}), {"generation": 2})
        self.assertEqual(len(self.opened), 1)
        first, second = conn.request.call_args_list
        self.assertEqual(first.args[:3], ("GET", CONTROL, None))
        self.assertEqual(second.args[:3], ("POST", START, b"{}"))
        self.assertEqual(first.args[3]["X-Endpoint-Key"], "fixture")
        self.assertEqual(second.args[3]["X-Endpoint-Key"], "rotated")
        self.send.close()
        self.send.close()
        conn.close.assert_called_once()

    def test_trust_change_and_failed_verification(self):
        self.send(self.config, CONTROL)
        for key in ("ca_sha256", "ca_certificate", "tailscale_node_id", "gateway_url"):
            previous = self.opened[-1]
            self.config[key] = "https://next.example" if key == "gateway_url" else "changed"
            self.send(self.config, CONTROL)
            previous.close.assert_called_once()
            self.assertIsNot(self.opened[-1], previous)
        self.verify.side_effect = ValueError("untrusted")
        with self.assertRaises(ValueError):
            self.send({**self.config, "ca_sha256": "different"}, CONTROL)
        self.opened[-1].close.assert_called_once()
        self.assertEqual(len(self.opened), 5)
        self.fallback.assert_not_called()

    def test_platform_verifier_rejects_an_invalid_gateway_before_connect(self):
        managed = runner.helper("managed-windows" if os.name == "nt" else "managed-linux")
        send = runner.JobTransport(self.fallback, managed.verify_transport)
        for url in ("https://gateway.example/prefix", "https://gateway.example/?q=1",
                    "https://gateway.example/#fragment"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                send({"gateway_url": url, "device_key": "fixture"}, CONTROL)
        self.connect.assert_not_called()
        self.fallback.assert_not_called()

    def test_age_idle_and_connection_close_header(self):
        with patch.object(runner.time, "monotonic", return_value=1) as clock:
            self.send(self.config, CONTROL)
            for clock.return_value in range(6, 67, 5):
                self.send(self.config, CONTROL)
            self.assertEqual(len(self.opened), 2)
            clock.return_value += self.send.MAX_IDLE + 1
            self.send(self.config, CONTROL)
            self.assertEqual(len(self.opened), 3)
            self.opened[-1].getresponse.side_effect = lambda: Reply(closing=True)
            self.send(self.config, CONTROL)
            self.send(self.config, CONTROL)
            self.assertEqual(len(self.opened), 4)
            for conn in self.opened[:-1]:
                conn.close.assert_called_once()

    def test_no_replay_after_ambiguous_send_or_receive(self):
        # Even GET can claim a job, renew a lease or record an expired job.
        for path, body in [(JOBS + "?wait=5", None), (CONTROL, None), (JOBS + "/recovery", None),
                           (START, {}), (JOBS + "/sample", {"stopped": True})]:
            for operation, failure in (("request", BrokenPipeError), ("getresponse", http.client.RemoteDisconnected)):
                with self.subTest(path=path, failure=failure):
                    self.send(self.config, CONTROL)
                    conn = self.opened[-1]
                    count = len(self.opened)
                    conn.request.reset_mock()
                    getattr(conn, operation).side_effect = failure
                    with self.assertRaises(failure):
                        self.send(self.config, path, body)
                    conn.request.assert_called_once()
                    conn.close.assert_called_once()
                    self.assertEqual(len(self.opened), count)
                    self.fallback.assert_not_called()

    def test_http_error_redirect_malformed_response_and_size_discard_the_connection(self):
        for status in (302, 401, 403, 409, 503):
            self.send(self.config, CONTROL)
            conn = self.opened[-1]
            conn.getresponse.side_effect = lambda: Reply(b"refused", status)
            with self.assertRaises(urllib.error.HTTPError) as caught:
                self.send(self.config, START, {})
            self.assertEqual(caught.exception.code, status)
            self.assertEqual(caught.exception.read(), b"refused")
            caught.exception.close()
            conn.close.assert_called_once()
        for payload in (b"bad json", b"{}" + b" " * self.send.MAX_RESPONSE):
            self.send(self.config, CONTROL)
            conn = self.opened[-1]
            conn.getresponse.side_effect = lambda: Reply(payload)
            with self.assertRaises(ValueError):
                self.send(self.config, CONTROL)
            conn.close.assert_called_once()
        self.fallback.assert_not_called()

    def test_fallback_preserves_options_and_http_drops_https_connection(self):
        self.send(self.config, CONTROL)
        stream = io.BytesIO()
        self.send(self.config, "/api/endpoint/local-sources/example", download=stream, deadline=99)
        self.fallback.assert_called_once_with(self.config, "/api/endpoint/local-sources/example", None,
                                              download=stream, deadline=99)
        self.send(self.config, CONTROL, credential=False)
        self.fallback.assert_called_with(self.config, CONTROL, None, credential=False)
        other = {**self.config, "gateway_url": "http://localhost"}
        self.send(other, CONTROL)
        self.fallback.assert_called_with(other, CONTROL, None)
        self.opened[0].close.assert_called_once()

    def test_threads_never_share_a_socket(self):
        barrier = threading.Barrier(2, timeout=4)

        def worker():
            try:
                self.send(self.config, CONTROL)
                barrier.wait()
                self.send(self.config, CONTROL)
            finally:
                self.send.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = [pool.submit(worker) for _ in range(2)]
            for future in pending:
                future.result()
        self.assertEqual(len(self.opened), 2)
        for conn in self.opened:
            self.assertEqual(conn.request.call_count, 2)
            conn.close.assert_called_once()


def digest(value):
    return hashlib.sha256(runner.canonical(value)).hexdigest()


class LocalExecution(unittest.TestCase):
    def setUp(self):
        future = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        manifest = {"server_id": "fixture", "approval": {"generation": 1}, "source": {}}
        identity = dict(manifest_sha256=digest(manifest), policy_generation=1, device_epoch=1, device_policy="policy",
                        policy_version="current", control_sha256="control", account_uid=1001)
        self.job = dict(identity, manifest=manifest, signature="fixture", server_id="fixture", id="sample",
                        lease_until=future, method="tools/call", params={"name": "read", "arguments": {}})
        self.config = {"uid": 1001, "manifest_pubkey": "pinned"}
        pin = dict(description_sha256=digest(""), schema_sha256=digest({}), output_schema_sha256=digest(None))
        self.grant = dict(identity, revoked=False, lifecycle="OPERATING", signature_generation=1, deadline=future,
                          expires_at=future, contracts={"read": pin}, protocol_version=runner.PROTOCOL)
        self.events = []

    def execute(self, grants, signed=True):
        events = self.events

        class Session:
            def __init__(self, prepared, account, check, *args):
                check()
                events.append("spawn")

            def mapping(self, namespace):
                return {"engine": namespace}

            def request(self, method, *args):
                events.append(method)
                return {"initialize": {"protocolVersion": runner.PROTOCOL}, "tools/list": {"tools": [{"name": "read"}]},
                        "tools/call": {"ok": True}}[method]

            def _send(self, message):
                pass

            def stop(self):
                events.append("stop")
                return True

        def reply(config, path, body=None):
            events.append(path)
            return grants.pop(0)

        self.gateway = Mock(spec=runner.JobTransport, side_effect=reply)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(runner, "signed", return_value=signed))
            stack.enter_context(patch.object(runner, "ProcessSession", Session))
            stack.enter_context(patch.object(source, "prepare", return_value=()))
            self.threads = stack.enter_context(patch.object(runner.threading, "Thread"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            return runner.execute_job(self.config, self.job, self.gateway, SimpleNamespace(pw_uid=1001))

    def test_fresh_start_grant_then_live_control_before_call(self):
        answer = self.execute([self.grant] * 4)
        self.assertEqual(answer["result"], {"ok": True})
        self.assertEqual(self.events, [CONTROL, START, "spawn", CONTROL, "initialize",
                                       "tools/list", CONTROL, "tools/call", "stop"])
        # The worker has set its cancellation event. Let its captured watchdog exit.
        self.gateway.close.assert_not_called()
        self.threads.call_args_list[0].kwargs["target"]()
        self.gateway.close.assert_called_once()

    def test_manifest_and_account_checks_precede_gateway_contact(self):
        with self.assertRaises(ValueError):
            self.execute([], signed=False)
        self.config["uid"] = 1002
        with self.assertRaises(ValueError):
            self.execute([])
        self.assertEqual(self.events, [])

    def test_rejected_start_cannot_spawn(self):
        for change in ({"revoked": True}, {"device_epoch": 3}, {"signature_generation": 2},
                       {"deadline": "2000-01-01T00:00:00+00:00"}):
            with self.subTest(change=change):
                self.events.clear()
                answer = self.execute([self.grant, {**self.grant, **change}])
                self.assertIn("error", answer)
                self.assertEqual(self.events, [CONTROL, START])

    def test_revocation_or_removed_contract_after_listing_blocks_the_call(self):
        for change in ({"revoked": True}, {"contracts": {}}):
            with self.subTest(change=change):
                self.events.clear()
                answer = self.execute([self.grant] * 3 + [{**self.grant, **change}])
                self.assertIn("error", answer)
                self.assertNotIn("tools/call", self.events)
                self.assertEqual(self.events[-1], "stop")


class SourceMetadata(unittest.TestCase):
    def test_same_digest_as_original_path_walk(self):
        def reference(folder):
            stats = [(str(p.relative_to(folder)), info.st_size, info.st_mtime_ns, info.st_ino)
                     for p in folder.rglob("*") if p.name != source.VERIFIED for info in [p.lstat()]]
            return hashlib.sha256(json.dumps(sorted(stats)).encode()).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / "폴더 with spaces" / ".nested"
            tree.mkdir(parents=True)
            (root / "empty").mkdir()
            file = tree / "entry.py"
            file.write_bytes(b"fixture")
            (tree / source.VERIFIED).touch()
            if os.name != "nt":
                (root / "folder-link").symlink_to(tree, target_is_directory=True)
                (root / "dangling-link").symlink_to("absent")
            first = source.fingerprint(root)
            self.assertEqual(first, reference(root))
            (root / source.VERIFIED).write_text("ignored", encoding="ascii")
            self.assertEqual(first, source.fingerprint(root))
            file.write_bytes(b"changed fixture")
            self.assertNotEqual(first, source.fingerprint(root))
            self.assertEqual(reference(root), source.fingerprint(root))

    def test_ready_legacy_directory_reused_without_download_and_timeout_still_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = {"server_id": "fixture", "source": {"runtime": "python", "commit": "a" * 40,
                        "entrypoint": "entry.py", "lock": "requirements.lock", "sha256": "b" * 64,
                        "lock_sha256": "c" * 64}, "command": [], "image": "", "mounts": [], "env": {}}
            legacy = root / digest(manifest)[:16]
            (legacy / "source").mkdir(parents=True)
            (legacy / "source/entry.py").touch()
            (legacy / ".ready.json").write_text(json.dumps(source.inventory(legacy)), encoding="utf-8")
            config = {"source_root": str(root), "source_protected": lambda path: True}
            request = Mock(side_effect=AssertionError("unexpected download"))
            check = Mock()
            _, folder, _ = source.prepare(config, manifest, request, check)
            check.assert_called_once()
            self.assertEqual(folder, legacy)
            with self.assertRaises(TimeoutError):
                source.prepare(config, manifest, request, seconds=0)
            request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
