"""PC kit install failures show the kit's own sentence, and what to do next, instead of a class name.

Every refusal the kit writes itself (KitRefusal) reaches the screen whole. A library ValueError can carry a URL,
a response fragment or a secret, so it still shows only its kind. Runs on Linux, no network, no root.
"""
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "endpoint-agent"
RESULTS = []


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, AGENT / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


def refusal(call):
    try:
        call()
    except ValueError as exc:
        return exc
    return None


def main():
    linux = load("managed_linux_under_test", "managed-linux.py")
    shown = linux.preparation_error

    ok("the kit's own sentence is shown whole", shown(linux.KitRefusal("관리할 하네스(codex·claude)가 없습니다"))
       == "관리할 하네스(codex·claude)가 없습니다")
    hidden = shown(ValueError("invalid literal for int() with base 10: 'tok-123'"))
    ok("a library ValueError keeps only its kind", hidden == "설치 설정·정책 검증 실패" and "tok-123" not in hidden, shown=hidden)
    decoded = shown(json.JSONDecodeError("Expecting value", "{\"device_key\": \"abc\"", 0))
    ok("a malformed response stays a class name", decoded == "JSONDecodeError", shown=decoded)

    # An isolated install whose registration belongs to another server (the Gateway was reinstalled: a new CA).
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp)
        (state / "mcpgw-pj1").mkdir()
        old = {"gateway_url": "https://gw.example", "tailscale_node_id": "node", "ca_sha256": "a" * 64,
               "ca_certificate": "old", "endpoint_id": "managed-old", "device_key": "fixture"}
        (state / "mcpgw-pj1" / "config.json").write_text(json.dumps(old), encoding="utf-8")
        linux.STATE = state
        linux.managed_python = lambda: "/usr/bin/python3"
        linux.kwatch_for_install = lambda _user: "ready"
        linux.verify_transport = lambda _config: None
        linux.machine_id = lambda: "machine"
        bundle = dict(old, ca_sha256="b" * 64, ca_certificate="new", enrollment_token="fixture-token")
        bundle.pop("endpoint_id"), bundle.pop("device_key")
        exc = refusal(lambda: linux.enroll(bundle, "mcpgw-pj1", 1001, mode="isolated"))
        text = shown(exc) if exc else ""
        ok("a stale isolated install says why and what to run", isinstance(exc, linux.KitRefusal)
           and "맞지 않습니다" in text and "install.sh --remove" in text and "fixture" not in text, shown=text)

    # Transport checks live in agent.py: their sentences reach the screen too.
    linux = load("managed_linux_transport", "managed-linux.py")
    pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
    exc = refusal(lambda: linux.verify_transport({"gateway_url": "https://gw.example", "tailscale_node_id": "",
                                                    "ca_certificate": pem, "ca_sha256": "0" * 64}))
    ok("a kit whose CA fingerprint differs says so", exc is not None and shown(exc) == "CA SHA-256 지문이 일치하지 않습니다",
       shown=shown(exc) if exc else None)
    exc = refusal(lambda: linux.verify_transport({"gateway_url": "http://gw.example", "tailscale_node_id": ""}))
    ok("a plain-HTTP remote Gateway says so", exc is not None and shown(exc) == "원격 게이트웨이는 HTTPS만 허용합니다",
       shown=shown(exc) if exc else None)

    # The direct command prints the sentence, not "ValueError".
    linux = load("managed_linux_main", "managed-linux.py")
    linux.os.geteuid = lambda: 1000
    error = io.StringIO()
    argv = sys.argv
    sys.argv = ["managed-linux.py", "install", "--user", "pj1", "--enrollment", "/nonexistent"]
    try:
        with contextlib.redirect_stderr(error), contextlib.suppress(SystemExit):
            linux.main()
    finally:
        sys.argv = argv
    ok("the direct installer prints the refusal", "관리형 설치/연결 실패: 조직 관리자가 root로 설치해야 합니다" in error.getvalue(),
       stderr=error.getvalue().strip())

    macos = load("managed_macos_under_test", "managed-macos.py")
    exc = refusal(lambda: macos.account_name("bad name"))
    ok("macOS refusals carry their sentence", getattr(exc, "kit_reason", None) == "직원 계정 이름을 확인하세요")

    bootstrap = (AGENT / "bootstrap.py").read_text(encoding="utf-8")
    ok("bootstrap does not repeat 'kept' after a reason that already says it",
       '"" if "유지" in reason else " · 기존 설치는 유지됩니다."' in bootstrap)
    ok("bootstrap's last resort prints the kit's sentence", "getattr(exc, 'kit_reason', None) or type(exc).__name__" in bootstrap)

    print(json.dumps({"passed": sum(RESULTS), "total": len(RESULTS)}))
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
