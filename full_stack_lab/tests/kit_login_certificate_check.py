"""Kit login when the Gateway's certificate is not the one the kit carries (a kit downloaded before a reinstall).

The sentence must say what to do (download the kit again), not only that the certificate is wrong; other TLS and
network failures keep their own words. Runs anywhere, no network.
"""
import importlib.util
import json
import ssl
import urllib.error
import sys
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "endpoint-agent"
RESULTS = []


def load():
    spec = importlib.util.spec_from_file_location("kit_access_under_test", AGENT / "kit_access.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


def reason(kit, cause):
    def request(*_args, **_kwargs):
        raise urllib.error.URLError(cause)

    try:
        kit.attempt({"gateway_url": "https://gw.example"}, request, "https://gw.example", "pj0", "x")
    except kit.LoginError as exc:
        return exc.kit_reason, exc.retry
    return "", False


def main():
    kit = load()
    verify = ssl.SSLCertVerificationError(1, "certificate verify failed: unable to get local issuer certificate")
    text, retry = reason(kit, verify)
    ok("a kit whose root differs from the Gateway's says to download the kit again", "키트를 다시 받아" in text and retry, reason=text)
    text, _ = reason(kit, ssl.SSLError("handshake failure"))
    ok("another TLS failure keeps the general sentence", text == "로그인: 게이트웨이 인증서 확인 필요", reason=text)
    text, _ = reason(kit, ConnectionRefusedError(111, "refused"))
    ok("a refused connection stays a network sentence", "연결 실패" in text, reason=text)
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
