"""Address-named arguments of a console-registered server (url, endpoint, link ...). An empty value or a path relative
to the server names no destination, so a call with {"url": ""} or {"endpoint": "/v1/users"} is not refused as SSRF
(MCP-EGRESS-002 also counts toward automatic suspension). A host without a scheme is judged as that host: internal
addresses stay blocked."""
from __future__ import annotations

import json

from app.classify import address_destination

failed = 0


def check(name: str, ok: bool, **detail) -> None:
    global failed
    failed += not ok
    print(json.dumps({"check": name, "ok": ok, **detail}, ensure_ascii=False))


for value in ("", "   ", "/v1/users", "/"):
    check(f"{value!r} names no destination", address_destination(value) is None)
for value, category in (("github.com/a/b", "external"), ("https://github.com/a", "external"), ("localhost:8080", "infrastructure"),
                        ("169.254.169.254/latest/meta-data", "infrastructure"), ("//127.0.0.1/x", "infrastructure"),
                        ("10.0.0.5:5432", "infrastructure"), ("file:///etc/passwd", "infrastructure"),
                        ("192.168.0.5/admin", "infrastructure"), ("ftp://share.example.com/a", "infrastructure")):
    found = address_destination(value)
    check(f"{value!r} is {category}", found is not None and found.category == category, got=getattr(found, "category", None))

print(json.dumps({"title": "address-named arguments", "failed": failed}))
raise SystemExit(1 if failed else 0)
