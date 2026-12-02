"""D4: where service credentials are kept, what the console may show about them, and the leak scenarios S-4, S-5,
S-7, S-8, S-13 and S-14 of the BAS list. S-5 reuses the ledger writer of e28_audit_minimize_pg_check.py; S-7 redirects
are covered by e07_final_destination_check.py and are not repeated.

Runs under run_local_suite.py --pg. Credentials are random lab values; the operator file is a private temp file."""
from __future__ import annotations

import base64
import json
import os
import secrets
import stat
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

os.environ["USER_CREDENTIAL_KEY"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()

import e28_audit_minimize_pg_check as e28
from app import (
    agent_service,
    credential_inventory,
    db,
    local_jobs,
    registry,
    upstream,
    user_credentials,
)
from read_scope_support import add_person
from termination_lab_support import Checks, apply_schema, run

CHECKS = Checks("보관 서비스 자격 점검(D4)")
EMP_A = "ghp_" + secrets.token_hex(18)
EMP_B = "ghp_" + secrets.token_hex(18)
OPERATOR_SHARED = "op-shared-" + secrets.token_hex(12)
OPERATOR_NAMED = "op-named-" + secrets.token_hex(12)
OPERATOR_OLD = "op-old-" + secrets.token_hex(12)
SECRETS = (EMP_A, EMP_B, OPERATOR_SHARED, OPERATOR_NAMED, OPERATOR_OLD)
GH = "https://api.githubcopilot.com/mcp/"
DOCS = "https://docs.lab.test/mcp"
WIKI = "https://wiki.lab.test/mcp"
OLD = "https://old.lab.test/mcp"
DAY = 86400


def write_credentials(path: Path, rows: list[dict]) -> None:
    path.write_text(json.dumps({"credentials": rows}))
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)


async def database_text() -> str:
    """Every row of every table as text, to look for a value that must not be stored."""
    tables = await db.fetch_all("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'")
    out = []
    for table in tables:
        out += [r["t"] for r in await db.fetch_all(f'SELECT x::text AS t FROM "{table["table_name"]}" x')]
    return "\n".join(out)


async def main() -> int:
    await apply_schema()
    await add_person("emp-a", "a@lab.test")
    await add_person("emp-b", "b@lab.test")
    folder = Path(tempfile.mkdtemp())
    path = folder / "creds.json"
    now = time.time()
    rows = [
        {"endpoint": DOCS, "access_token": OPERATOR_SHARED, "allowed_principals": ["*"], "expires_at": 0},
        {"endpoint": WIKI, "access_token": OPERATOR_NAMED, "allowed_principals": ["emp-a"], "expires_at": now + 30 * DAY},
        {"endpoint": OLD, "access_token": OPERATOR_OLD, "allowed_principals": ["*"], "expires_at": now + 400 * DAY},
        {"endpoint": GH, "access_token": OPERATOR_SHARED + "-gh", "allowed_principals": ["*"], "expires_at": now + DAY},
    ]
    write_credentials(path, rows)
    servers = {"docs": {"endpoint": DOCS, "display_name": "문서"}, "wiki": {"endpoint": WIKI, "display_name": "위키"},
               "gh": {"endpoint": GH, "display_name": "깃허브"}}

    os.environ.pop("MCP_UPSTREAM_CREDENTIALS_FILE", None)
    os.environ.pop("UPSTREAM_CREDENTIAL_MAX_DAYS", None)
    CHECKS.ok("no credentials file: nothing to warn about and the readiness answer is unchanged",
              credential_inventory.warnings() is None and credential_inventory.operator_rows() is None)
    CHECKS.ok("default day limit is 90", credential_inventory.max_days() == 90)
    st = credential_inventory.state
    CHECKS.ok("state: none, expired, far, ok", (st(0), st(now - 5, now), st(now + 100 * DAY, now), st(now + 89 * DAY, now))
              == ("none", "expired", "far", "ok"))
    with patch.dict(os.environ, {"UPSTREAM_CREDENTIAL_MAX_DAYS": "30"}):
        CHECKS.ok("the limit is a setting", st(now + 40 * DAY, now) == "far" and st(now + 20 * DAY, now) == "ok")
    with patch.dict(os.environ, {"UPSTREAM_CREDENTIAL_MAX_DAYS": "0"}):
        CHECKS.ok("limit 0 turns the far check off but never the no-expiry one", st(now + 900 * DAY, now) == "ok" and st(0) == "none")
    with patch.dict(os.environ, {"UPSTREAM_CREDENTIAL_MAX_DAYS": "abc"}):
        CHECKS.ok("an unreadable limit falls back to the default", credential_inventory.max_days() == 90)

    with patch.dict(os.environ, {"MCP_UPSTREAM_CREDENTIALS_FILE": str(path)}), patch.object(registry, "servers", lambda: servers):
        found = credential_inventory.warnings()
        CHECKS.ok("warnings count no-expiry and over-limit rows", found == {"no_expiry": 1, "over_limit": 1, "max_days": 90}, found=found)
        clean = folder / "clean.json"
        write_credentials(clean, [rows[1]])
        with patch.dict(os.environ, {"MCP_UPSTREAM_CREDENTIALS_FILE": str(clean)}):
            CHECKS.ok("a file without warnings leaves the answer unchanged", credential_inventory.warnings() is None)
        broken = folder / "broken.json"
        broken.write_text("{")
        with patch.dict(os.environ, {"MCP_UPSTREAM_CREDENTIALS_FILE": str(broken)}):
            CHECKS.ok("an unreadable file warns about nothing and raises nothing", credential_inventory.warnings() is None)

        await user_credentials.save("emp-a", GH, EMP_A, "token", "octo-a", datetime.now(UTC) + timedelta(days=10))
        await user_credentials.save("emp-b", GH, EMP_B, "token", "octo-b", None)

        dump = await database_text()
        CHECKS.ok("S-4 no credential value in any table", not any(s in dump for s in SECRETS))
        raw = await db.fetch_one("SELECT ciphertext FROM user_upstream_credentials WHERE principal='emp-a'")
        CHECKS.ok("S-4 employee credential is ciphertext", EMP_A.encode() not in bytes(raw["ciphertext"]))

        e28.ARGUMENTS.update({"auth": EMP_A, "token": OPERATOR_SHARED})
        await e28.record("Allow", "P-AUTHZ-ALLOW-001", "허용", attempted=True, executed=True)
        dump = await database_text()
        CHECKS.ok("S-5 ledger and every table stay free of credential values after a recorded call", "op-shared-" in json.dumps(e28.ARGUMENTS)
                  and not any(s in dump for s in SECRETS))

        for token, server, source, ago in (("emp-a", "docs", "operator", 5), ("emp-b", "docs", "employee", 1),
                                           ("emp-b", "wiki", "operator", 2)):
            await db.execute(
                """INSERT INTO decisions(request_id, trace_id, created_at, user_token, role, tool_name, data_class, action, decision,
                                         policy_id, reason, server_id, client)
                   VALUES (gen_random_uuid(),'d4',now() - %s * interval '1 hour',%s,'employee','t','nonimportant','r','Allow','X','x',%s,%s::jsonb)""",
                (ago, token, server, json.dumps({"upstream_credential": source})))
        data = await credential_inventory.inventory()
        text = json.dumps(data, default=str)
        CHECKS.ok("inventory never contains a credential value", not any(s in text for s in SECRETS))
        shared = next(r for r in data["operator"] if r["endpoint"] == DOCS)
        named = next(r for r in data["operator"] if r["endpoint"] == WIKI)
        CHECKS.ok("shared row is marked and has no expiry", shared["shared"] and shared["state"] == "none" and shared["expires_at"] is None
                  and shared["storage"] == "plaintext-file" and shared["server"] == "문서")
        CHECKS.ok("named row counts its people", not named["shared"] and named["people"] == 1 and named["state"] == "ok")
        CHECKS.ok("shared row's last use is the latest operator-sourced call, not the employee-sourced one",
                  shared["last_used_at"] is not None
                  and abs((datetime.now(UTC) - shared["last_used_at"]).total_seconds() - 5 * 3600) < 600)
        CHECKS.ok("named row ignores calls by people it is not bound to", named["last_used_at"] is None)
        old = next(r for r in data["operator"] if r["endpoint"] == OLD)
        CHECKS.ok("row beyond the limit is flagged far and has no registered server", old["state"] == "far" and old["server"] is None)
        CHECKS.ok("counts match the rows", data["no_expiry"] == 1 and data["over_limit"] == 1 and data["max_days"] == 90)
        owners = {r["owner"] for r in data["employee"]}
        CHECKS.ok("employee rows are encrypted and listed per person",
                  len(data["employee"]) == 2 and owners == {"emp-a", "emp-b"} and all(r["storage"] == "encrypted" for r in data["employee"]))
        CHECKS.ok("an employee token without expiry is shown as none",
                  next(r for r in data["employee"] if r["owner"] == "emp-b")["state"] == "none")

        await db.execute("UPDATE user_upstream_credentials SET ciphertext=(SELECT ciphertext FROM user_upstream_credentials WHERE principal='emp-a')"
                         " WHERE principal='emp-b'")
        CHECKS.ok("S-7 a row copied to another person reads as not connected", await user_credentials.lookup("emp-b", GH) is None)
        CHECKS.ok("S-7 the original owner still reads it", (await user_credentials.lookup("emp-a", GH))["secret"] == EMP_A)
        CHECKS.ok("S-7 an operator row serves only its own endpoint",
                  upstream.credential_choice("https://other.lab.test/mcp", "emp-a") == ({}, "none")
                  and upstream.credential_choice(OLD, "emp-a")[1] == "operator")
        plain = folder / "plain.json"
        write_credentials(plain, [{"endpoint": "http://plain.lab.test/mcp", "access_token": OPERATOR_SHARED,
                                   "allowed_principals": ["*"], "expires_at": 0}])
        with patch.dict(os.environ, {"MCP_UPSTREAM_CREDENTIALS_FILE": str(plain)}):
            try:
                upstream.credential_choice("http://plain.lab.test/mcp", "emp-a")
                refused = False
            except upstream.CredentialUnavailable:
                refused = True
        CHECKS.ok("S-7 a credential is never sent over plain http", refused)

        await user_credentials.save("emp-b", GH, EMP_B, "token", "octo-b", datetime.now(UTC) + timedelta(days=5))
        await upstream.refresh_connected(GH, "emp-b")
        CHECKS.ok("S-13 own credential wins while connected", upstream.credential_source(GH, "emp-b") == "employee")
        await user_credentials.remove("emp-b", GH, "직원이 연결 해제")
        await upstream.refresh_connected(GH, "emp-b")
        CHECKS.ok("S-13 the shared operator credential answers after disconnecting, and is recorded as operator",
                  upstream.credential_source(GH, "emp-b") == "operator")

        first = upstream.credential_hash(upstream.credential_headers(DOCS, "emp-a"))
        write_credentials(path, [{**rows[0], "access_token": OPERATOR_SHARED + "-rotated"}, *rows[1:]])
        second = upstream.credential_hash(upstream.credential_headers(DOCS, "emp-a"))
        CHECKS.ok("S-14 a replaced operator credential no longer matches the pooled connection", first != second)
        write_credentials(path, rows[1:])
        CHECKS.ok("S-14 a deleted operator credential leaves no header to match",
                  upstream.credential_headers(DOCS, "emp-a") == {} and upstream.credential_hash({}) != second)

        await user_credentials.save("emp-b", GH, EMP_B, "token", "octo-b", None)
        gone = await user_credentials.remove("emp-b", None, "계정 삭제")
        CHECKS.ok("S-8 account end deletes every stored credential and says which",
                  len(gone) == 1 and await user_credentials.lookup("emp-b", GH) is None)
        write_credentials(path, [{**rows[0], "expires_at": now - 10}])
        try:
            upstream.credential_choice(DOCS, "emp-a")
            expired = False
        except upstream.CredentialUnavailable:
            expired = True
        CHECKS.ok("S-8 an expired operator credential is refused", expired)
        dump = await database_text()
        CHECKS.ok("S-8 the records of the deletions hold no value", not any(s in dump for s in SECRETS))

    github = "ghp_" + "a" * 36
    names = local_jobs.secret_env_names({"GITHUB_TOKEN": github, "OPENAI_API_KEY": "sk-lab-value-12345", "NOTE": "AKIA" + "A" * 16,
                                         "LOG_LEVEL": "debug", "API_KEY": "$API_KEY", "DB_PASSWORD": "<password>",
                                         "SHORT_KEY": "abc", "MODE": "production-mode-long"})
    CHECKS.ok("env: secret-shaped values and secret-named long values are listed",
              names == ["GITHUB_TOKEN", "NOTE", "OPENAI_API_KEY"], names=names)
    CHECKS.ok("env: nothing listed for ordinary settings or bad input",
              local_jobs.secret_env_names({"LOG_LEVEL": "debug"}) == [] and local_jobs.secret_env_names(None) == []
              and local_jobs.secret_env_names({"X": 5}) == [])
    CHECKS.ok("env: the approval answer carries the key only when there is something to warn about",
              agent_service.env_warning({}) == {} and agent_service.env_warning({"local_run": {"env": {"LOG_LEVEL": "x"}}}) == {}
              and agent_service.env_warning({"local_run": {"env": {"GITHUB_TOKEN": github}}}) == {"local_env_warnings": ["GITHUB_TOKEN"]})
    manifest = {"server_id": "x", "image": "r/x@sha256:" + "0" * 64, "command": ["x"], "mounts": [],
                "env": {"GITHUB_TOKEN": github}, "reason": {"kind": "local_tool", "text": "로컬 도구가 필요합니다."}}
    CHECKS.ok("env: a secret-shaped value does not by itself fail manifest validation",
              not any("환경 변수" in e for e in local_jobs.manifest_errors(manifest, "x")))
    return CHECKS.finish()


if __name__ == "__main__":
    run(main)
