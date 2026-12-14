"""One installation path, legacy account renewal and downloadable kit payloads.
Run on Linux with the gateway dependencies. No OS account or firewall changes.
"""
import asyncio
import base64
import hashlib
import importlib.util
import io
import json
import os
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import FastAPI

from app import agent_service as console

KIT = Path(__file__).resolve().parents[2] / "endpoint-agent"


def load(name):
    spec = importlib.util.spec_from_file_location(name, KIT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def existing_accounts(folder):
    linux, windows = load("bootstrap"), load("managed-windows")
    linux.STATE = windows.STATE = folder
    linux.installed = lambda name: (folder / name).exists()
    linux.pwd = SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=1001 if name == "staff" else 1002))
    linux.groups_of = lambda name: set()
    windows.powershell = lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("OS change"))

    for module, account, fields, args in [
        (linux, "managed-staff", {"uid": 1002, "owner_uid": 1001}, ("staff",)),
        (windows, "mcpgw-staff", {"sid": "managed", "source_sid": "employee"}, ("staff", {"sid": "employee"})),
    ]:
        assert module.installation_account(*args) == ("staff", False)
        path = folder / account / "config.json"
        path.parent.mkdir()
        path.write_text(json.dumps(dict(fields, username=account)))
        assert module.installation_account(*args) == (account, True)
        path.write_text(json.dumps(dict(fields, username=account, mode="simple")))
        try:
            module.installation_account(*args)
        except (ValueError, linux.Failed):
            pass
        else:
            raise AssertionError("a companion must not silently become the current account")
        path.unlink()
        path.parent.rmdir()
    screen = load("kit_screen")
    for platform, expected in [("linux", "Linux 커널 감시"), ("windows", "Windows 감시")]:
        assert screen.protection({"platform": platform}) == "—"
        assert screen.protection({"platform": platform, "checks": {"kernel_watch": True}}) == expected
        assert "✗" in screen.protection({"platform": platform, "checks": {"kernel_watch": False}})


async def packages(folder):
    app = FastAPI()
    app.post("/api/pc-kit")(console.download_managed_kit)
    for name in ("python.zip", "windows-python.json", "windows-amd64.exe", "linux-amd64"):
        (folder / name).write_bytes(b"fixture")
    env = dict(SETUP_PROGRAM_DIR=str(folder), ENDPOINT_KIT_DIR=str(KIT), WINDOWS_PYTHON_DIR=str(folder),
               GATEWAY_PUBLIC_URL="https://127.0.0.1", ENDPOINT_TAILSCALE_NODE_ID="fixture")
    (folder / "kit").mkdir()
    (folder / "kit" / "mcpgw_pc.py").write_bytes((KIT.parent / "full_stack_lab/field/pc/mcpgw_pc.py").read_bytes())
    identity = AsyncMock(return_value={"principal": "staff", "user_id": "staff"})
    with patch.dict(os.environ, env), patch.object(console, "STATIC_DIR", folder), patch.object(
        console, "current_identity", identity
    ), patch.object(
        console, "field_ca", return_value={"ca_certificate": "fixture", "ca_sha256": "0" * 64}
    ):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=env["GATEWAY_PUBLIC_URL"]) as client:
            assert (await client.post("/api/pc-kit?isolated=true")).status_code == 409
            for platform in ("linux", "windows", "macos"):
                packaging = "zip" if platform == "macos" else "oneclick"
                response = await client.post("/api/pc-kit", params={"platform": platform, "packaging": packaging})
                assert response.status_code == 200, (platform, response.status_code)
                raw = response.content
                if platform == "linux":
                    raw = base64.b64decode(raw.split(b":MCPGW_ARCHIVE\n", 1)[1])
                elif platform == "windows":
                    payload = json.loads(base64.b64decode(raw.split(b":MCPGW_PAYLOAD\r\n", 1)[1]))
                    assert "isolated_account" not in payload["bootstrap"]
                    raw = base64.b64decode(payload["archive"])
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    assert "isolated" not in json.loads(archive.read("enrollment.json"))
                    assert set(console.KIT_FILES[platform]) <= set(archive.namelist())
                    if platform == "linux":
                        assert "enforce-linux.py" in archive.namelist()
                        assert b"--isolated" not in archive.read("bootstrap.py")
                    elif platform == "windows":
                        files = json.loads(archive.read("windows-kit-manifest.json"))["files"]
                        for name, digest in files.items():
                            assert hashlib.sha256(archive.read(name)).hexdigest() == digest
                        for name in ("windows-worker.ps1", "managed-windows.py", "setup.ps1"):
                            assert b"isolated_account" not in archive.read(name)
                            assert b"--isolated-account" not in archive.read(name)
                print(platform, "kit PASS")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        existing_accounts(Path(tmp))
        asyncio.run(packages(Path(tmp)))
