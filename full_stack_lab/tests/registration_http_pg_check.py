"""Normal enrollment and same-owner updates through the device HTTP handlers in memory."""
import os
import secrets

import httpx
from fastapi import FastAPI

from app import endpoint_plane as plane, idp, main
from termination_lab_support import add_principal, apply_schema, isolated_disposal, run, signing_keys


async def scenarios():
    os.environ["IDP_ISSUER"] = "https://127.0.0.1"
    await apply_schema()
    signing_keys()
    app = FastAPI()
    app.include_router(idp.router)
    app.get("/api/endpoint/managed-policy")(main.endpoint_managed_policy)
    app.post("/api/endpoint/heartbeat")(main.endpoint_heartbeat)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1") as http:
        with isolated_disposal():
            windows_helper = '"C:\\Program Files\\MCPGatewayManaged\\python\\python.exe" -I -S "C:\\Program Files\\MCPGatewayManaged\\managed-windows.py" header'
            for platform, fields in [("linux", dict(local_uid=1001, machine_id="a"*64)),
                                     ("windows", dict(local_sid="S-1-5-21-111-222-333-1001",
                                                      helper_command=windows_helper))]:
                owner = "kit-" + platform
                await add_principal(owner)
                headers = {}
                for iteration in range(2):
                    ticket = await plane.enrollment_token(owner)
                    key = secrets.token_urlsafe(32)
                    result = await http.post("/oauth/device-enroll", headers=headers, json=dict(
                        hostname=platform, local_username="example", platform=platform, mode="simple",
                        enrollment_token=ticket["enrollment_token"], device_key=key, **fields))
                    print(platform, iteration, "enroll", result.status_code)
                    assert result.status_code == 201
                    identifier = result.json()["endpoint_id"]
                    previous = headers
                    headers = {"X-Endpoint-Key": key}
                    policy = (await http.get("/api/endpoint/managed-policy", headers=headers)).json()
                    response = await http.post("/api/endpoint/heartbeat", headers=headers, json={
                        "policy_hash": policy["policy_hash"], "configuration_hashes": policy["configuration_hashes"],
                        "checks": {"protected_configs": True, "kernel_watch": True}})
                    print(platform, iteration, "report", response.status_code, response.json().get("state"))
                    assert response.json()["state"] == ("pending" if not iteration else "active")
                    if not iteration:
                        assert (await http.post("/oauth/device-token", headers=headers)).status_code == 403
                        await plane.activate_managed(identifier, "root", policy["policy_hash"], "asset record confirmed")
                    else:
                        assert (await http.post("/oauth/device-token", headers=previous)).status_code == 401
                    issued = await http.post("/oauth/device-token", headers=headers)
                    print(platform, iteration, "authorization", issued.status_code)
                    assert issued.status_code == 200
            await add_principal("kit-compat")
            for platform, mode in [("linux", None), ("windows", "isolated"), ("macos", None)]:
                ticket = await plane.enrollment_token("kit-compat")
                fields = {"local_uid": 1001} if platform != "windows" else {}
                payload = dict(hostname="compat", local_username="managed-test" if platform == "macos" else "example",
                               platform=platform, enrollment_token=ticket["enrollment_token"],
                               device_key=secrets.token_urlsafe(32), **fields)
                if platform == "windows":
                    payload.update(local_sid="S-1-5-21-111-222-333-1002", helper_command=windows_helper)
                if mode:
                    payload["mode"] = mode
                result = await http.post("/oauth/device-enroll", json=payload)
                assert result.status_code == (201 if platform == "macos" else 403), (platform, result.status_code)
                print(platform, "compatibility", result.status_code)
    print("registration, approval, key rotation PASS")
    return 0


if __name__ == "__main__":
    run(scenarios)
