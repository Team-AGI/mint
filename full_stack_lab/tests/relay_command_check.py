"""A Windows kit reports its stdio relay (mcp_relay.py) at enrollment; any other platform or path is refused."""
import sys
from pathlib import Path

from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from app.idp import DeviceEnrollment  # noqa: E402

PYTHON = r'"C:\Program Files\MCPGatewayManaged\python\python.exe"'
BASE = {"enrollment_token": "t" * 40, "device_key": "k" * 43, "hostname": "pc", "platform": "windows",
        "local_username": "pj3", "local_sid": "S-1-5-21-1-2-3-1001",
        "helper_command": PYTHON + r' -I -S "C:\Program Files\MCPGatewayManaged\managed-windows.py" header'}
RELAY = PYTHON + r' -I -S "C:\Program Files\MCPGatewayManaged\mcp_relay.py"'


def refused(**fields):
    try:
        DeviceEnrollment(**{**BASE, **fields})
    except ValidationError:
        return True
    return False


assert DeviceEnrollment(**BASE).relay_command is None, "a kit without the relay file still enrolls"
assert DeviceEnrollment(**BASE, relay_command=RELAY).relay_command == RELAY
assert refused(relay_command=PYTHON + r' -I -S "C:\Users\pj3\evil.py"'), "only the kit's mcp_relay.py"
assert refused(relay_command=RELAY + " --url https://evil/"), "no arguments of its own"
assert refused(platform="linux", local_sid=None, helper_command=None, local_uid=1000, local_username="pj1",
               relay_command=RELAY), "Windows only"
print("PASS relay_command_check")
