"""The Windows kit's Claude desktop app policy: our two values are set and re-set, the organisation's other values
under the same key stay, and removal takes only ours (the key too when nothing else is left).

`winreg` is a fake dictionary here, so this runs anywhere; the real registry and the desktop app's response
("local MCP disabled by policy") were measured on pj3 (CHANGELOG, 12-01).
"""
import importlib.util
import json
import sys
import types
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "endpoint-agent"
RESULTS = []
REG = {}  # key path -> {name: (value, type)}


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


class Key:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def create(_root, path, _reserved=0, _access=0):
    REG.setdefault(path, {})
    return Key(path)


def open_key(_root, path, _reserved=0, _access=0):
    if path not in REG:
        raise FileNotFoundError(path)
    return Key(path)


def query(key, name):
    if name not in REG[key.path]:
        raise FileNotFoundError(name)
    return REG[key.path][name]


def delete_value(key, name):
    if name not in REG[key.path]:
        raise FileNotFoundError(name)
    del REG[key.path][name]


def delete_key(_root, path, _access=0, _reserved=0):
    del REG[path]


sys.modules["winreg"] = types.SimpleNamespace(
    HKEY_LOCAL_MACHINE=object(), KEY_QUERY_VALUE=1, KEY_SET_VALUE=2, KEY_WOW64_64KEY=256, REG_DWORD=4, REG_SZ=1,
    CreateKeyEx=create, OpenKeyEx=open_key, QueryValueEx=query,
    SetValueEx=lambda key, name, _r, kind, value: REG[key.path].__setitem__(name, (value, kind)),
    DeleteValue=delete_value, QueryInfoKey=lambda key: (0, len(REG[key.path]), 0), DeleteKeyEx=delete_key)
spec = importlib.util.spec_from_file_location("managed_windows", AGENT / "managed-windows.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)
KEY = kit.DESKTOP_POLICY_KEY

ok("first apply sets both values", kit.apply_desktop_policy() is True
   and REG[KEY] == {"isLocalDevMcpEnabled": (0, 4), "isDesktopExtensionEnabled": (0, 4)}, reg=str(REG))
ok("a second apply changes nothing", kit.apply_desktop_policy() is False)
REG[KEY]["isLocalDevMcpEnabled"] = (1, 4)
ok("a value turned back on is restored", kit.apply_desktop_policy() is True and REG[KEY]["isLocalDevMcpEnabled"] == (0, 4))
REG[KEY]["forceLoginOrgUUID"] = ('["org"]', 1)
kit.release_desktop_policy()
ok("removal keeps the organisation's own value and the key", REG.get(KEY) == {"forceLoginOrgUUID": ('["org"]', 1)}, reg=str(REG))
del REG[KEY]["forceLoginOrgUUID"]
kit.apply_desktop_policy()
kit.release_desktop_policy()
ok("removal deletes the key it left empty", KEY not in REG, reg=str(REG))
kit.release_desktop_policy()
ok("removal without the key is quiet", KEY not in REG)
ok("the Store build's real config is observed",
   any(path.replace("\\", "/").endswith("AppData/Local/Claude-Data/claude_pzs8sxrjxfjjc/claude_desktop_config.json")
       for path in kit.desktop_configs("C:/Users/pj3")))

print(json.dumps({"title": "Claude desktop app policy", "checks": len(RESULTS), "failed": RESULTS.count(False)}))
raise SystemExit(0 if all(RESULTS) else 1)
