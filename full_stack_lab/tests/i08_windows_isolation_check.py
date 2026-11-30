"""POL-I-08: the Windows process runner starts a local MCP server only inside its own AppContainer.

Windows-only APIs are replaced by fakes, so this runs anywhere. The real AppContainer is checked on a Windows VM
(see the lane report); here we check the profile name, the grant list, the start refusal and the cleanup.
"""
import importlib.util
import inspect
import json
import sys
import tempfile
import types
from pathlib import Path

AGENT = Path(__file__).resolve().parents[2] / "endpoint-agent"
RESULTS = []


def load(file, name):
    spec = importlib.util.spec_from_file_location(name, AGENT / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


class FakeApi:
    def __init__(self, fail=False):
        self.fail, self.deleted, self.created = fail, [], []

    def create(self, name):
        if self.fail:
            raise OSError("profile")
        self.created.append(name)
        return "S-1-15-2-1-2-3-4-5-6-7"

    def delete(self, name):
        self.deleted.append(name)


class Grants:
    def __init__(self, fail_on=None):
        self.calls, self.fail_on = [], fail_on

    def __call__(self, path, sid, mode):
        self.calls.append((str(path), sid, mode))
        return str(path) != self.fail_on


stdio = load("stdio_windows.py", "stdio_windows")
runner = load("local-runner.py", "local_runner")

# 1. profile name: mint.<server>, characters AppContainer accepts, at most 64 characters
name = stdio.profile_name("5f0c9a44-1d2e-4c55-9b0e-aa11bb22cc33")
ok("profile name", name == "mint.5f0c9a44-1d2e-4c55-9b0e-aa11bb22cc33", name=name)
odd = stdio.profile_name("서버 a/b" * 20)
ok("profile name is safe", len(odd) <= 64 and all(c.isalnum() or c in "._-" for c in odd) and odd.startswith("mint."), name=odd)
ok("two servers do not share a profile", stdio.profile_name("a") != stdio.profile_name("b"))

# 2. grants: server folder and interpreter folder read/execute, own work folder modify, nothing of the employee
with tempfile.TemporaryDirectory() as tmp:
    root, python, folder = Path(tmp) / "sandbox", Path(tmp) / "python", Path(tmp) / "src"
    python.mkdir(); folder.mkdir()
    grant = Grants()
    box = stdio.Sandbox(root, "srv1", read=[python, folder], api=FakeApi(), grant=grant)
    sid = box.prepare()
    modes = {path: mode for path, _sid, mode in grant.calls}
    ok("sid comes from the profile", sid == "S-1-15-2-1-2-3-4-5-6-7" and {s for _p, s, _m in grant.calls} == {sid})
    ok("read paths are read and execute", modes[str(python)] == "RX" and modes[str(folder)] == "RX", modes=modes)
    ok("work folder is the only writable one", [p for p, m in modes.items() if m == "M"] == [str(box.work)] and box.work.is_dir())
    ok("no employee path is granted", all(str(root) in p or p in (str(python), str(folder)) for p in modes))
    again = Grants()
    stdio.Sandbox(root, "srv1", read=[python, folder], api=FakeApi(), grant=again).prepare()
    ok("a second job reuses the grants", again.calls == [])
    # QA-SA-018: a kit reinstall resets the folder ACL but keeps the folder; a missing entry is granted again.
    reset = Grants()
    stdio.Sandbox(root, "srv1", read=[python, folder], api=FakeApi(), grant=reset,
                  present=lambda path, sid: str(path) != str(python)).prepare()
    ok("an entry removed by a reinstall is granted again", [c[0] for c in reset.calls] == [str(python)], calls=reset.calls)
    ok("capabilities: none by default, internetClient only when asked",
       stdio.capabilities(False) == [] and stdio.capabilities(True) == ["S-1-15-3-1"])
    ok("mapping names the isolation", box.mapping()["scope"] == "격리 실행(AppContainer)" and box.mapping()["network"] == "차단")

    # 3. environment: the employee's profile paths do not reach the server
    env = stdio.sandbox_environment({"USERPROFILE": "C:\\Users\\emp", "APPDATA": "C:\\Users\\emp\\AppData", "SystemRoot": "C:\\Windows",
                                     "TEMP": "C:\\Users\\emp\\Temp", "USERNAME": "emp"}, box.work)
    ok("environment drops the employee profile", "emp" not in json.dumps(env) and env["SystemRoot"] == "C:\\Windows"
       and env["TEMP"].startswith(str(box.work)))

    # 4. refusal: the profile or any grant failing means no server
    for label, api, bad in (("profile fails", FakeApi(fail=True), None), ("grant fails", FakeApi(), str(python)),
                            ("missing folder", FakeApi(), None)):
        target = Path(tmp) / "absent" if label == "missing folder" else python
        try:
            stdio.Sandbox(Path(tmp) / ("r" + label[:3]), "srv2", read=[target], api=api, grant=Grants(bad)).prepare()
            refused = False
        except stdio.SandboxUnavailable as exc:
            refused = exc.refusal == "격리 실행 환경을 준비하지 못해 로컬 MCP를 시작하지 않았습니다"
        ok("refuses when " + label, refused)
    missing = FakeApi()
    try:
        stdio.Sandbox(Path(tmp) / "rmis", "srv9", read=[Path(tmp) / "absent"], api=missing, grant=Grants()).prepare()
    except stdio.SandboxUnavailable:
        pass
    ok("no profile is left behind when a folder is missing", missing.created == [])
    broken = FakeApi()
    try:
        stdio.Sandbox(Path(tmp) / "rbro", "srv8", read=[python], api=broken, grant=Grants(fail_on=str(python))).prepare()
    except stdio.SandboxUnavailable:
        pass
    ok("a profile made before a failed grant is recorded for cleanup", stdio.release_all(Path(tmp) / "rbro", api=broken, grant=Grants())
       and broken.deleted == broken.created != [])

    # 5. cleanup: grants are removed, then the profile, work folder and record
    removal = Grants()
    api = FakeApi()
    done = stdio.release_all(root, api=api, grant=removal)
    ok("release removes every granted path and the profile", done and {p for p, _s, m in removal.calls if m is None} == {str(python), str(folder), str(box.work)}
       and api.deleted == [box.name] and not box.work.exists() and not box.track.exists(), calls=removal.calls)
    stuck = stdio.Sandbox(root, "srv3", read=[python], api=FakeApi(), grant=Grants())
    stuck.prepare()
    kept = stdio.release(root, stuck.name, api=FakeApi(), grant=Grants(fail_on=str(python)))
    ok("a grant that cannot be removed keeps the record", kept is False and stuck.track.exists())

    # 6. the runner: no start without isolation, no Popen fallback, and the refusal reaches the gateway as its own kind
    ok("Job.start has no way to skip the sandbox", inspect.signature(stdio.Job.start).parameters["sandbox"].default is inspect.Parameter.empty)
    source = (AGENT / "local-runner.py").read_text(encoding="utf-8")
    nt_branch = source.split("if os.name == 'nt':", 1)[1].split("else:", 1)[0]
    ok("the Windows branch never starts a plain process", "Popen" not in nt_branch and "sandbox=self.sandbox" in nt_branch)

    class Refusing:
        def __init__(self, *a, **k):
            pass

        def start(self, *a, **k):
            raise stdio.SandboxUnavailable("test")

        def close(self):
            return True

    fake = types.SimpleNamespace(Job=Refusing, Sandbox=lambda *a, **k: object())
    started = []
    saved = (runner.helper, runner.os, runner.subprocess.Popen)
    runner.helper = lambda name: fake
    runner.os = types.SimpleNamespace(name="nt", environ={})
    runner.subprocess.Popen = lambda *a, **k: started.append(a)
    session = runner.ProcessSession.__new__(runner.ProcessSession)
    try:
        session.__init__((["python.exe"], Path(tmp), {}), None, lambda: None, "job1",
                         {"sid": "S-1-5-21-1-2-3-1001", "source_root": str(Path(tmp) / "sources" / "sid")}, "srv1")
        refused = False
    except OSError as exc:
        refused = getattr(exc, "refusal", "").startswith("격리 실행 환경을 준비하지")
    finally:
        runner.helper, runner.os, runner.subprocess.Popen = saved
    ok("the runner refuses to start when isolation fails", refused and not started and session.process is None)

gateway = (AGENT.parent / "full_stack_lab" / "gateway" / "app")
ok("gateway accepts and words the isolation failure",
   "'isolation'" in (gateway / "main.py").read_text(encoding="utf-8")
   and "격리 실행 환경을 준비하지 못해" in (gateway / "local_jobs.py").read_text(encoding="utf-8"))

failed = RESULTS.count(False)
print(json.dumps({"title": "i08 windows isolation", "checks": len(RESULTS), "failed": failed}), flush=True)
sys.exit(1 if failed or not RESULTS else 0)
