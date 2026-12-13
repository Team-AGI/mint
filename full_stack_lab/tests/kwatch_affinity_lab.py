"""Run as root with an unused numeric UID and a local mint-kwatch candidate."""

import base64
from collections import Counter
import json
import os
import pwd
import socket
import subprocess
import sys
import time


def write_fixtures(control):
    for cpu in sorted(os.sched_getaffinity(0)):
        os.sched_setaffinity(0, {cpu})
        for operation in ("write", "writev"):
            request = json.dumps({"jsonrpc": "2.0", "id": f"kwatch-{cpu}-{operation}",
                                  "method": "tools/call", "params": {"name": "synthetic"}}).encode()
            reader, writer = os.pipe()
            if operation == "writev":
                assert os.writev(writer, [request, b"\n"]) == len(request) + 1
            else:
                assert os.write(writer, request) == len(request)
            assert os.read(reader, len(request)) == request
            os.close(reader)
            os.close(writer)
        left, right = socket.socketpair()
        with left, right:
            request = json.dumps({"id": f"kwatch-{cpu}-sendto"}).encode()
            assert left.send(request) == len(request)
            assert right.recv(len(request)) == request
        process = subprocess.Popen(["/usr/bin/true"])
        assert process.wait() == 0
        os.write(control, f"{cpu} {process.pid}\n".encode())


def main():
    sensor, user = sys.argv[1:]
    uid = int(user)
    if not 0 < uid < 2**32 - 1 or os.getuid() != 0:
        raise SystemExit("Run as root with a non-root fixture UID")
    try:
        pwd.getpwuid(uid)
    except KeyError:
        pass
    else:
        raise SystemExit("Choose an unused fixture UID")
    if subprocess.run(["pgrep", "-u", str(uid)], stdout=subprocess.DEVNULL).returncode != 1:
        raise SystemExit("Fixture UID is busy or could not be checked")
    cpus = sorted(os.sched_getaffinity(0))
    with subprocess.Popen([sensor, "--uid", user], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as run:
        ready = run.stdout.readline()
        if not ready:
            raise SystemExit(f"Sensor did not start: {run.stderr.read()}")
        assert json.loads(ready)["ready"] == 1
        control, child_control = os.pipe()
        pid = os.fork()
        if not pid:
            os.close(control)
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            write_fixtures(child_control)
            os._exit(0)
        os.close(child_control)
        with os.fdopen(control) as results:
            fixture_pids = {int(pid): int(cpu) for cpu, pid in map(str.split, results)}
        assert os.waitpid(pid, 0)[1] == 0
        time.sleep(0.3)
        events, stderr = run.communicate(timeout=10)
        assert run.returncode == 0, stderr
    seen = Counter()
    for event in map(json.loads, events.splitlines()):
        if event.get("k") == 1 and event.get("ft") in (1, 2) and event.get("off") == 0:
            message = json.loads(base64.b64decode(event["d"]))
            if message.get("id", "").startswith("kwatch-"):
                assert event["a"] == 0
                seen[message["id"]] += 1
        if event.get("k") == 4 and event["t"] in fixture_pids:
            assert event["a"] == 0
            seen[f"kwatch-{fixture_pids[event['t']]}-exec"] += 1
    expected = Counter(f"kwatch-{cpu}-{operation}" for cpu in cpus
                       for operation in ("write", "writev", "sendto", "exec"))
    print(f"CPUs {cpus}, expected {len(expected)} events, got {sum(seen.values())}")
    extra, missing = seen - expected, expected - seen
    if extra or missing:
        raise SystemExit(f"Duplicates {dict(extra)}, missing {dict(missing)}")


if __name__ == "__main__":
    main()
