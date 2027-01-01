#!/usr/bin/env python3
"""Exercise the production notifier through real systemd transient services.

Requires root, a running systemd system manager, and a writable /run/techbrute.
The OOM case is a real cgroup memory.max kill; it is not an environment-variable
simulation. The test fails rather than silently skipping when memory control is
unavailable, so CI cannot report a false green.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import time
import uuid
from pathlib import Path

NOTIFIER = Path("build/techbrute/techpowerdetector-exit-notify").resolve()
SOCKET_DIR = Path("/run/techbrute")
SOCKET_PATH = SOCKET_DIR / "techpowerdetector.sock"
SYSTEMCTL = shutil.which("systemctl")
SYSTEMD_RUN = shutil.which("systemd-run")

if os.geteuid() != 0:
    raise SystemExit("FAIL: run this integration test as root")
if not NOTIFIER.is_file() or not os.access(NOTIFIER, os.X_OK):
    raise SystemExit(f"FAIL: notifier binary missing: {NOTIFIER}")
if not SYSTEMCTL or not SYSTEMD_RUN:
    raise SystemExit("FAIL: systemctl/systemd-run unavailable")
probe = subprocess.run([SYSTEMCTL, "show-environment"], capture_output=True, text=True)
if probe.returncode:
    raise SystemExit("FAIL: no functioning systemd system manager")

SOCKET_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
try:
    SOCKET_PATH.unlink()
except FileNotFoundError:
    pass
receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
receiver.bind(str(SOCKET_PATH))
receiver.settimeout(12)


def run(args, timeout=15, check=True):
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=check)


def receive(expected_result, expected_code, expected_status):
    payload = json.loads(receiver.recv(8192).decode("utf-8"))
    assert payload["event"] == "TPD_TERMINATED", payload
    assert payload["port"] == "*", payload
    if isinstance(expected_result, (tuple, list, set)):\n        assert payload["service_result"] in expected_result, payload\n    else:\n        assert payload["service_result"] == expected_result, payload
    assert payload["exit_code"] == expected_code, payload
    assert payload["exit_status"] == expected_status, payload
    return payload


def wait_active(unit):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        state = run([SYSTEMCTL, "show", unit, "-p", "ActiveState", "--value"]).stdout.strip()
        if state == "active":
            return
        if state in ("failed", "inactive"):
            details = run([SYSTEMCTL, "status", unit, "--no-pager"], check=False)
            raise AssertionError(f"{unit} exited before becoming active; state={state}\\n{details.stdout}\\n{details.stderr}")
        time.sleep(0.1)
    raise AssertionError(f"{unit} did not become active; state={state}")


def wait_inactive(unit):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        state = run([SYSTEMCTL, "show", unit, "-p", "ActiveState", "--value"]).stdout.strip()
        if state in ("inactive", "failed"):
            return
        time.sleep(0.1)
    raise AssertionError(f"{unit} did not stop; state={state}")


def start_signal_unit(sig_name, sig_number):
    unit = "tpd-signal-" + uuid.uuid4().hex[:10]
    run([
        SYSTEMD_RUN, "--system", "--no-block", "--unit=" + unit,
        "--property=Type=exec",
        "--property=ExecStopPost=" + str(NOTIFIER),
        "/bin/sleep", "120",
    ])
    wait_active(unit)
    run([SYSTEMCTL, "kill", "--signal=" + sig_name, unit])
    wait_inactive(unit)
    payload = receive(("success", "signal"), "killed", str(sig_number))
    print(f"PASS: systemd service killed with {sig_name}; ExecStopPost delivered {payload}")


start_signal_unit("SIGTERM", signal.SIGTERM)
start_signal_unit("SIGKILL", signal.SIGKILL)

# A transient service is constrained by a real cgroup-v2 MemoryMax. The kernel
# OOM killer terminates its allocator; systemd must classify the unit as oom-kill
# and invoke the production ExecStopPost notifier with its actual environment.
unit = "tpd-oom-" + uuid.uuid4().hex[:10]
allocator = (
    "python3 -c 'x=[]; "
    "exec(\"while True: x.append(bytearray(4*1024*1024))\")'"
)
start = run([
    SYSTEMD_RUN, "--system", "--no-block", "--unit=" + unit,
    "--property=Type=exec",
    "--property=MemoryMax=96M",
    "--property=MemorySwapMax=0",
    "--property=OOMPolicy=kill",
    "--property=ExecStopPost=" + str(NOTIFIER),
    "/bin/sh", "-c", allocator,
], check=False)
if start.returncode:
    raise SystemExit("FAIL: could not start cgroup-limited OOM unit: " + start.stderr)
wait_inactive(unit)
payload = receive("oom-kill", "killed", "9")
result = run([SYSTEMCTL, "show", unit, "-p", "Result", "--value"]).stdout.strip()
assert result == "oom-kill", f"expected systemd Result=oom-kill, got {result!r}"
print(f"PASS: real cgroup memory-limit OOM kill; systemd Result={result}; ExecStopPost delivered {payload}")

receiver.close()
try:
    SOCKET_PATH.unlink()
except FileNotFoundError:
    pass
print("PASS: real systemd ExecStopPost integration for SIGTERM, SIGKILL and cgroup OOM kill.")
