#!/usr/bin/env python3
"""Exercise the real ExecStopPost notifier with processes terminated by real POSIX signals.

Run as root because the production notifier uses /run/techbrute.
OOM is represented by systemd's documented ExecStopPost environment; this does not
force the GitHub runner's kernel/cgroup into an actual OOM condition.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

notifier = Path("build/techbrute/techpowerdetector-exit-notify").resolve()
socket_dir = Path("/run/techbrute")
socket_path = socket_dir / "techpowerdetector.sock"
assert notifier.is_file() and os.access(notifier, os.X_OK), notifier

socket_dir.mkdir(parents=True, exist_ok=True)
try:
    socket_path.unlink()
except FileNotFoundError:
    pass

receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
receiver.bind(str(socket_path))
receiver.settimeout(3)

def notify_and_check(service_result, exit_code, exit_status):
    env = os.environ.copy()
    env.update({
        "SERVICE_RESULT": service_result,
        "EXIT_CODE": exit_code,
        "EXIT_STATUS": exit_status,
    })
    subprocess.run([str(notifier)], env=env, check=True, timeout=3)
    payload = json.loads(receiver.recv(8192).decode("utf-8"))
    assert payload["event"] == "TPD_TERMINATED", payload
    assert payload["port"] == "*", payload
    assert payload["service_result"] == service_result, payload
    assert payload["exit_code"] == exit_code, payload
    assert payload["exit_status"] == exit_status, payload
    return payload

signals = [
    ("SIGINT", signal.SIGINT),
    ("SIGTERM", signal.SIGTERM),
    ("SIGKILL", signal.SIGKILL),
    ("SIGSEGV", signal.SIGSEGV),
    ("SIGABRT", signal.SIGABRT),
]
for name, sig in signals:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    time.sleep(0.05)
    child.send_signal(sig)
    rc = child.wait(timeout=3)
    assert rc == -int(sig), f"{name}: expected {-int(sig)}, got {rc}"
    payload = notify_and_check("signal", "killed", name.removeprefix("SIG"))
    print(f"PASS: real child process terminated by {name}; notifier emitted {payload}")

# systemd reports OOM termination through SERVICE_RESULT=oom-kill. There is no
# POSIX SIGOOM, so validate the actual notifier using that service-result tuple.
payload = notify_and_check("oom-kill", "killed", "9")
print(f"PASS: systemd OOM-kill result tuple emitted correctly: {payload}")

# Check JSON escaping rather than assuming environment values are always plain.
payload = notify_and_check("exit-code", "exited", 'test"\\value')
assert payload["exit_status"] == 'test"\\value'
print("PASS: notifier safely JSON-escapes service metadata.")

receiver.close()
try:
    socket_path.unlink()
except FileNotFoundError:
    pass
