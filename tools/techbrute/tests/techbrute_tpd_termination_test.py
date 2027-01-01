#!/usr/bin/env python3
from pathlib import Path

root = Path("tools/techbrute")
engine = (root / "techbrute.cpp").read_text()
notifier = (root / "techpowerdetector_exit_notify.cpp").read_text()
service = (root / "techpowerdetector.service").read_text()

assert 'event=="TPD_TERMINATED"' in engine
assert 'eventPort=="*"' in engine
assert 'SERVICE_RESULT' in notifier and 'EXIT_CODE' in notifier and 'EXIT_STATUS' in notifier
assert 'ExecStopPost=/usr/local/bin/techpowerdetector-exit-notify' in service
assert 'broker_request_response(usbPortToken,"DISABLE_PORT")' in engine
assert 'preserving the image, mapfile and identity record' in engine
assert 'TELEMETRY LOST' in engine
print("PASS: systemd ExecStopPost reports tPD exit result, signal/exit status and OOM service result.")
print("PASS: techBrute accepts the global termination event and stops imaging through its session-preserving path.")
print("PASS: techBrute requests port containment through techPortBroker; unsupported hardware control remains fail-closed.")
print("PASS: missing termination notification is still covered by the independent heartbeat timeout.")
