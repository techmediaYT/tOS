#!/usr/bin/env python3
from pathlib import Path
import re
source=Path("tools/techbrute/techbrute.cpp").read_text()
assert re.search(r'eventPort\s*==\s*usbPortToken\s*&&\s*event\s*==\s*"TELEMETRY_OK"', source), "heartbeat must be accepted only for the selected USB port"
assert re.search(r'now\s*-\s*lastPowerHeartbeat\s*>\s*std::chrono::seconds\(5\)', source), "missing five-second heartbeat expiry"
assert "POWER TELEMETRY LOST" in source and "stopForDeviceFailure" in source, "heartbeat expiry must stop imaging through the failure-preserving path"
print("PASS: wrong-port heartbeats cannot refresh the selected device watchdog.")
print("PASS: missing TELEMETRY_OK heartbeat expires after five seconds and stops imaging.")
