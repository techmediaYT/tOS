# techPowerDetector → techBrute event protocol

## Ownership and safety boundary

Electrical telemetry belongs to **techPowerDetector**. It owns measurement of outgoing USB power, incoming electrical conditions, sensor validity, and any board-specific port protection. techBrute owns the recovery response: stop the active ddrescue process group, retain the image/mapfile/source-identity record, and show a clear failure state. Neither component may repeatedly reset or power-cycle a port while a fault is active.

The repository now contains a native C++ techPowerDetector daemon. It reads explicitly configured sensor attributes from Linux sysfs; it does not contain universal sensor drivers because USB power-monitor hardware is controller/board-specific. It will not fabricate telemetry. If the board exposes no calibrated per-port sensors, this daemon cannot provide electrical protection and physical-device imaging remains blocked by techBrute's fail-closed handshake.

## Hardware configuration

Copy `techpowerdetector.conf.example` to `/etc/techpowerdetector.conf`. Add one section per monitored USB port, using the Linux sysfs port identifier (for example `1-2`).

Each section must configure four readable sysfs files:
- `outgoing_voltage_mv` — outgoing/supplied voltage, millivolts.
- `outgoing_current_ma` — outgoing/supplied current, milliamps.
- `incoming_voltage_mv` — incoming/return-side voltage, millivolts.
- `incoming_current_ma` — incoming/return-side current, milliamps.

Each section must also set hardware-verified thresholds:
- `min_outgoing_voltage_mv`, `max_outgoing_voltage_mv`, `max_outgoing_current_ma`
- `min_incoming_voltage_mv`, `max_incoming_voltage_mv`, `max_incoming_current_ma`

Optional `short_circuit_status` points to a sysfs digital flag whose numeric value must be exactly `0` (clear) or `1` (short circuit asserted). Do not point these entries at guessed paths or substitute generic motherboard readings for per-port measurements. The daemon canonicalizes paths and accepts only regular files beneath `/sys`. The thresholds must come from the actual controller/sensor specification and calibration; the sample values in the example file are comments, not recommendations.

A low voltage, high voltage, overcurrent, incoming brownout, incoming surge, configured short-circuit assertion, or unreadable/invalid sensor produces a fault. Faults are latched by the running daemon; a healthy reading does not clear them. Inspect the hardware and configuration before restarting the service. No sysfs writes or USB power-switch operations are performed by this initial implementation.

## Transport

During physical-device imaging, techBrute creates a local Unix datagram socket:

`/run/techbrute/techpowerdetector.sock`

Permissions are `0660`; techPowerDetector runs as root and sends one UTF-8 JSON object per datagram. The `port` value must match the USB sysfs port identifier of the source device. Events for other ports are ignored.

While all configured sensor readings are valid and inside their configured limits, techPowerDetector sends `MONITOR_READY` and `TELEMETRY_OK` for each configured port once per second. The repeated ready event allows the detector to start before or after techBrute creates its temporary socket. techBrute requires a port-matched `MONITOR_READY` before ddrescue starts and a `TELEMETRY_OK` heartbeat at least every five seconds.

Example:

```json
{"event":"TELEMETRY_OK","port":"1-2","timestamp":"2027-01-01T00:00:00Z","outgoing_mv":5000,"outgoing_ma":500,"incoming_mv":5000,"incoming_ma":250}
```

Fields required by techBrute: `event` and `port`. The detector includes UTC timestamp and measured values on healthy telemetry events. Fault messages include the event, port, timestamp, and a concise explanation.

## Event names

- `MONITOR_READY` — valid, in-range sensors for the selected port; required before imaging.
- `TELEMETRY_OK` — healthy telemetry heartbeat; required at least once every five seconds.
- `POWER_OVERCURRENT` — outgoing current exceeded the configured maximum.
- `POWER_SHORT_CIRCUIT` — optional hardware short-circuit flag asserted.
- `POWER_UNDERVOLTAGE` — outgoing voltage below the configured minimum.
- `POWER_BROWNOUT` — incoming voltage below its configured minimum.
- `POWER_SURGE` — outgoing or incoming voltage exceeded its configured maximum.
- `POWER_LIMIT_EXCEEDED` — incoming current exceeded the configured maximum.
- `SENSOR_FAULT` — one or more sensor values could not be read or parsed.

A techBrute-side heartbeat timeout produces a telemetry-lost stop even if the detector itself cannot send a final `TELEMETRY_LOST` datagram. Any matching fault stops imaging with exit status 125 and preserves the session. If the startup handshake is absent for three seconds, imaging does not start. If a heartbeat is absent for five seconds, imaging is stopped. Normal/clear events do not resume an interrupted ddrescue process; the operator must inspect the detector status and explicitly resume the same image/mapfile after source identity verification.

## Install and operational limitations

The CMake build installs `techpowerdetector`, the example configuration, and `techpowerdetector.service`. After configuring real sensor paths and thresholds, enable the service with systemd. The service is hardened read-only against sysfs and is not permitted to manipulate USB power.

This implementation provides the native daemon, configuration validation, sensor polling, threshold evaluation, fault latching, heartbeat/event transport, and techBrute integration. It does **not** supply universal hardware sensor drivers, calibration, or board-specific port power-switch control. Those require the actual motherboard/USB controller and sensor documentation, and must be validated on the target hardware before claiming electrical protection is production-ready. Never test a short circuit by physically shorting a port.
