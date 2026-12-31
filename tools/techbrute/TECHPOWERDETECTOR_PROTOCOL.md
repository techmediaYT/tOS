# techPowerDetector → techBrute event protocol

## Ownership

Electrical telemetry belongs to **techPowerDetector**. It owns measurement of outgoing USB power, incoming electrical conditions, sensor validity, port protection, and any decision to disable/re-enable port power. techBrute does not infer overcurrent, short circuit, undervoltage, or surge from generic kernel messages.

techBrute owns the recovery response: stop the active ddrescue process group, retain the image/mapfile/source-identity record, write the event to the recovery log, and show a clear failure state. It must never ask the detector to repeatedly reset a port while a fault remains active.

## Transport

During physical-device imaging, techBrute creates a local Unix datagram socket:

`/run/techbrute/techpowerdetector.sock`

Permissions are `0660`; the detector should run with privileges that allow sending to this socket (normally root). Send one UTF-8 JSON object per datagram. The `port` value must be the Linux USB sysfs port identifier (for example `1-2`), matching the USB device ancestor that techBrute is imaging. Events for another port are ignored. Before imaging begins, techPowerDetector must send `MONITOR_READY` for that port. While imaging is active, it must send `TELEMETRY_OK` at least once every five seconds; missing heartbeats stop recovery.

Example:

```json
{"event":"POWER_OVERCURRENT","port":"1-2","timestamp":"2027-01-01T00:00:00Z","severity":"critical","message":"Measured current exceeded configured safe limit","outgoing_mv":5000,"outgoing_ma":1800,"incoming_mv":0,"incoming_ma":0}
```

Fields required by techBrute: `event` and `port` (or `device`, if it carries the same sysfs port identifier). Other telemetry fields are retained by the detector and may be included; techBrute currently uses the event and port for routing/status.

## Event names

- `MONITOR_READY` — startup handshake for the selected USB port; required before ddrescue starts.
- `TELEMETRY_OK` — heartbeat confirming the detector still has valid live telemetry; required at least once every five seconds.

## Event names that stop recovery

- `POWER_OVERCURRENT`
- `POWER_SHORT_CIRCUIT`
- `POWER_UNDERVOLTAGE`
- `POWER_BROWNOUT`
- `POWER_SURGE`
- `POWER_LIMIT_EXCEEDED`
- `SENSOR_FAULT`
- `TELEMETRY_LOST`

A received matching fault event stops imaging with exit status 125 and preserves the session. If the startup handshake is absent for three seconds, imaging does not start. If a heartbeat is absent for five seconds, imaging is stopped and the session is preserved. Overcurrent/short-circuit messages explicitly require the port to remain disabled until techPowerDetector reports a safe state. Sensor or telemetry loss also stops imaging because electrical safety can no longer be verified.

Normal-state/clear events (for example `POWER_GOOD` or `POWER_RECOVERED`) do not resume an interrupted ddrescue process. The operator must inspect the detector status and explicitly resume the same image/mapfile only after source identity verification.

## Important integration status

This document defines the receiving contract implemented in techBrute. The separate techPowerDetector sender, its sensor drivers/calibration, event generation, hardware support matrix, and port-control implementation must be built and validated in the techPowerDetector project. A socket existing is not proof that physical sensors are present or calibrated. Do not claim electrical protection is active until techPowerDetector reports valid telemetry and its sender integration is verified end to end.
