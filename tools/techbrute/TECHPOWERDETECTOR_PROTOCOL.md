# techBrute ↔ techPowerDetector and techPortBroker control protocol

## Ownership and safety boundary

Electrical telemetry belongs to **techPowerDetector (tPD)**. Recovery decisions belong to **techBrute**. Privileged port operations are isolated behind **techPortBroker**, a separate root-owned policy service. techBrute sends explicit, allowlisted requests to the broker; tPD can publish telemetry but cannot request port operations. The broker authenticates Unix peer credentials, accepts telemetry only from the dedicated unprivileged `techpowerdetector` account, and accepts control requests only from root-owned techBrute. It rejects arbitrary commands. Faults latch per port; healthy telemetry cannot clear them.

**Hardware-control implementation:** techPortBroker includes a generic Linux USB hub-class backend using usbfs control transfers. It maps a Linux USB port path to its parent hub, reads standard USB 2.0 or SuperSpeed hub descriptors, and only changes power when the hub advertises individual per-port switching. Ganged-power hubs and hubs without port-power switching are rejected. Before `STATUS SAFE` or any operation that energizes/resets a port, the broker independently reads the root-owned per-port sensor configuration and sysfs measurements; it does not trust tPD's healthy telemetry as authorization. `DISABLE_PORT` is permitted as a containment action even when overcurrent is latched. USB 3.x warm reset is not implemented; `REENUMERATE` is a verified per-port power-off/on cycle when supported. A compromised tPD cannot issue privileged requests or falsify the broker's independent sensor reads.

The repository contains native C++ techPowerDetector and techPortBroker daemons. It reads explicitly configured sensor attributes from Linux sysfs; it does not contain universal sensor drivers because USB power-monitor hardware is controller/board-specific. It will not fabricate telemetry. If the board exposes no calibrated per-port sensors, this daemon cannot provide electrical protection and physical-device imaging remains blocked by techBrute's fail-closed handshake.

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

Permissions are `0660`; techBrute receives one UTF-8 JSON object per datagram. tPD runs as the dedicated unprivileged `techpowerdetector` account. In parallel, tPD publishes a compact event to the broker's `SOCK_SEQPACKET` endpoint at `/run/techbrute/techportbroker.sock`; broker peer credentials distinguish telemetry from privileged requests. The `port` value must match the USB sysfs port identifier of the source device. Events for other ports are ignored.

While all configured sensor readings are valid and inside their configured limits, techPowerDetector sends `MONITOR_READY` and `TELEMETRY_OK` for each configured port once per second. The repeated ready event allows the detector to start before or after techBrute creates its temporary socket. techBrute requires a port-matched `MONITOR_READY` before ddrescue starts and a `TELEMETRY_OK` heartbeat at least every five seconds.

Example:

```json
{"event":"TELEMETRY_OK","port":"1-2","timestamp":"2027-01-01T00:00:00Z","outgoing_mv":5000,"outgoing_ma":500,"incoming_mv":5000,"incoming_ma":250}
```

Fields required by techBrute: `event` and `port`. The detector includes UTC timestamp and measured values on healthy telemetry events. Fault messages include the event, port, timestamp, and a concise explanation.

## Broker request interface\n\nRoot-owned techBrute can request: `STATUS`, `DISABLE_PORT`, `ENABLE_PORT`, `RESET_PORT`, and `REENUMERATE`. Example: `sudo techbrute port-request 1-2 STATUS`. Requests are sent over a local Unix `SOCK_SEQPACKET` socket and return an explicit ACK, STATUS, DENIED, or ERROR response. The operation allowlist is fixed; no shell or arbitrary command execution is accepted. tPD can only send known telemetry event names and cannot issue requests. The broker rejects enable/reset/re-enumeration when a fault is latched. All physical operations are currently denied because no validated hardware backend is shipped.\n\n## Event names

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

The CMake build installs `techpowerdetector`, `techportbroker`, both systemd services, the sysusers account definition, and the example configuration. Enable `techportbroker.service` before `techpowerdetector.service`. tPD runs without root privileges and reads sysfs only. The broker is the only component intended to own a future privileged hardware-control backend.

This implementation provides the native daemon, configuration validation, sensor polling, threshold evaluation, fault latching, heartbeat/event transport, and techBrute integration. It does **not** supply universal hardware sensor drivers, calibration, or board-specific port power-switch control. The broker currently enforces authentication, operation allowlisting, per-port fault latching and fail-closed denials, but cannot physically switch a port until a board-specific backend is developed and validated. Those require the actual motherboard/USB controller and sensor documentation, and must be validated on the target hardware before claiming electrical protection is production-ready. Never test a short circuit by physically shorting a port.


## Universal Linux hardware discovery

The installed `techpowerdetector-discover` utility performs read-only capability discovery using standard Linux sysfs paths. Run:

```sh
techpowerdetector-discover
techpowerdetector-discover --json
```

It enumerates USB devices and hubs under `/sys/bus/usb/devices`, reports available per-device `authorized` and runtime power-management policy attributes, and inventories numeric hwmon channels under `/sys/class/hwmon`. It does not write sysfs, change authorization, suspend devices, reset hubs, or infer a relationship between a sensor and a USB port.

The distinction between capabilities is intentional:

- `authorized` is logical USB device authorization/deauthorization. It is **not** proof that VBUS/electrical power was removed.
- `power/control` selects runtime power-management policy. It is **not** a per-port power switch.
- hwmon channels are measurements only. Names and proximity do not establish that a channel measures a particular USB port.
- Generic Linux sysfs does not provide a universal, safe per-port electrical power-switch API. A future adapter may use a documented USB hub port-power feature or a controller-specific driver, but it must be implemented inside techPortBroker and independently verify fault state before actuation.

This discovery layer is universal and useful even on systems without controllable ports: topology and available interfaces can be inventoried while unsupported operations remain explicitly unavailable. Sensor-to-port mappings and thresholds still require trustworthy platform metadata, documented controller interfaces, or administrator-confirmed calibration. No generic fallback may silently substitute host-wide voltage/current for per-port measurements.
