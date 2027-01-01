#!/usr/bin/env python3
"""Read-only, hardware-independent Linux USB/power capability discovery.

This tool never writes sysfs, deauthorizes devices, resets hubs, or changes power.
It reports discovered facts and deliberately does not infer a sensor-to-port
mapping from names or values.
"""
import argparse
import json
from pathlib import Path


def read(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def discover(root):
    root = Path(root)
    usb_root = root / "bus/usb/devices"
    devices = []
    if usb_root.is_dir():
        for node in sorted(usb_root.iterdir()):
            if not (node / "idVendor").is_file() or not (node / "idProduct").is_file():
                continue
            cls = read(node / "bDeviceClass")
            authorized = read(node / "authorized")
            power_control = read(node / "power/control")
            devices.append({
                "sysfs_name": node.name,
                "vendor_id": read(node / "idVendor"),
                "product_id": read(node / "idProduct"),
                "manufacturer": read(node / "manufacturer"),
                "product": read(node / "product"),
                "device_class": cls,
                "is_hub": cls == "09",
                "authorized": authorized,
                "runtime_power_control": power_control,
                "supports_sysfs_authorization_toggle": (node / "authorized").is_file(),
                "supports_runtime_pm_policy": (node / "power/control").is_file(),
                # Linux sysfs authorization is not an electrical port power switch.
                "downstream_port_power_control": "unknown_requires_techportbroker_probe",
            })

    hwmon = []
    hwmon_root = root / "class/hwmon"
    if hwmon_root.is_dir():
        for sensor in sorted(hwmon_root.iterdir()):
            if not sensor.is_dir():
                continue
            channels = []
            for item in sorted(sensor.iterdir()):
                name = item.name
                if name.endswith("_input") and (
                    name.startswith("in") or name.startswith("curr")
                    or name.startswith("power") or name.startswith("temp")
                ):
                    channels.append({"attribute": name, "value": read(item)})
            if channels:
                hwmon.append({
                    "sysfs_name": sensor.name,
                    "name": read(sensor / "name"),
                    "channels": channels,
                    "mapped_to_usb_port": False,
                })

    return {
        "schema_version": 1,
        "mode": "read-only-discovery",
        "usb_devices": devices,
        "hwmon_sensors": hwmon,
        "capabilities": {
            "usb_topology_discovery": True,
            "sysfs_authorization": any(d["supports_sysfs_authorization_toggle"] for d in devices),
            "runtime_power_management_policy": any(d["supports_runtime_pm_policy"] for d in devices),
            "electrical_port_power_switch": "conditional_usb_hub_backend_requires_probe",
            "automatic_per_port_sensor_mapping": False,
        },
        "safety_notes": [
            "USB authorized=0 is logical device deauthorization, not proof of electrical power removal.",
            "power/control changes runtime-PM policy; it is not a USB port power switch.",
            "hwmon channels are listed but never assigned to USB ports without a documented mapping.",
            "No sysfs attributes are written by this discovery command.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysfs-root", default="/sys", help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()
    result = discover(args.sysfs_root)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("techPowerDetector hardware discovery (read-only)")
        print(f"USB devices: {len(result['usb_devices'])}")
        for device in result["usb_devices"]:
            kind = "hub" if device["is_hub"] else "device"
            print(f"  {device['sysfs_name']}: {device['vendor_id']}:{device['product_id']} "
                  f"{kind}; authorized={device['authorized']}; "
                  f"runtime-PM={device['runtime_power_control']}")
        print(f"hwmon sensor groups: {len(result['hwmon_sensors'])}")
        for sensor in result["hwmon_sensors"]:
            print(f"  {sensor['sysfs_name']} ({sensor['name']}): "
                  f"{len(sensor['channels'])} channel(s); no USB-port mapping inferred")
        print("Electrical port power switching: NOT AVAILABLE via generic sysfs")
        print("Discovery is read-only; no device state was changed.")


if __name__ == "__main__":
    main()
