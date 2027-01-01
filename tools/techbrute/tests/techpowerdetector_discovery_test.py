#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "techpowerdetector_discover.py"
spec = importlib.util.spec_from_file_location("tpd_discover", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class DiscoveryTests(unittest.TestCase):
    def test_discovers_usb_hub_and_hwmon_without_claiming_power_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            usb = root / "bus/usb/devices/1-2"
            (usb / "power").mkdir(parents=True)
            for name, value in {
                "idVendor": "1234", "idProduct": "5678", "bDeviceClass": "09",
                "authorized": "1", "manufacturer": "Test", "product": "Hub",
            }.items():
                (usb / name).write_text(value)
            (usb / "power/control").write_text("auto")
            hw = root / "class/hwmon/hwmon0"
            hw.mkdir(parents=True)
            (hw / "name").write_text("test_power")
            (hw / "in1_input").write_text("5000")
            result = module.discover(root)
            self.assertEqual(len(result["usb_devices"]), 1)
            self.assertTrue(result["usb_devices"][0]["is_hub"])
            self.assertTrue(result["usb_devices"][0]["supports_sysfs_authorization_toggle"])
            self.assertEqual(result["hwmon_sensors"][0]["channels"][0]["value"], "5000")
            self.assertEqual(result["capabilities"]["electrical_port_power_switch"], "conditional_usb_hub_backend_requires_probe")
            self.assertFalse(result["hwmon_sensors"][0]["mapped_to_usb_port"])

    def test_empty_sysfs_is_safe_and_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = module.discover(tmp)
            self.assertEqual(result["usb_devices"], [])
            self.assertEqual(result["hwmon_sensors"], [])
            self.assertEqual(result["capabilities"]["electrical_port_power_switch"], "conditional_usb_hub_backend_requires_probe")


if __name__ == "__main__":
    unittest.main()
