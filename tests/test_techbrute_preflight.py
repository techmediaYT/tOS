import unittest

from tools.techbrute_preflight import DeviceError, physical_root, validate_pair


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.devices = [
            {"name": "sda", "kname": "sda", "path": "/dev/sda", "type": "disk",
             "maj:min": "8:0", "serial": "SRC", "children": [
                {"name": "sda1", "kname": "sda1", "path": "/dev/sda1",
                 "type": "part", "maj:min": "8:1", "pkname": "sda"}
             ]},
            {"name": "sdb", "kname": "sdb", "path": "/dev/sdb", "type": "disk",
             "maj:min": "8:16", "serial": "DST", "children": [
                {"name": "sdb1", "kname": "sdb1", "path": "/dev/sdb1",
                 "type": "part", "maj:min": "8:17", "pkname": "sdb"}
             ]}
        ]

    def test_refuses_same_physical_disk(self):
        with self.assertRaisesRegex(DeviceError, "same physical"):
            validate_pair("/dev/sda", "/dev/sda1", self.devices)

    def test_accepts_separate_physical_disks(self):
        source, destination = validate_pair("/dev/sda1", "/dev/sdb1", self.devices)
        self.assertEqual(source["kname"], "sda1")
        self.assertEqual(destination["kname"], "sdb1")

    def test_refuses_same_stable_identity_even_with_different_device_numbers(self):
        self.devices[1]["serial"] = "SRC"
        with self.assertRaisesRegex(DeviceError, "same stable hardware identity"):
            validate_pair("/dev/sda1", "/dev/sdb1", self.devices)

    def test_refuses_unresolved_parent_instead_of_guessing(self):
        orphan = {"name": "sdc1", "kname": "sdc1", "path": "/dev/sdc1",
                  "type": "part", "maj:min": "8:33", "pkname": "missing"}
        with self.assertRaisesRegex(DeviceError, "cannot prove physical parent"):
            physical_root(orphan, self.devices)

    def test_refuses_unknown_root_type(self):
        loop = {"name": "loop0", "kname": "loop0", "path": "/dev/loop0",
                "type": "loop", "maj:min": "7:0"}
        with self.assertRaisesRegex(DeviceError, "supported physical disk"):
            physical_root(loop, [loop])


if __name__ == "__main__":
    unittest.main()
