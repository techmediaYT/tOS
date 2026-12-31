import unittest
from tools.techbrute_preflight import DeviceError, validate_pair

class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.devices = [
            {"name":"sda","kname":"sda","path":"/dev/sda","type":"disk","maj:min":"8:0","serial":"SRC","children":[
                {"name":"sda1","kname":"sda1","path":"/dev/sda1","type":"part","maj:min":"8:1","pkname":"sda","_parent":"sda"}
            ]},
            {"name":"sdb","kname":"sdb","path":"/dev/sdb","type":"disk","maj:min":"8:16","serial":"DST","children":[
                {"name":"sdb1","kname":"sdb1","path":"/dev/sdb1","type":"part","maj:min":"8:17","pkname":"sdb","_parent":"sdb"}
            ]}
        ]

    def test_refuses_same_physical_disk(self):
        with self.assertRaisesRegex(DeviceError, "same physical"):
            validate_pair("/dev/sda", "/dev/sda1", self.devices)

    def test_accepts_separate_physical_disks(self):
        source, destination = validate_pair("/dev/sda1", "/dev/sdb1", self.devices)
        self.assertEqual(source["kname"], "sda1")
        self.assertEqual(destination["kname"], "sdb1")

if __name__ == "__main__":
    unittest.main()
