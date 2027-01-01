import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.toserkscan import assess, discover_mounted_roots, identify_installation


class ToserkscanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "etc").mkdir()
        (self.root / "usr/lib/tos").mkdir(parents=True)
        (self.root / "etc/tos-release").write_text("ID=tos\n")
        self.trust_temp = tempfile.TemporaryDirectory()
        self.trust_root = Path(self.trust_temp.name)
        self.key = self.trust_root / "trusted.pub"
        self.key.write_text("test key")
        self.payload = self.root / "usr/lib/tos/core.bin"
        self.payload.write_bytes(b"known-good")
        self.manifest = self.root / "usr/lib/tos/integrity.manifest.json"
        self.signature = self.root / "usr/lib/tos/integrity.manifest.sig"
        self.signature.write_bytes(b"test signature")
        self.write_manifest([{
            "path": "usr/lib/tos/core.bin",
            "sha256": hashlib.sha256(b"known-good").hexdigest(),
            "critical": True,
        }])

    def tearDown(self):
        self.temp.cleanup()
        self.trust_temp.cleanup()

    def write_manifest(self, files):
        self.manifest.write_text(json.dumps({"format": 1, "files": files}))

    def verify_ok(self, *args, **kwargs):
        class Result:
            returncode = 0
            stdout = "Verified OK"
            stderr = ""
        return Result()


    def test_detects_external_gnu_linux_and_disables_reinstall(self):
        (self.root / "etc/tos-release").unlink()
        (self.root / "etc/os-release").write_text(
            'ID=ubuntu\nNAME="Ubuntu"\nPRETTY_NAME="Ubuntu 26.04 LTS"\n'
        )
        result = identify_installation(self.root)
        self.assertIsNotNone(result)
        self.assertEqual(result["distribution_id"], "ubuntu")
        self.assertFalse(result["is_tos"])
        self.assertFalse(result["reinstall_available"])
        self.assertIn("Reinstall unavailable", result["reinstall_message"])

    def test_detects_tde_baked_marker_on_non_tos_linux(self):
        (self.root / "etc/tos-release").unlink()
        (self.root / "etc/os-release").write_text('ID=fedora\nNAME="Fedora Linux"\n')
        marker = self.root / "var/lib/techde-baked"
        marker.parent.mkdir(parents=True)
        marker.write_text("baked\n")
        result = identify_installation(self.root)
        self.assertTrue(result["is_tde"])
        self.assertFalse(result["is_tos"])
        self.assertFalse(result["reinstall_available"])

    def test_detects_tde_session_file_but_not_techconfig_alone(self):
        (self.root / "etc/tos-release").unlink()
        (self.root / "etc/os-release").write_text('ID=debian\nNAME="Debian GNU/Linux"\n')
        session = self.root / "usr/share/wayland-sessions/techcompositor.desktop"
        session.parent.mkdir(parents=True)
        session.write_text("[Desktop Entry]\nName=techDE\n")
        result = identify_installation(self.root)
        self.assertTrue(result["is_tde"])
        (session).unlink()
        binary = self.root / "usr/bin/techconfig"
        binary.parent.mkdir(parents=True)
        binary.write_text("#!/bin/sh\n")
        result = identify_installation(self.root)
        self.assertFalse(result["is_tde"])

    def test_tos_reinstall_policy_is_tos_only(self):
        result = identify_installation(self.root)
        self.assertTrue(result["is_tos"])
        self.assertTrue(result["reinstall_available"])

    @patch("tools.toserkscan.subprocess.run")
    def test_valid_installation_is_healthy(self, run):
        run.side_effect = self.verify_ok
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "degraded")
        self.assertIn("closed_world_inventory", [check.name for check in result.checks])

    @patch("tools.toserkscan.subprocess.run")
    def test_critical_file_mismatch_is_critical(self, run):
        run.side_effect = self.verify_ok
        self.payload.write_bytes(b"modified")
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")

    @patch("tools.toserkscan.subprocess.run")
    def test_noncritical_file_mismatch_is_degraded(self, run):
        run.side_effect = self.verify_ok
        self.write_manifest([{
            "path": "usr/lib/tos/core.bin",
            "sha256": hashlib.sha256(b"other").hexdigest(),
            "critical": False,
        }])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "degraded")

    @patch("tools.toserkscan.subprocess.run")
    def test_bad_signature_is_critical(self, run):
        class Result:
            returncode = 1
            stdout = ""
            stderr = "Verification failure"
        run.return_value = Result()
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")

    @patch("tools.toserkscan.subprocess.run")
    def test_manifest_path_traversal_is_critical(self, run):
        run.side_effect = self.verify_ok
        self.write_manifest([{
            "path": "../outside",
            "sha256": "0" * 64,
            "critical": True,
        }])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")



    @patch("tools.toserkscan.subprocess.run")
    def test_trust_key_inside_candidate_root_is_critical(self, run):
        run.side_effect = self.verify_ok
        candidate_key = self.root / "candidate.pub"
        candidate_key.write_text("attacker-controlled key")
        result = assess(self.root, candidate_key)
        self.assertEqual(result.status, "critical")
        self.assertIn("trusted_key", [check.name for check in result.checks])

    @patch("tools.toserkscan.subprocess.run")
    def test_symlinked_manifest_parent_is_critical(self, run):
        run.side_effect = self.verify_ok
        real = self.root / "real-tos"
        real.mkdir()
        (real / "integrity.manifest.json").write_text(self.manifest.read_text())
        (self.root / "usr/lib/tos").rename(self.root / "usr/lib/tos-real")
        (self.root / "usr/lib/tos").symlink_to(self.root / "usr/lib/tos-real", target_is_directory=True)
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")
        self.assertIn("manifest", [check.name for check in result.checks])

    @patch("tools.toserkscan.subprocess.run")
    def test_symlinked_trusted_key_parent_is_critical(self, run):
        run.side_effect = self.verify_ok
        real_dir = self.trust_root / "trusted"
        real_dir.mkdir()
        real_key = real_dir / "key.pem"
        real_key.write_text("test key")
        link_dir = self.trust_root / "key-link"
        link_dir.symlink_to(real_dir, target_is_directory=True)
        result = assess(self.root, link_dir / "key.pem")
        self.assertEqual(result.status, "critical")
        self.assertIn("trusted_key", [check.name for check in result.checks])

    @patch("tools.toserkscan.subprocess.run")
    def test_noncanonical_manifest_paths_are_critical(self, run):
        run.side_effect = self.verify_ok
        for invalid in ("usr//lib/file", "usr/./lib/file", "usr\\\\lib\\\\file", "/etc/passwd"):
            with self.subTest(path=invalid):
                self.write_manifest([{
                    "path": invalid,
                    "sha256": "0" * 64,
                    "critical": True,
                }])
                result = assess(self.root, self.key)
                self.assertEqual(result.status, "critical")

    def test_symlinked_candidate_root_is_not_assessed(self):
        link = self.root.parent / (self.root.name + "-link")
        link.symlink_to(self.root, target_is_directory=True)
        try:
            self.assertIsNone(assess(link, self.key))
        finally:
            link.unlink()


    def write_v2_manifest(self, files, mutable_paths=None):
        (self.root / "protected").mkdir(exist_ok=True)
        self.manifest.write_text(json.dumps({
            "format": 2,
            "inventory_roots": ["protected"],
            "mutable_paths": mutable_paths or [],
            "critical_paths": ["protected/core.bin"],
            "files": files,
        }))


    @patch("tools.toserkscan.subprocess.run")
    def test_v2_missing_required_critical_file_entry_is_critical(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/other.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"other")
        self.write_v2_manifest([{
            "path": "protected/other.bin",
            "sha256": hashlib.sha256(b"other").hexdigest(),
            "critical": False,
        }])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")
        self.assertEqual(result.recommended_mode, "emergency-recovery-diagnostics-only")
        self.assertTrue(any("required critical system file" in c.detail for c in result.checks))

    @patch("tools.toserkscan.subprocess.run")
    def test_v2_required_critical_file_cannot_be_noncritical(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": False,
        }])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")

    @patch("tools.toserkscan.subprocess.run")
    def test_v2_missing_mutable_file_is_critical(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": True,
        }], ["protected/runtime-state"])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")

    @patch("tools.toserkscan.subprocess.run")
    def test_v2_closed_inventory_is_healthy(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": True,
        }])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "healthy")
        self.assertEqual(result.recommended_mode, "manual-maintenance")

    @patch("tools.toserkscan.subprocess.run")
    def test_v2_unexpected_file_is_critical(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        (self.root / "protected/injected.bin").write_bytes(b"unexpected")
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": True,
        }])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")
        self.assertTrue(any("unexpected unlisted file" in c.detail for c in result.checks))

    @patch("tools.toserkscan.subprocess.run")
    def test_v2_explicit_mutable_file_is_allowed(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        (self.root / "protected/runtime-state").write_text("mutable")
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": True,
        }], ["protected/runtime-state"])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "healthy")


    @patch("tools.toserkscan.subprocess.run")
    def test_v2_duplicate_inventory_roots_are_critical(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": True,
        }])
        document = json.loads(self.manifest.read_text())
        document["inventory_roots"] = ["protected", "protected"]
        self.manifest.write_text(json.dumps(document))
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")
        self.assertTrue(any("inventory_root" == c.name for c in result.checks))

    @patch("tools.toserkscan.subprocess.run")
    def test_v2_mutable_file_cannot_also_be_hashed(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        mutable = self.root / "protected/runtime-state"
        mutable.write_bytes(b"state")
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": True,
        }, {
            "path": "protected/runtime-state",
            "sha256": hashlib.sha256(b"state").hexdigest(),
            "critical": False,
        }], ["protected/runtime-state"])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")
        self.assertTrue(any("mutable path must not also appear" in c.detail for c in result.checks))

    @patch("tools.toserkscan.subprocess.run")
    def test_v2_symlink_in_inventory_is_critical(self, run):
        run.side_effect = self.verify_ok
        payload = self.root / "protected/core.bin"
        payload.parent.mkdir()
        payload.write_bytes(b"trusted")
        (self.root / "protected/alias").symlink_to(payload)
        self.write_v2_manifest([{
            "path": "protected/core.bin",
            "sha256": hashlib.sha256(b"trusted").hexdigest(),
            "critical": True,
        }])
        result = assess(self.root, self.key)
        self.assertEqual(result.status, "critical")


    @patch("tools.toserkscan.subprocess.run")
    def test_mounted_discovery_skips_pseudo_filesystems_and_deduplicates(self, run):
        class Result:
            returncode = 0
            stderr = ""
            stdout = json.dumps({
                "filesystems": [
                    {"target": "/proc", "fstype": "proc"},
                    {"target": str(self.root), "fstype": "ext4"},
                    {"target": str(self.root) + "/", "fstype": "ext4"},
                    {"target": "/sys", "fstype": "sysfs"},
                ]
            })
        run.return_value = Result()
        roots = discover_mounted_roots()
        self.assertEqual(roots, [self.root.resolve()])

    @patch("tools.toserkscan.subprocess.run")
    def test_mounted_discovery_fails_closed_when_findmnt_fails(self, run):
        class Result:
            returncode = 1
            stdout = ""
            stderr = "permission denied"
        run.return_value = Result()
        with self.assertRaises(RuntimeError):
            discover_mounted_roots()

    def test_non_tos_root_is_ignored(self):
        (self.root / "etc/tos-release").write_text("ID=ubuntu\n")
        self.assertIsNone(assess(self.root, self.key))


if __name__ == "__main__":
    unittest.main()
