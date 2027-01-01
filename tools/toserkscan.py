#!/usr/bin/env python3
"""Read-only tOS installation integrity assessor for the tOSERK prototype.

This tool does not mount, repair, modify, or erase installations. The caller
must provide already-mounted candidate roots and an independently trusted
public key embedded in the tOSERK image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import stat
import shlex
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

MANIFEST_REL = Path("usr/lib/tos/integrity.manifest.json")
SIGNATURE_REL = Path("usr/lib/tos/integrity.manifest.sig")
MARKER_REL = Path("etc/tos-release")
DEFAULT_PUBLIC_KEY = Path("/usr/share/toserkscan/trust/tos-release.pub.pem")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class Check:
    name: str
    status: str
    detail: str


@dataclass
class Assessment:
    root: str
    installation_id: str | None
    status: str
    checks: list[Check] = field(default_factory=list)

    @property
    def recommended_mode(self) -> str:
        # This is a UI/startup recommendation only. It never authorizes writes.
        if self.status == "healthy":
            return "manual-maintenance"
        if self.status == "degraded":
            return "manual-maintenance-warning"
        return "emergency-recovery-diagnostics-only"

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["recommended_mode"] = self.recommended_mode
        return result


def _has_symlink_component(path: Path) -> bool:
    """Reject symlinks in every component, not only at the leaf."""
    absolute = path.absolute()
    cursor = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        cursor = cursor / part
        try:
            if cursor.is_symlink():
                return True
        except OSError:
            return True
    return False


def _is_safe_directory(path: Path) -> bool:
    if _has_symlink_component(path):
        return False
    try:
        return stat.S_ISDIR(path.lstat().st_mode)
    except OSError:
        return False


def _is_safe_regular_file(path: Path) -> bool:
    if _has_symlink_component(path):
        return False
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def _read_installation_id(root: Path) -> str | None:
    marker = root / MARKER_REL
    if not _is_safe_regular_file(marker):
        return None
    for line in marker.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("ID="):
            value = line.partition("=")[2].strip().strip('"').strip("'")
            if value.lower() in {"tos", "techos", "techoperatingsystem"}:
                return value
    return None


def _verify_signature(manifest: Path, signature: Path, public_key: Path) -> tuple[bool, str]:
    if not public_key.is_file() or public_key.is_symlink():
        return False, f"trusted public key not found or unsafe: {public_key}"
    if not signature.is_file() or signature.is_symlink():
        return False, "detached manifest signature is missing or unsafe"
    try:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(public_key),
             "-signature", str(signature), str(manifest)],
            check=False, capture_output=True, text=True, timeout=15,
        )
    except FileNotFoundError:
        return False, "OpenSSL is unavailable; signature could not be verified"
    except subprocess.TimeoutExpired:
        return False, "signature verification timed out"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "signature rejected").strip()
        return False, detail
    return True, "manifest signature verified"


def _safe_manifest_path(relative: str) -> Path | None:
    # The manifest format is POSIX-relative regardless of the host platform.
    # Reject spellings that pathlib would silently normalize.
    if (not relative or "\x00" in relative or "\\" in relative
            or relative.startswith("/") or "//" in relative):
        return None
    parts = relative.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return None
    candidate = PurePosixPath(relative)
    if candidate.is_absolute() or candidate.as_posix() != relative:
        return None
    return Path(*parts)


def discover_mounted_roots() -> list[Path]:
    """Return mounted filesystem roots without mounting or changing anything."""
    try:
        proc = subprocess.run(
            ["findmnt", "--json", "--output", "TARGET,FSTYPE"],
            check=False, capture_output=True, text=True, timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"cannot enumerate mounted filesystems: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "findmnt failed").strip())
    try:
        document = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"findmnt returned invalid JSON: {exc}") from exc

    pseudo_types = {
        "autofs", "cgroup", "cgroup2", "configfs", "debugfs", "devpts",
        "devtmpfs", "fusectl", "mqueue", "overlay", "proc", "pstore",
        "securityfs", "squashfs", "sysfs", "tracefs", "tmpfs",
    }
    found: list[Path] = []
    seen: set[str] = set()

    def visit(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            target = entry.get("target")
            fs_type = entry.get("fstype", "")
            if isinstance(target, str) and fs_type not in pseudo_types:
                candidate = Path(target)
                try:
                    canonical = str(candidate.resolve(strict=True))
                except OSError:
                    canonical = ""
                if canonical and canonical not in seen and candidate.is_dir():
                    seen.add(canonical)
                    found.append(Path(canonical))
            children = entry.get("children", [])
            if isinstance(children, list):
                visit(children)

    entries = document.get("filesystems", [])
    if isinstance(entries, list):
        visit(entries)
    return found



SUPPORTED_FILESYSTEMS = {
    "ext2": "ro,nosuid,nodev,noexec,noload",
    "ext3": "ro,nosuid,nodev,noexec,noload",
    "ext4": "ro,nosuid,nodev,noexec,noload",
    "xfs": "ro,nosuid,nodev,noexec,norecovery",
    "btrfs": "ro,nosuid,nodev,noexec,nologreplay",
    "vfat": "ro,nosuid,nodev,noexec",
    "fat": "ro,nosuid,nodev,noexec",
    "exfat": "ro,nosuid,nodev,noexec",
    "ntfs": "ro,nosuid,nodev,noexec",
    "ntfs3": "ro,nosuid,nodev,noexec",
}
BLOCK_TYPES = {"disk", "part", "lvm", "crypt", "raid", "md", "mpath"}
TOS_IDS = {"tos", "techos", "techoperatingsystem"}
TDE_MARKERS = (
    "var/lib/techde-baked",
    "usr/share/wayland-sessions/techcompositor.desktop",
    "usr/share/xsessions/techcompositor.desktop",
    "usr/local/share/wayland-sessions/techcompositor.desktop",
    "usr/local/bin/techconfig",
    "usr/bin/techconfig",
)


def _read_os_release(root: Path) -> dict[str, str]:
    for relative in (Path("etc/os-release"), Path("usr/lib/os-release")):
        candidate = root / relative
        if not _is_safe_regular_file(candidate):
            continue
        values: dict[str, str] = {}
        try:
            lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if not line or line.lstrip().startswith("#") or "=" not in line:
                continue
            key, raw = line.split("=", 1)
            if not re.fullmatch(r"[A-Z0-9_]+", key):
                continue
            try:
                parsed = shlex.split(raw, comments=False, posix=True)
                values[key] = parsed[0] if parsed else ""
            except ValueError:
                values[key] = raw.strip().strip('"').strip("'")
        return values
    return {}


def identify_installation(root_value: str | Path) -> dict[str, Any] | None:
    """Identify a Linux root and tDE markers without executing target files."""
    root = Path(root_value).absolute()
    if _has_symlink_component(root) or not root.is_dir():
        return None
    os_release = _read_os_release(root)
    tos_marker_id = _read_installation_id(root)
    distro_id = os_release.get("ID", "").lower()
    is_tos = distro_id in TOS_IDS or tos_marker_id is not None
    if not os_release and not is_tos:
        return None

    marker_hits = [
        marker for marker in TDE_MARKERS
        if _is_safe_regular_file(root / marker)
    ]
    # A baked image marker or the actual installed compositor session is a
    # strong signal. techconfig alone is deliberately not enough.
    strong_tde = any(marker in marker_hits for marker in TDE_MARKERS[:3])
    is_tde = strong_tde or len(marker_hits) >= 2
    pretty_name = os_release.get("PRETTY_NAME") or (
        "tOS" if is_tos else os_release.get("NAME") or distro_id or "GNU/Linux"
    )
    return {
        "root": str(root),
        "distribution_id": distro_id or ("tos" if is_tos else "unknown"),
        "distribution_name": pretty_name,
        "is_tos": is_tos,
        "is_tde": is_tde,
        "tde_markers": marker_hits,
        "reinstall_available": is_tos,
        "reinstall_message": (
            "tOS reinstall is available from trusted tOSERK media; this finding alone does not authorize or start it."
            if is_tos else
            "Reinstall unavailable: this is not a tOS installation. The existing GNU/Linux distribution will not be overwritten."
        ),
    }


def _walk_lsblk(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for entry in entries:
        if isinstance(entry, dict):
            found.append(entry)
            children = entry.get("children")
            if isinstance(children, list):
                found.extend(_walk_lsblk(children))
    return found


def _mount_options_for(filesystem: str) -> str | None:
    return SUPPORTED_FILESYSTEMS.get(filesystem.lower())


def scan_disks(public_key_value: str | Path) -> dict[str, Any]:
    """Inventory block devices and inspect supported filesystems read-only.

    Only already-mounted filesystems or explicitly supported filesystem types
    are inspected. Unmounted filesystems are mounted temporarily with journal
    replay/recovery disabled where the filesystem supports that option.
    """
    if os.geteuid() != 0:
        raise RuntimeError("whole-disk scan requires root to enumerate and mount partitions read-only")
    try:
        proc = subprocess.run(
            ["lsblk", "--json", "--paths", "--output",
             "PATH,TYPE,FSTYPE,LABEL,UUID,MOUNTPOINTS,RO"],
            check=False, capture_output=True, text=True, timeout=20,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"cannot enumerate block devices with lsblk: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "lsblk failed").strip())
    try:
        document = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"lsblk returned invalid JSON: {exc}") from exc

    blockdevices = document.get("blockdevices", [])
    if not isinstance(blockdevices, list):
        raise RuntimeError("lsblk returned an invalid block-device inventory")

    report: dict[str, Any] = {"installations": [], "devices": [], "warnings": []}
    seen_roots: set[str] = set()
    seen_devices: set[str] = set()

    def inspect_root(root: Path, device: dict[str, Any]) -> None:
        identity = identify_installation(root)
        if identity is None:
            return
        root_key = identity["root"]
        if root_key in seen_roots:
            return
        seen_roots.add(root_key)
        identity["device"] = device.get("path")
        identity["filesystem"] = device.get("fstype")
        identity["label"] = device.get("label")
        if identity["is_tos"]:
            result = assess(root, public_key_value)
            identity["integrity_status"] = result.status if result else "unverified"
            identity["integrity_checks"] = [asdict(check) for check in result.checks] if result else []
            identity["recommended_mode"] = result.recommended_mode if result else "emergency-recovery-diagnostics-only"
        else:
            identity["integrity_status"] = "not-applicable"
            identity["integrity_checks"] = []
            identity["recommended_mode"] = "external-distro-detected"
        report["installations"].append(identity)

    for node in _walk_lsblk(blockdevices):
        path_value = node.get("path")
        node_type = node.get("type")
        filesystem = (node.get("fstype") or "").lower()
        if not isinstance(path_value, str) or node_type not in BLOCK_TYPES:
            continue
        if path_value in seen_devices:
            continue
        seen_devices.add(path_value)
        device_info = {
            "path": path_value,
            "type": node_type,
            "fstype": filesystem or None,
            "label": node.get("label"),
            "uuid": node.get("uuid"),
            "read_only": str(node.get("ro", "0")) == "1",
        }
        report["devices"].append(device_info)
        mountpoints = node.get("mountpoints") or []
        if isinstance(mountpoints, str):
            mountpoints = [mountpoints]
        mountpoints = [value for value in mountpoints if isinstance(value, str) and value]
        if mountpoints:
            for mountpoint in mountpoints:
                inspect_root(Path(mountpoint), device_info)
            continue
        if not filesystem:
            report["warnings"].append({
                "device": path_value,
                "reason": "No recognized filesystem signature; encrypted, swap, raw, or unsupported volume was not opened."
            })
            continue
        options = _mount_options_for(filesystem)
        if options is None:
            report["warnings"].append({
                "device": path_value,
                "reason": f"Filesystem {filesystem} is not in the read-only mount allowlist; skipped."
            })
            continue
        mount_dir = Path(tempfile.mkdtemp(prefix="toserkscan-", dir="/run"))
        mounted = False
        try:
            try:
                mount_proc = subprocess.run(
                    ["mount", "-t", filesystem, "-o", options, "--", path_value, str(mount_dir)],
                    check=False, capture_output=True, text=True, timeout=30,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                report["warnings"].append({"device": path_value, "reason": f"Read-only mount unavailable: {exc}"})
                continue
            if mount_proc.returncode != 0:
                detail = (mount_proc.stderr or mount_proc.stdout or "mount failed").strip()
                report["warnings"].append({"device": path_value, "reason": f"Read-only mount failed: {detail}"})
                continue
            mounted = True
            try:
                verify_mount = subprocess.run(
                    ["findmnt", "--noheadings", "--output", "OPTIONS", "--target", str(mount_dir)],
                    check=False, capture_output=True, text=True, timeout=10,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                report["warnings"].append({
                    "device": path_value,
                    "reason": f"CRITICAL: could not verify temporary mount is read-only: {exc}"
                })
                continue
            verified_options = {
                item.strip() for item in verify_mount.stdout.strip().split(",") if item.strip()
            }
            if verify_mount.returncode != 0 or "ro" not in verified_options or not mount_dir.is_mount():
                report["warnings"].append({
                    "device": path_value,
                    "reason": "CRITICAL: temporary mount could not be independently verified as read-only; filesystem contents were not inspected."
                })
                continue
            inspect_root(mount_dir, device_info)
        finally:
            if mounted:
                try:
                    unmount_proc = subprocess.run(
                        ["umount", "--", str(mount_dir)],
                        check=False, capture_output=True, text=True, timeout=30,
                    )
                    if unmount_proc.returncode != 0:
                        report["warnings"].append({
                            "device": path_value,
                            "reason": "CRITICAL: temporary read-only mount could not be unmounted; inspect manually before continuing."
                        })
                except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
                    report["warnings"].append({
                        "device": path_value,
                        "reason": f"CRITICAL: could not confirm temporary mount cleanup: {exc}"
                    })
            if not mounted or not mount_dir.is_mount():
                try:
                    mount_dir.rmdir()
                except OSError:
                    pass

    return report


def assess(root_value: str | Path, public_key_value: str | Path) -> Assessment | None:
    supplied_root = Path(root_value).absolute()
    if _has_symlink_component(supplied_root) or not supplied_root.is_dir():
        return None
    root = supplied_root
    installation_id = _read_installation_id(root)
    if installation_id is None:
        return None

    result = Assessment(str(root), installation_id, "critical")
    manifest = root / MANIFEST_REL
    signature = root / SIGNATURE_REL
    key = Path(public_key_value).absolute()
    try:
        key.relative_to(root)
    except ValueError:
        pass
    else:
        result.checks.append(Check("trusted_key", "critical",
                                  "trusted public key must be provisioned outside the candidate installation"))
        return result

    if not _is_safe_regular_file(manifest):
        result.checks.append(Check("manifest", "critical",
                                  "integrity manifest is missing, non-regular, or has a symlinked path component"))
        return result
    if not _is_safe_regular_file(signature):
        result.checks.append(Check("manifest_signature", "critical",
                                  "detached manifest signature is missing, non-regular, or has a symlinked path component"))
        return result
    if not _is_safe_regular_file(key):
        result.checks.append(Check("trusted_key", "critical",
                                  "trusted public key is missing, non-regular, or has a symlinked path component"))
        return result

    verified, detail = _verify_signature(manifest, signature, key)
    if not verified:
        result.checks.append(Check("manifest_signature", "critical", detail))
        return result
    result.checks.append(Check("manifest_signature", "ok", detail))

    try:
        document = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        result.checks.append(Check("manifest_format", "critical", f"cannot parse manifest: {exc}"))
        return result

    if not isinstance(document, dict) or document.get("format") not in {1, 2}:
        result.checks.append(Check("manifest_format", "critical", "unsupported manifest format"))
        return result
    manifest_format = document["format"]
    entries = document.get("files")
    if not isinstance(entries, list) or not entries:
        result.checks.append(Check("manifest_format", "critical", "manifest has no file entries"))
        return result

    critical_failures = 0
    degraded_failures = 0
    seen: set[str] = set()
    inventory_roots: list[Path] = []
    mutable_paths: set[str] = set()
    required_critical_paths: set[str] = set()
    if manifest_format == 2:
        raw_roots = document.get("inventory_roots")
        raw_mutable = document.get("mutable_paths", [])
        raw_critical = document.get("critical_paths")
        if (not isinstance(raw_roots, list) or not raw_roots
                or not isinstance(raw_mutable, list)
                or not isinstance(raw_critical, list) or not raw_critical):
            result.checks.append(Check("inventory_format", "critical",
                                      "format 2 requires inventory_roots, mutable_paths, and non-empty critical_paths lists"))
            return result
        inventory_root_names: set[str] = set()
        for raw in raw_roots:
            rel = _safe_manifest_path(raw) if isinstance(raw, str) else None
            if rel is None or rel.as_posix() in inventory_root_names or not _is_safe_directory(root / rel):
                result.checks.append(Check("inventory_root", "critical",
                                          f"invalid, missing, or unsafe inventory root: {raw!r}"))
                critical_failures += 1
            else:
                inventory_roots.append(rel)
                inventory_root_names.add(rel.as_posix())
        for raw in raw_critical:
            rel = _safe_manifest_path(raw) if isinstance(raw, str) else None
            if rel is None or not any(
                rel == inventory_root or inventory_root in rel.parents
                for inventory_root in inventory_roots
            ):
                result.checks.append(Check("critical_path", "critical",
                                          f"invalid or out-of-inventory critical path: {raw!r}"))
                critical_failures += 1
            elif rel.as_posix() in required_critical_paths:
                result.checks.append(Check("critical_path", "critical",
                                          f"duplicate critical path: {raw!r}"))
                critical_failures += 1
            else:
                required_critical_paths.add(rel.as_posix())
        for raw in raw_mutable:
            rel = _safe_manifest_path(raw) if isinstance(raw, str) else None
            if rel is None or rel.as_posix() in mutable_paths or rel.as_posix() in required_critical_paths or not any(
                rel == inventory_root or inventory_root in rel.parents
                for inventory_root in inventory_roots
            ):
                result.checks.append(Check("mutable_path", "critical",
                                          f"invalid or out-of-inventory mutable path: {raw!r}"))
                critical_failures += 1
            else:
                mutable_paths.add(rel.as_posix())
        root_names = [p.as_posix() for p in inventory_roots]
        for i, name in enumerate(root_names):
            if any(name.startswith(other + "/") or other.startswith(name + "/")
                   for other in root_names[i + 1:]):
                result.checks.append(Check("inventory_roots", "critical",
                                          "inventory roots must not overlap"))
                critical_failures += 1
                break
    for entry in entries:
        if not isinstance(entry, dict):
            result.checks.append(Check("manifest_entry", "critical", "malformed file entry"))
            critical_failures += 1
            continue
        rel_text = entry.get("path")
        expected = entry.get("sha256")
        critical = entry.get("critical", True)
        if (not isinstance(rel_text, str) or _safe_manifest_path(rel_text) is None
                or not isinstance(expected, str) or not SHA256_RE.fullmatch(expected)
                or not isinstance(critical, bool) or rel_text in seen):
            result.checks.append(Check("manifest_entry", "critical", "invalid or duplicate file entry"))
            critical_failures += 1
            continue
        seen.add(rel_text)
        rel = _safe_manifest_path(rel_text)
        assert rel is not None
        if manifest_format == 2 and rel_text in mutable_paths:
            result.checks.append(Check(rel_text, "critical",
                                       "mutable path must not also appear in the hashed file manifest"))
            critical_failures += 1
            continue
        if manifest_format == 2 and rel_text in required_critical_paths and not critical:
            result.checks.append(Check(rel_text, "critical",
                                       "required critical system file is incorrectly marked non-critical"))
            critical_failures += 1
            continue
        if manifest_format == 2 and not any(
            rel == inventory_root or inventory_root in rel.parents
            for inventory_root in inventory_roots
        ):
            result.checks.append(Check(rel_text, "critical",
                                       "manifest file is outside every protected inventory root"))
            critical_failures += 1
            continue
        target = root / rel
        # Reject symlinks at every path component; do not follow a manifest
        # outside the candidate installation.
        cursor = root
        unsafe = False
        for part in rel.parts:
            cursor = cursor / part
            try:
                mode = cursor.lstat().st_mode
            except OSError:
                unsafe = True
                break
            if stat.S_ISLNK(mode):
                unsafe = True
                break
        if unsafe or not target.is_file() or not stat.S_ISREG(target.lstat().st_mode):
            state = "critical" if critical else "degraded"
            result.checks.append(Check(rel_text, state, "file is missing or is a symlink"))
        else:
            digest = hashlib.sha256()
            try:
                with target.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                matches = digest.hexdigest() == expected
            except OSError as exc:
                matches = False
                detail = f"cannot read file: {exc}"
            else:
                detail = "SHA-256 matches signed manifest" if matches else "SHA-256 mismatch"
            if matches:
                result.checks.append(Check(rel_text, "ok", detail))
            else:
                state = "critical" if critical else "degraded"
                result.checks.append(Check(rel_text, state, detail))

        if result.checks[-1].status == "critical":
            critical_failures += 1
        elif result.checks[-1].status == "degraded":
            degraded_failures += 1

    if manifest_format == 2 and inventory_roots:
        inventory_failure_count = critical_failures
        missing_critical = required_critical_paths - seen
        for missing in sorted(missing_critical):
            result.checks.append(Check(missing, "critical",
                                       "required critical system file is absent from the signed file manifest"))
            critical_failures += 1
        for mutable in sorted(mutable_paths):
            mutable_file = root / mutable
            if not _is_safe_regular_file(mutable_file):
                result.checks.append(Check(mutable, "critical",
                                           "declared mutable file is missing, non-regular, or unsafe"))
                critical_failures += 1
        # Closed-world check: every regular file under protected roots must be
        # listed in the signed manifest or explicitly declared mutable.
        for inventory_root in inventory_roots:
            base = root / inventory_root
            def inventory_walk_error(exc: OSError) -> None:
                nonlocal critical_failures
                result.checks.append(Check(str(exc.filename or base), "critical",
                                           f"cannot enumerate protected inventory: {exc}"))
                critical_failures += 1

            for current, dirnames, filenames in os.walk(
                base, topdown=True, onerror=inventory_walk_error, followlinks=False
            ):
                current_path = Path(current)
                for dirname in list(dirnames):
                    candidate = current_path / dirname
                    try:
                        mode = candidate.lstat().st_mode
                    except OSError:
                        mode = 0
                    if not stat.S_ISDIR(mode):
                        result.checks.append(Check(candidate.relative_to(root).as_posix(),
                                                   "critical", "unexpected symlink or non-directory in protected inventory"))
                        critical_failures += 1
                        dirnames.remove(dirname)
                for filename in filenames:
                    candidate = current_path / filename
                    rel_name = candidate.relative_to(root).as_posix()
                    try:
                        mode = candidate.lstat().st_mode
                    except OSError:
                        mode = 0
                    if not stat.S_ISREG(mode):
                        result.checks.append(Check(rel_name, "critical",
                                                   "symlink or non-regular file in protected inventory"))
                        critical_failures += 1
                    elif rel_name not in seen and rel_name not in mutable_paths:
                        result.checks.append(Check(rel_name, "critical",
                                                   "unexpected unlisted file in protected inventory"))
                        critical_failures += 1
        inventory_ok = critical_failures == inventory_failure_count
        result.checks.append(Check(
            "closed_world_inventory",
            "ok" if inventory_ok else "critical",
            "protected inventory roots contain no unlisted files" if inventory_ok
            else "protected inventory contains missing, unexpected, unsafe, or unreadable entries"
        ))
    else:
        result.checks.append(Check("closed_world_inventory", "degraded",
                                   "format 1 manifest cannot detect unexpected files"))
        degraded_failures += 1

    if critical_failures:
        result.status = "critical"
    elif degraded_failures:
        result.status = "degraded"
    else:
        result.status = "healthy"
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only tOSERK installation assessment (prototype)."
    )
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--root", action="append", default=[], metavar="PATH",
                           help="already-mounted, read-only candidate tOS root; may be repeated")
    selection.add_argument("--discover-mounted", action="store_true",
                           help="discover already-mounted filesystem roots; never mounts or changes storage")
    selection.add_argument("--scan-disks", action="store_true",
                           help="scan block devices and supported Linux filesystems using temporary read-only mounts")
    parser.add_argument("--public-key", default=str(DEFAULT_PUBLIC_KEY),
                        help="trusted tOS release public key from the tOSERK image")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    if args.scan_disks:
        try:
            report = scan_disks(args.public_key)
        except RuntimeError as exc:
            print(f"Disk scan failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            if not report["installations"]:
                print("No GNU/Linux installations found on supported, readable filesystems.")
            for item in report["installations"]:
                print(f'{item["root"]} ({item["device"]}): {item["distribution_name"]}')
                print(f'  tOS: {"yes" if item["is_tos"] else "no"} | tDE: {"yes" if item["is_tde"] else "no"}')
                print(f'  Reinstall: {"AVAILABLE" if item["reinstall_available"] else "UNAVAILABLE"} — {item["reinstall_message"]}')
                if item["is_tos"]:
                    print(f'  Integrity: {item["integrity_status"].upper()}')
                    print(f'  Recommended mode: {item["recommended_mode"]}')
            for warning in report["warnings"]:
                print(f'WARNING {warning.get("device", "")}: {warning["reason"]}')
        return 3 if any(x.get("integrity_status") == "critical" for x in report["installations"]) else (0 if report["installations"] else 2)

    try:
        roots = [Path(value) for value in args.root] if args.root else discover_mounted_roots()
    except RuntimeError as exc:
        print(f"Discovery failed: {exc}", file=sys.stderr)
        return 2

    assessments: list[Assessment] = []
    for value in roots:
        assessment = assess(value, args.public_key)
        if assessment is not None:
            assessments.append(assessment)

    if args.json:
        print(json.dumps([item.to_dict() for item in assessments], indent=2))
    elif not assessments:
        print("No tOS installations found in the supplied roots.")
    else:
        for item in assessments:
            print(f"{item.root}: {item.status.upper()} ({item.installation_id})")
            print(f"  Recommended startup mode: {item.recommended_mode}")
            for check in item.checks:
                print(f"  [{check.status.upper()}] {check.name}: {check.detail}")

    if not assessments:
        return 2
    if any(item.status == "critical" for item in assessments):
        return 3
    if any(item.status == "degraded" for item in assessments):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
