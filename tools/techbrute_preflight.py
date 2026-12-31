#!/usr/bin/env python3
"""Read-only techBrute device inventory and destructive-operation preflight.

This module deliberately does not write to block devices. It inventories
storage and refuses a source/destination pair unless both resolve to distinct,
identifiable physical storage roots.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


class DeviceError(RuntimeError):
    pass


def load_block_devices() -> list[dict[str, Any]]:
    if shutil.which("lsblk") is None:
        raise DeviceError("lsblk is required (util-linux)")
    proc = subprocess.run(
        ["lsblk", "--json", "--bytes", "--output",
         "NAME,KNAME,PATH,TYPE,PKNAME,MAJ:MIN,SERIAL,WWN,MODEL,VENDOR,"
         "TRAN,SIZE,FSTYPE,UUID,PARTUUID,MOUNTPOINTS,RO,RM,ROTA"],
        check=False, capture_output=True, text=True, timeout=10,
    )
    if proc.returncode:
        raise DeviceError(proc.stderr.strip() or "lsblk failed")
    try:
        document = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise DeviceError(f"invalid lsblk output: {exc}") from exc
    devices = document.get("blockdevices")
    if not isinstance(devices, list):
        raise DeviceError("lsblk returned no block-device list")
    return devices


def flatten(nodes: list[dict[str, Any]], parent: str | None = None):
    for node in nodes:
        item = dict(node)
        item["_parent"] = parent or node.get("pkname")
        yield item
        yield from flatten(node.get("children") or [], node.get("kname") or node.get("name"))


def resolve_device(value: str, devices: list[dict[str, Any]]) -> dict[str, Any]:
    requested = Path(value)
    try:
        resolved = str(requested.resolve(strict=True))
    except OSError as exc:
        raise DeviceError(f"device path does not exist: {value}") from exc
    matches = [
        d for d in flatten(devices)
        if d.get("path") == resolved or d.get("kname") == requested.name
    ]
    if len(matches) != 1:
        raise DeviceError(f"could not uniquely identify block device: {value}")
    return matches[0]


def physical_root(device: dict[str, Any], devices: list[dict[str, Any]]) -> dict[str, Any]:
    all_devices = list(flatten(devices))
    current = device
    visited: set[str] = set()
    while current.get("_parent") or current.get("pkname"):
        parent_name = str(current.get("_parent") or current.get("pkname"))
        if parent_name in visited:
            raise DeviceError("cyclic block-device parent relationship")
        visited.add(parent_name)
        parents = [
            d for d in all_devices
            if d.get("kname") == parent_name or d.get("name") == parent_name
        ]
        if len(parents) != 1:
            raise DeviceError(
                f"cannot prove physical parent for {current.get('path') or current.get('name')}"
            )
        current = parents[0]

    # Fail closed for mapper/partition/loop/unknown roots: do not infer that
    # two different device nodes imply two different physical devices.
    if current.get("type") not in {"disk", "mpath"}:
        raise DeviceError(
            f"cannot resolve {device.get('path') or device.get('name')} "
            "to a supported physical disk"
        )
    if not current.get("maj:min"):
        raise DeviceError("physical disk has no major:minor identity")
    return current


def stable_identity(device: dict[str, Any]) -> tuple[str, str] | None:
    for key in ("wwn", "serial"):
        value = device.get(key)
        if value and str(value).strip():
            return key, str(value).strip()
    return None


def validate_pair(
    source_path: str, destination_path: str, devices: list[dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any]]:
    source = resolve_device(source_path, devices)
    destination = resolve_device(destination_path, devices)
    source_root = physical_root(source, devices)
    destination_root = physical_root(destination, devices)

    if source_root.get("maj:min") == destination_root.get("maj:min"):
        raise DeviceError("REFUSED: source and destination are on the same physical block device")
    source_id = stable_identity(source_root)
    destination_id = stable_identity(destination_root)
    if source_id and destination_id and source_id == destination_id:
        raise DeviceError("REFUSED: source and destination have the same stable hardware identity")
    if str(destination_root.get("ro", "0")).lower() in {"1", "true", "yes"}:
        raise DeviceError("destination device is read-only")
    return source, destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="techBrute read-only storage preflight")
    sub = parser.add_subparsers(dest="command", required=True)
    listing = sub.add_parser("list", help="list detected block devices")
    listing.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    check = sub.add_parser(
        "check-destination",
        help="verify source and destination resolve to different physical devices",
    )
    check.add_argument("source", help="source block device or partition, e.g. /dev/sda2")
    check.add_argument("destination", help="destination block device or partition, e.g. /dev/sdb1")
    args = parser.parse_args(argv)

    try:
        devices = load_block_devices()
        if args.command == "list":
            flattened = list(flatten(devices))
            if args.json:
                print(json.dumps(flattened, indent=2))
            else:
                for device in flattened:
                    print(
                        f"{device.get('path') or device.get('name')}: "
                        f"{device.get('type')} {device.get('size')} bytes "
                        f"model={device.get('model') or 'unknown'} "
                        f"transport={device.get('tran') or 'unknown'} "
                        f"read_only={device.get('ro', 'unknown')} "
                        f"removable={device.get('rm', 'unknown')} "
                        f"mounts={device.get('mountpoints') or []}"
                    )
            return 0
        source, destination = validate_pair(args.source, args.destination, devices)
        print("PASS: source and destination resolve to different physical devices.")
        print(f"Source: {source.get('path')} ({source.get('size')} bytes)")
        print(f"Destination: {destination.get('path')} ({destination.get('size')} bytes)")
        print("No data was written. Destination health and free space are not certified.")
        return 0
    except (DeviceError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"techBrute: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
