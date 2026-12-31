#!/usr/bin/env python3
"""techBrute safety preflight prototype.

This first milestone only inventories block devices and validates source /
destination separation. It deliberately performs no recovery reads or writes.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class DeviceError(RuntimeError):
    pass


def load_block_devices() -> list[dict[str, Any]]:
    if shutil.which("lsblk") is None:
        raise DeviceError("lsblk is required (util-linux)")
    proc = subprocess.run(
        ["lsblk", "--json", "--bytes", "--output",
         "NAME,KNAME,PATH,TYPE,PKNAME,MAJ:MIN,SERIAL,WWN,TRAN,SIZE,FSTYPE,MOUNTPOINTS,RO"],
        check=False, capture_output=True, text=True, timeout=10,
    )
    if proc.returncode:
        raise DeviceError(proc.stderr.strip() or "lsblk failed")
    try:
        return json.loads(proc.stdout).get("blockdevices", [])
    except json.JSONDecodeError as exc:
        raise DeviceError(f"invalid lsblk output: {exc}") from exc


def flatten(nodes: list[dict[str, Any]], parent: str | None = None):
    for node in nodes:
        item = dict(node)
        item["_parent"] = parent
        yield item
        yield from flatten(node.get("children") or [], node.get("kname") or node.get("name"))


def resolve_device(value: str, devices: list[dict[str, Any]]) -> dict[str, Any]:
    requested = Path(value)
    if not requested.exists():
        raise DeviceError(f"device does not exist: {value}")
    resolved = str(requested.resolve())
    matches = [d for d in flatten(devices) if d.get("path") == resolved or d.get("kname") == requested.name]
    if len(matches) != 1:
        raise DeviceError(f"could not uniquely identify block device: {value}")
    return matches[0]


def physical_root(device: dict[str, Any], devices: list[dict[str, Any]]) -> dict[str, Any]:
    all_devices = list(flatten(devices))
    current = device
    visited: set[str] = set()
    while current.get("_parent"):
        parent_name = current["_parent"]
        if parent_name in visited:
            raise DeviceError("cyclic block-device parent relationship")
        visited.add(parent_name)
        parents = [d for d in all_devices if d.get("kname") == parent_name or d.get("name") == parent_name]
        if len(parents) != 1:
            break
        current = parents[0]
    return current


def stable_identity(device: dict[str, Any]) -> tuple[str, str] | None:
    for key in ("wwn", "serial"):
        value = device.get(key)
        if value and str(value).strip():
            return key, str(value).strip()
    return None


def validate_pair(source_path: str, destination_path: str, devices: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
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
    if destination_root.get("type") not in {"disk", "mpath", "crypt"}:
        raise DeviceError("destination does not resolve to an independent physical storage device")
    if str(destination_root.get("ro", "0")) in {"1", "true", "True"}:
        raise DeviceError("destination device is read-only")
    return source, destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="techBrute safety preflight prototype")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list detected block devices")
    check = sub.add_parser("check-destination", help="verify source and destination are physically separate")
    check.add_argument("source", help="source block device or partition, e.g. /dev/sda2")
    check.add_argument("destination", help="destination block device or partition, e.g. /dev/sdb1")
    args = parser.parse_args(argv)

    try:
        devices = load_block_devices()
        if args.command == "list":
            print(json.dumps(list(flatten(devices)), indent=2))
            return 0
        source, destination = validate_pair(args.source, args.destination, devices)
        print("PASS: source and destination resolve to different physical devices.")
        print(f"Source: {source.get('path')} ({source.get('size')} bytes)")
        print(f"Destination: {destination.get('path')} ({destination.get('size')} bytes)")
        print("NOTE: this is only a device-separation check; it does not certify destination health.")
        return 0
    except (DeviceError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"techBrute: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
