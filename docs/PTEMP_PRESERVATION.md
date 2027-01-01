# techBrute /ptemp preservation prototype

## Intended scope

`/ptemp` is the internal tRE survival path. When techBrute is running from the internal recovery environment (tRE), it prepares a complete copy of the tRE filesystem tree at `/ptemp`, verifies that copy, and hands the active recovery operation to the temporary runtime. This is a filesystem copy and controlled runtime handoff, not a general migration of arbitrary processes from the installed OS.

External tOSERK (ERK) is already independent recovery media. When running from ERK, no ERK copy to `/ptemp` is required; ERK continues running from its external device.

## Timing system

The native C++ `techbrute-ptemp-plan` calculates the preparation trigger from measured durations. It retains the existing timing budget:

`required_seconds = setup + copy_tRE + verify + (15 * attempt_seconds) + handoff + 30 + 15`

`trigger_percent = erase_at_percent - (required_seconds / seconds_per_percent)`

- `setup`: prepare the destination and copy environment.
- `copy_tRE`: measured time to copy the complete internal tRE filesystem tree.
- `verify`: verify the copied tree and its required runtime files.
- `15 * attempt_seconds`: retry budget for candidate `/ptemp` preparation attempts.
- `handoff`: start the copied recovery runtime and transfer operation ownership.
- `30`: fixed preparation margin.
- `15`: handoff must complete at least 15 seconds before estimated erasure of the original tRE installation.

Durations must be conservative measurements from representative runs. Recalculate when measured durations or sanitize rate change. A negative trigger means the estimated window is insufficient.

## Not implemented; safety blockers

The planner explicitly models a complete internal tRE copy, not a copy of ERK and not a migration of every system process. It remains a timing planner only: it does not create `/ptemp`, copy files, migrate services, transfer sanitize ownership, or claim successful handoff.

`lsblk` observes device topology and availability, not completed LBAs. A percentage-derived offset or successful write/read-back cannot prove that a controller will not revisit a range. Same-device writes remain disabled until a device protocol independently guarantees that a selected already-sanitized range will not be revisited.

A copied tRE filesystem does not include a second running kernel. A real switch requires a separately bootstrapped recovery initramfs/root and an explicit, tested handoff of the recovery supervisor and sanitize-operation ownership. Copying files alone does not migrate the live kernel or PID 1.

When running from external ERK, continue using the external ERK directly. Do not copy ERK to `/ptemp` and do not sanitize the external recovery device as part of the target-drive operation.


## Recovery-tree staging helper status

`techbrute-ptemp-copy` is now built and installed as a separate native C++ helper for staging a filesystem tree onto a different physical disk. It resolves the source and destination physical-disk ancestry before creating the destination, checks again immediately before copying, refuses source-nested paths, and verifies copied regular-file bytes and basic tree shape.

This helper is not automatically invoked by the emergency path and is not a same-disk `/ptemp` solution. It does not preserve all filesystem metadata (ownership, ACLs, extended attributes/capabilities, hard-link topology, or sparse extents), does not create an independently bootable recovery root, and does not transfer the running kernel or sanitize-operation ownership. Its success must not be interpreted as a completed tRE migration.
## techDESV emergency space assessment

techDESV (Device Emergency Space Verification) is embedded in the techBrute executable and activates automatically when techBrute detects that its own executable resides on the system drive selected for sanitization. The `desv-assess` subcommand is diagnostic/test access only. It rapidly reads the `lsblk` whole-disk partition map, calculates unallocated LBA gaps, and compares each gap with the complete-tRE `/ptemp` capacity target. It is read-only and does not wait for space, pause/reset sanitization, repartition, or copy a partial recovery tree.

An `UNALLOCATED_PARTITION_MAP_SPACE` result describes partition-table allocation only. It is not proof of controller sanitize completion. Until a supported controller interface provides a documented, independently verifiable completed-LBA map and no-revisit guarantee, techDESV returns `write_authorized=NO`; Brute must not write into the candidate range. The full copy and recovery-root handoff are still separate, unimplemented stages.
