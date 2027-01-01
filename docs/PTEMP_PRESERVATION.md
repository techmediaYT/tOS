# techBrute /ptemp preservation prototype

## Scope implemented

The native `techbrute-ptemp-plan` utility calculates a preparation trigger from measured durations and an externally established sanitize rate. It includes:

- setup, copy, verification, and handoff durations;
- a fixed budget for 15 attempts;
- a fixed 30-second preparation margin before the calculated start point; and
- a 15-second handoff lead before the estimated erase time of the original runtime.

The formula is:

`required_seconds = setup + copy + verify + (15 * attempt_seconds) + handoff + 30 + 15`

`trigger_percent = erase_at_percent - (required_seconds / seconds_per_percent)`

The supplied durations should be conservative measurements from representative runs, not optimistic guesses. Recalculate when measurements or the observed sanitize rate change. The planner refuses a negative trigger window.

## Explicit non-capabilities

This is a timing planner only. It does not create `/ptemp`, write to a target disk, move processes, migrate systemd services, transfer sanitize ownership, or claim a successful handoff. It does not infer a completed-LBA map from percentage progress. `lsblk` can observe block-device topology and availability; it cannot report which LBAs a controller has completed sanitizing.

Linux cannot migrate PID 1, the running kernel, or arbitrary processes to a new root by copying their files. A live root transition needs a separately bootstrapped initramfs/pivot-root design and explicit service-by-service handoff. Controller-native ATA/NVMe/SCSI sanitize does not generally promise a monotonic, host-visible completed-LBA frontier, and previously processed ranges are not thereby guaranteed safe for new writes. Therefore same-device placement and runtime migration remain disabled until a device protocol proves the candidate range is writable and will not be revisited, and a tested recovery initramfs can own the operation.

The planner must never be treated as authorization to write into a drive being sanitized. If no independently verified safe location exists, use a separate physical device or a verified RAM-backed recovery runtime. The original sanitize executor's communication-loss rules remain unchanged.
