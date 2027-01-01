# techBrute /ptemp preservation prototype

## Implemented

The native C++ `techbrute-ptemp-plan` calculates a preparation trigger from measured durations. It budgets setup, copy, verification, 15 attempts, handoff, a fixed 30-second preparation margin, and a 15-second handoff lead before estimated erasure.

`required_seconds = setup + copy + verify + (15 * attempt_seconds) + handoff + 30 + 15`

`trigger_percent = erase_at_percent - (required_seconds / seconds_per_percent)`

Durations must be conservative measurements from representative runs. Recalculate when measured durations or sanitize rate change. A negative trigger means the estimated window is insufficient.

## Not implemented; safety blockers

The planner does not create `/ptemp`, write to the target, migrate processes/services, transfer sanitize ownership, or claim successful handoff. `lsblk` observes device topology and availability, not completed LBAs. A percentage-derived offset or successful write/read-back cannot prove that a controller will not revisit a range.

Linux cannot migrate the running kernel or PID 1 by copying files. A live root transition requires a separately bootstrapped initramfs/pivot-root design and explicit service handoffs. Controller-native ATA/NVMe/SCSI sanitize does not generally expose a host-verifiable, monotonic completed-LBA frontier. Same-device writes and migration therefore remain disabled until a device protocol proves the range safe and an independent runtime handoff is implemented and tested. Use a separate physical device or verified RAM-backed runtime otherwise.
