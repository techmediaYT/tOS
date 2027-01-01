# Recovery implementation status

**Last audited:** 2027-01-01  
**Repository:** techmediaYT/tOS  
**Status:** Prototype only — not recovery-ready.

This file separates code that exists in the repository from the target architecture. A documented design or a passing unit test is not evidence that a bootable recovery system exists.

## Implemented in the repository

- techDESV uses overflow-safe 512-byte-sector capacity calculations, validates partition and candidate-range alignment against the device logical sector size, and refuses malformed/out-of-bounds layouts. Partition-map findings remain diagnostic only and never authorize writes.

- `tools/toserkscan/`: native C++17 / Qt 6 Core scanner, built as the `toserkscan` executable.
- `--scan-disks` enumerates block devices/partitions with lsblk, inspects existing mounts, and temporarily mounts allowlisted filesystem types read-only to discover GNU/Linux roots. ext2/3/4 use `noload`, XFS uses `norecovery`, and Btrfs uses `nologreplay`; cleanup attempts to unmount every temporary mount.
- Distribution discovery reads `/etc/os-release` or `/usr/lib/os-release` without executing target files. It separately recognizes tOS and detects tDE from the baked-image marker or installed `techcompositor.desktop` session files.
- Reinstall eligibility is reported as available only for tOS. Other GNU/Linux distributions explicitly report reinstall unavailable; discovery does not authorize or execute reinstall.
- The assessor checks the tOS release marker, a detached signature over the integrity manifest, manifest format, and SHA-256 hashes for files explicitly listed in that signed manifest.
- Critical listed-file failures produce a critical assessment; non-critical listed-file failures produce degraded.
- Format 2 requires explicit `critical_paths`: each declared essential system file must be present in the signed manifest and marked critical. Missing entries or attempts to downgrade them are critical failures.
- Format 2 checks a closed-world inventory: unlisted files, symlinks, special files, unreadable subtrees, missing inventory roots, and missing declared mutable files are critical failures.
- JSON output is available for automation. The native CLI supports `--scan-disks` and `--identify-root`.
- Assessment results now include a non-authorizing startup recommendation: healthy → Manual Maintenance; degraded → Manual Maintenance with warning; critical → Emergency Recovery diagnostics-only. No recovery writes are exposed by this decision layer.
- The native scanner rejects symlinked candidate manifest and payload paths and validates manifest relative paths. Listed payload files, the signed manifest, and its detached signature are now opened component-by-component relative to the candidate root with `openat()` / `O_NOFOLLOW` and checked with `fstat()`. Manifest, signature, and public-key bytes are bounded, snapshotted into a private temporary directory, and the same manifest snapshot is both signature-verified and parsed. The format-2 closed-world inventory walk now uses `fdopendir()`, `fstatat(AT_SYMLINK_NOFOLLOW)`, and `openat(O_NOFOLLOW)` for directory and file entries, rejecting symlinked directories and special objects. Hash verification and inventory traversal are still separate passes, so the scanner does not obtain one atomic filesystem snapshot; concurrent mutation between passes remains a residual TOCTOU risk.
- `tools/toserkscan-manifest`: Bash release helper that generates a format-2 closed-world inventory, verifies the supplied public/private key pair matches, enforces private-key file permissions, rejects symlinks/special files and missing critical files, and creates a detached OpenSSL signature. It never copies the private key.
- Native shell integration tests cover distro identification, tDE markers, reinstall eligibility, and signed-manifest assessment.
- GitHub Actions configures and compiles the C++ scanner, runs native identification tests, checks CLI help, and runs the signed-manifest integration test.
- Native C++ scanner build and the signed-manifest regression suite passed GitHub Actions run #584 for commit `18c98a0`. The suite covers signed critical-payload symlinks, manifest and detached-signature symlinks, an external trust-key symlink, an unlisted symlinked inventory directory, unsupported signed manifest versions, and empty signed relative paths. The scanner build and all scanner test steps passed.

- GitHub Actions verification on commit `4a2e5aa`: techBrute port-broker security run #122 passed, and electrical power fault matrix run #135 passed. These runs built techBrute, techPowerDetector, and techPortBroker and exercised the planner/DESV contracts, sanitize executor-loss contract, fake-root cancellation and authorization tests (including the unconditional system-drive `--multi-pass` prohibition), tPD termination/OOM paths, USB discovery, broker sensor checks, and fault-latching tests. They do not replace physical-device validation.
- Whole-drive and partition targets now use the same user-facing `SANITIZE` operation name. `--multi-pass` repeats the selected backend twice: controller-native sanitize for whole drives, or the same `BLKSECDISCARD` ioctl for partition ranges. A failed first pass prevents the second. The option remains unconditionally forbidden for any target on the main/system drive.
- Sanitize executor subprocesses now have bounded waits: ordinary utility invocations are limited to 60 seconds, while the synchronous SCSI SANITIZE `--wait` path is allowed up to 24 hours. Timed-out process groups are terminated; a sanitize-start utility failure is reported as `DRIVE COMMUNICATION LOST` / completion `UNKNOWN`, because the controller may have accepted the request before the utility became unavailable. The sanitize contract test is now included in the techBrute CI workflow; the electrical power fault matrix run #135 passed with this contract assertion.
- `techbrute-ptemp-copy`: native C++ staging helper, built and installed with techBrute. It checks physical-disk ancestry before creating the destination, rechecks after creation, refuses same-disk or source-nested destinations, skips other mounted filesystems, and verifies copied regular-file bytes, directory presence, and symlink targets. It is not metadata-complete (ownership, ACLs, xattrs, capabilities, hard links, and sparse extents are not preserved), does not create a bootable recovery root, and does not transfer a running kernel or sanitize ownership. It is currently a standalone staging utility, not part of the automatic system-drive recovery path.
- `tools/techbrute-ptemp-plan`: native C++ timing-only planner for copying the complete internal tRE filesystem tree to `/ptemp`. It accounts for setup, tRE copy, verification, 15 attempts, handoff duration, a fixed 30-second preparation margin, and a 15-second pre-erasure handoff lead. External tOSERK (ERK) requires no copy because it already runs from independent external media. The planner itself performs no copy, disk writes, or process/service migration.

## Not implemented or not verified

- Actual metadata-complete tRE filesystem-tree copy into `/ptemp`, controller-verified completed-LBA tracking, safe same-device writes, recovery initramfs/root handoff, sanitize-operation ownership transfer, and delayed `/ptemp` partition sanitization after the second RE/ERK shuts down. External ERK copy is intentionally not required.
- A bootable tRE partition, independent kernel/initramfs, boot entry, automatic escalation, or recovery compositor.
- Installer support for creating, sizing, mounting, protecting, or rebuilding /techRecovery.
- A tRDE desktop session or recovery-specific techConsole / techconfig -g integration.
- A bootable tOSERK Live image, image signing/release pipeline, boot-chain verification, or independently embedded release trust root.
- Opening encrypted LUKS containers, scanning swap, unsupported filesystem types, and exhaustive Btrfs subvolume/snapshot discovery. Whole-disk scanning is limited to the filesystem allowlist and block devices exposed by lsblk.
- A production release pipeline that invokes and reviews the manifest generator, reproducible build provenance, key rotation/revocation process, or production trust-root provisioning for tOS. The scanner's default public-key path is only a convention until packaging supplies and protects the key.
- A production release manifest generator and reviewed, complete inventory of every protected OS tree. Format 2 supports closed-world checks, but no production manifest currently proves that all crucial tOS system files are covered.
- The /base encrypted rebuild vault, transactional techUpdateHelper writer, rollback generations, or tRE read-only consumer.
- Persistent network lockdown, compromise-state persistence, data-preserving repair orchestration, boot repair, or reinstall workflow.
- Automated end-to-end recovery tests on disposable virtual disks and real hardware validation.

## Safety and trust limitations

- The scanner does not repair, write, erase, or certify an installation. `--scan-disks` creates temporary read-only mount entries and attempts to remove them after inspection; a cleanup failure is surfaced as a critical warning.
- The manifest generator is a release-time helper only. No official tOS release manifest or production release-signing pipeline has been created yet.
- It must run from a separately trusted tOSERK environment with a public key provisioned independently of the candidate installation. A key stored only inside the candidate root is not a trust anchor.
- A healthy result means only that the checks defined by the supplied signed manifest passed. It is not proof that the OS is malware-free or vulnerability-free.
- Listed payload hashing uses descriptor-relative `openat()` / `O_NOFOLLOW` traversal and a stable file descriptor. The manifest and detached-signature inputs are now read through no-follow descriptors and snapshotted before OpenSSL verification; the parsed manifest is the same snapshot that was verified. The format-2 inventory walk is descriptor-relative and rejects symlinks/special objects, but the hash and inventory passes are not one atomic filesystem snapshot. Concurrent mutation between passes remains a residual TOCTOU risk.
- Format 1 manifests are always degraded. Format 2 can detect modifications to every listed critical system file and unexpected files within declared inventory roots, but only if the trusted release process supplies a complete and correct signed inventory. Do not use the current prototype as authorization for destructive repair, automatic boot, or network unlock.
- If signature verification is unavailable, the manifest or key is missing, or a critical check fails, the candidate must remain untrusted. No override should turn that result into trusted status.

## Next implementation stages

1. Provision the tOS release trust root and integrate the new manifest generator into a reviewed, reproducible release pipeline.
2. Build a tOSERK Live image with independent boot verification, safe installation discovery, read-only assessment, and Manual Maintenance / Emergency Recovery modes.
4. Implement installer-managed /techRecovery creation and verification, then a minimal independently bootable tRE.
5. Implement the /base vault and narrowly scoped transactional update authority.
6. Add failure-injection tests for corrupt root, corrupt tRE, missing vault, interrupted update, bad signatures, missing files, unexpected files, and recovery-media failure.
6. Only after those stages pass should the project claim end-to-end recovery readiness.

## Repository boundary

The current repository tree contains recovery tools, tests, workflows, and architecture documents, but no tOS root-filesystem definition, installer, kernel/initramfs build, bootloader integration, or Live-image build configuration. Consequently, this repository cannot yet produce or validate a bootable tRE or tOSERK image. Adding a nominal image target without the missing OS build inputs would create an artifact that looks complete but cannot boot; that has deliberately not been done.

The remaining architecture work requires those foundational tOS build and installer components, plus a separately provisioned release trust root. The scanner and techBrute are useful components, not substitutes for that foundation.

## techBoot and platform foundation

- `docs/TECHBOOT_DESIGN.md` records the supplied techBoot menu sketch and the intended UEFI-first, Plymouth, and techInstaller integration boundaries. This is a design baseline only: the repository still has no EFI boot manager, tOS base/rootfs definition, kernel/initramfs build, Plymouth package, or techInstaller implementation.

## Current conclusion

The repository contains a useful read-only tOSERK scanner prototype and architecture documentation. It does not yet contain the bootable recovery architecture described in docs/RECOVERY_ARCHITECTURE.md. Do not describe tOS as recovery-ready.
