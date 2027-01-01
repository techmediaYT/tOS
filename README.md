# techOperatingSystem (tOS)

This repository contains the tOS project entry point and recovery tooling.

## Current implementation

- [native C++ tOSERK scanner](tools/toserkscan/) — read-only block-device discovery of supported GNU/Linux filesystems (`--scan-disks`), distro and tDE detection, and signed tOS integrity assessment. Temporary mounts use filesystem-specific read-only/no-replay options and are unmounted after inspection. It does not repair or reinstall anything.
- [Recovery implementation status](docs/RECOVERY_IMPLEMENTATION_STATUS.md) — audited implemented, missing, and unverified recovery components.
- [techBoot design baseline](docs/TECHBOOT_DESIGN.md) — implemented Qt boot-menu prototype, OS-specific marks, UEFI entry selection, and remaining pre-OS/Plymouth/techInstaller integration.
- [tOSERK manifest format 2](docs/TOserk_MANIFEST_V2.md) — closed-world signed inventory rules and transition behavior.
- [Signed manifest generator](tools/toserkscan-manifest) — Bash release tool that creates and signs format-2 inventories without copying the private key.
- [techBrute native C++ utility](tools/techbrute/) — block-device inventory, SMART diagnostics, resumable raw imaging, partition/filesystem inspection, structure-aware filesystem recovery, signature-based carving, and an initial Qt 6 graphical workspace. No Python runtime is used by techBrute.

## Full setup (Debian / Ubuntu)

Run this from the repository root on a supported Debian/Ubuntu system. The commands install build and recovery dependencies, build and install techBrute, and optionally configure the Qt GUI and electrical-monitoring services. The tPD configuration section is optional and must only be enabled after replacing the example sensor paths and thresholds with values calibrated for the actual hardware.

```bash
# 1. Install required build and recovery dependencies
sudo apt update
sudo apt install -y \
  git build-essential cmake pkg-config \
  libpam0g-dev coreutils util-linux smartmontools \
  gddrescue testdisk sleuthkit hdparm sg3-utils

# 2. Optional: NVMe controller-native sanitize support
sudo apt install -y nvme-cli

# 3. Optional: signed tOS release-manifest generation (release engineering only)
sudo apt install -y jq
# Native tOSERK scanner build dependency
sudo apt install -y cmake g++ qt6-base-dev
# The private signing key must be stored outside the repository and target root.
# See docs/TOserk_MANIFEST_V2.md before generating any release manifest.

# 4. Optional: Qt 6 graphical workspace and Wayland/techBlur integration
sudo apt install -y \
  qt6-base-dev qt6-wayland-dev qt6-wayland-private-dev \
  qt6-base-private-dev

# 5. Configure, build, and install techBrute
cmake -S tools/techbrute -B build/techbrute \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build/techbrute --parallel
sudo cmake --install build/techbrute

# 6. Optional: configure techPowerDetector and techPortBroker
# Only do this when the board exposes calibrated per-port sensors.
sudo install -Dm644 \
  /usr/local/etc/techpowerdetector.conf.example \
  /etc/techpowerdetector.conf
sudoedit /etc/techpowerdetector.conf
# Replace every example sysfs path and threshold with hardware-verified values.
# Do not enable the services with the example configuration unchanged.
sudo systemd-sysusers /usr/local/lib/sysusers.d/techpowerdetector.sysusers
sudo systemctl daemon-reload
sudo systemctl enable --now techportbroker.service
sudo systemctl enable --now techpowerdetector.service

# 7. Verify the installation
techBrute --help
techpowerdetector-discover --json

# 8. Optional: launch the Qt graphical workspace
sudo techBrute -g
```

## tOSERK disk discovery

The scanner is a compiled **C++17 / Qt 6 Core** executable. Build and install it from trusted tOSERK media or the source tree:

\`\`\`bash
cmake -S tools/toserkscan -B build/toserkscan -DCMAKE_BUILD_TYPE=Release
cmake --build build/toserkscan --parallel
sudo cmake --install build/toserkscan

# Human-readable inventory
sudo toserkscan --scan-disks

# Machine-readable inventory for the tOSERK UI
sudo toserkscan --scan-disks --json

# Identify a specific already-mounted root (diagnostic/testing)
toserkscan --identify-root /mnt/candidate --json
\`\`\`

The scanner enumerates block devices and partitions with \`lsblk\`, inspects already-mounted filesystems, and temporarily mounts supported unmounted filesystems read-only to find GNU/Linux roots, tOS, and tDE. It recognizes tDE using the official baked-image marker and installed \`techcompositor.desktop\` session entries. A lone \`techconfig\` binary is not enough to claim tDE is installed. It identifies other GNU/Linux distributions through \`/etc/os-release\` or \`/usr/lib/os-release\`.

**Reinstall is marked available only for tOS; every other distribution explicitly reports “Reinstall unavailable”.** Detection does not authorize or start a reinstall.

Disk scanning requires root and util-linux (\`lsblk\`, \`mount\`, \`umount\`, \`findmnt\`). Supported filesystems are ext2/3/4, XFS, Btrfs, FAT/VFAT, exFAT, and NTFS. Encrypted LUKS containers are not unlocked, swap and unknown filesystems are skipped, and unsupported or unreadable volumes are reported as warnings. Filesystem-specific options disable journal replay/recovery where supported. The scanner verifies the temporary mount is read-only before reading it and attempts to unmount it after inspection.

The scanner is built with Qt 6 Core. Runtime dependencies include Qt 6 Core, OpenSSL CLI for signature verification, and util-linux. No Python runtime is required by the scanner.

## Commands

```bash
# Device inventory and health
techBrute inventory
techBrute health /dev/sdX
techBrute device-state /dev/sdX [expected-VID:PID]

# Whole-drive sanitize: preview first; --execute is destructive
sudo techBrute sanitize /dev/sdX --method auto --dry-run
sudo techBrute sanitize /dev/sdX --method auto --execute

# Partition secure-discard: preview first; --execute is destructive
sudo techBrute sanitize /dev/sdX1 --method secure-discard --dry-run
sudo techBrute sanitize /dev/sdX1 --method secure-discard --execute

# Port broker status (physical actions remain hardware/backend dependent)
sudo techBrute port-request 1-2 STATUS

# Image a failing source disk to a different physical disk
sudo techBrute rescue-image /dev/sdX /path/on/a/different-drive/disk.img
techBrute inspect-image /path/disk.img
sudo techBrute filesystem-info /path/disk.img
sudo techBrute filesystem-info /path/disk.img PARTITION_START_SECTOR

# Recover files into an empty destination on a different physical disk
sudo techBrute structure-rescue /path/disk.img /mnt/healthy-empty-drive/recovered deleted PARTITION_START_SECTOR
sudo techBrute deep-rescue /path/disk.img /mnt/healthy-empty-drive/carved
```




### Electrical fault monitoring — techPowerDetector

Electrical measurements are handled by the unprivileged **techPowerDetector** daemon, built and installed alongside techBrute. Privileged port-control requests are routed through the separate root-owned **techPortBroker** service. It reads administrator-configured outgoing-voltage/current and incoming-voltage/current sensor attributes from Linux sysfs, checks them against hardware-specific thresholds, optionally consumes a hardware short-circuit flag, and forwards port-scoped JSON events to `/run/techbrute/techpowerdetector.sock`. It never invents measurements, writes to sensor sysfs, or directly resets/power-cycles a USB port. techBrute can request STATUS, DISABLE_PORT, ENABLE_PORT, RESET_PORT or REENUMERATE through `techbrute port-request`; peer credentials and an operation allowlist separate tPD telemetry from privileged techBrute requests. If the board does not expose calibrated per-port sensors, electrical protection is unavailable and must not be represented as active.

After installing, copy `/usr/local/etc/techpowerdetector.conf.example` to `/etc/techpowerdetector.conf`, replace the example paths and thresholds with values verified for the actual controller/sensors, then enable `techpowerdetector.service`. The daemon refuses incomplete or non-sysfs configurations and latches sensor/electrical faults until an operator inspects the hardware and restarts it. It emits MONITOR_READY and TELEMETRY_OK only while all configured measurements remain within the configured envelope. Physical-device imaging requires both a port-matched MONITOR_READY/TELEMETRY_OK stream and an independent `STATUS SAFE` authorization from techPortBroker. techPortBroker includes a generic Linux USB hub-class backend using usbfs control requests. It discovers the parent hub and downstream port from sysfs, reads the hub descriptor, and only attempts port power switching when the hub explicitly advertises individual per-port switching (not ganged or unsupported switching). The broker independently reads the root-owned per-port sensor configuration and sensor sysfs values before authorizing `STATUS SAFE` or energizing/resetting a port. `DISABLE_PORT` remains available as a containment action when an individually switchable hub is present, including during an overcurrent fault. Unsupported hubs, missing per-port sensor mappings, unreadable sensors, and unverified operations fail closed. USB 3.x warm reset is not implemented; re-enumeration uses a verified per-port power cycle where supported. This prevents a compromised tPD process from authorizing recovery merely by lying about its telemetry. Faults stop ddrescue and preserve the image/mapfile/session.

The broker currently denies every physical port operation because no board-specific validated power-switch backend is installed. It latches faults and blocks enable/reset/re-enumeration requests while unsafe. A compromised tPD cannot issue privileged requests or clear latched faults. The broker must own any future hardware-control backend. The receiver contract, units, event names, and hardware configuration requirements are documented in [TECHPOWERDETECTOR_PROTOCOL.md](tools/techbrute/TECHPOWERDETECTOR_PROTOCOL.md). Actual sensor availability, calibration, thresholds, and physical port-control behavior remain board-specific and require hardware validation; the software cannot detect a short circuit unless the hardware exposes a corresponding signal or a validated current limit trips.

### Universal hardware discovery

The `techpowerdetector-discover` utility inventories USB devices/hubs and Linux hwmon channels using standard sysfs interfaces. It is read-only and requires no board-specific driver. It reports whether USB authorization and runtime-PM policy attributes exist, but explicitly does **not** misrepresent either as electrical port power switching. Sensor channels are not automatically mapped to USB ports without documented evidence. Run `techpowerdetector-discover --json` for machine-readable capability data. The broker-side USB hub adapter is installed, but actual switching remains conditional on the connected hub advertising individual port power control and on independently validated per-port sensors.

### Live device-failure monitoring

The real Linux CLI reads USB VID:PID from the device sysfs ancestry and records it alongside serial, WWN, model, vendor, capacity, and kernel identity in the image source record. A resume is refused if a previously recorded USB VID:PID changes or can no longer be verified. `device-state` performs a bounded, read-only capacity request and reports a missing block node, a still-enumerated USB device without storage, a non-responsive block device, or a responding device. During active ddrescue imaging, techBrute watches for block-node disappearance and periodically performs a bounded read-only block-capacity request; on failure it terminates the ddrescue process group and retains the image, mapfile, and identity record. These checks use the real host sysfs/block interfaces; test-only virtual-device identity injection is confined to CI.

This does not prove a physical electrical fault or guarantee detection of every controller failure. `DEVICE MAY HAVE FAILED` is an operational warning, not a hardware diagnosis. During imaging, or whenever sanitize completion is unknown, techBrute does not automatically power-cycle or reset the target. For whole-drive sanitize only, a USB port power-off request is made through techPortBroker after controller completion is verified; unsupported/unverified hardware falls back to OS safe removal. Internal SATA/NVMe/SAS/SCSI targets receive a shutdown-and-physical-access warning after verified completion.

### Recovery layers

1. **Acquire first:** rescue-image uses GNU ddrescue and a persistent .map file. Re-run the same command after interruption to resume. The first pass is low-stress; retries require separate confirmation.
2. **Inspect without mounting:** inspect-image and filesystem-info read partition and filesystem metadata from the image. filesystem-info reports partition start sectors; pass the selected sector offset to inspect a filesystem.
3. **Structure-aware recovery:** structure-rescue uses The Sleuth Kit (tsk_recover) to restore files and directory paths when filesystem metadata remains readable. Modes are deleted (unallocated entries), allocated (currently allocated entries), and all. For partitioned disk images, supply the partition's start sector shown by filesystem-info. Original names and paths are retained where metadata allows; damaged metadata, fragmented files, encryption, unsupported filesystems, and overwritten sectors limit recovery.
4. **Deep carving:** deep-rescue uses PhotoRec when filesystem structures are too damaged. It finds file signatures but generally cannot restore original paths or filenames.

### Safety boundaries

The source disk is never a recovery destination. The raw image and recovered files may share the recovery disk; both must remain on a different physical disk from the original source device. The image's `.techbrute-source` identity record is required to verify that boundary during extraction. Recovery destinations must be empty and existing output files are not overwritten. The utility checks destination SMART health where available and refuses a destination that reports a failing SMART status. Unknown SMART health is warned about, not treated as healthy. Recovery actions require explicit typed confirmation.

Do not run filesystem repair tools against the original failing device. This tool does not rewrite partition tables or repair filesystems. Preserve the raw image and ddrescue mapfile before attempting additional recovery passes. A successful extraction command does not guarantee every recovered file is complete or usable.

## techBoot prototype

A first native Qt 6 techBoot selector is in `tools/techboot/`. It displays detected UEFI entries with OS-specific marks and supports one-time BootNext selection from a running Linux session. See [techBoot design and status](docs/TECHBOOT_DESIGN.md) and [build instructions](tools/README.md#techboot-graphical-uefi-menu-prototype). It is not yet a pre-OS EFI boot manager.

## Architecture

- [Recovery and Trust Architecture](docs/RECOVERY_ARCHITECTURE.md) — design baseline for tUH, the encrypted /base rebuild vault, tRE/tRDE, techBrute, tOSERK, network lockdown, and staged implementation.
- [Recovery implementation status](docs/RECOVERY_IMPLEMENTATION_STATUS.md) — current audit; the bootable recovery architecture is not yet implemented.

**tOSERK is a recovery-focused configuration of tOS Live, not a separate OS distribution.** It reuses the tOS Live base and tDE desktop with recovery-specific packages, services, policies, and startup assessment.

## CI

GitHub Actions builds the techBrute CLI and Qt 6 GUI with CMake, checks the CLI help surface, and verifies that the Sleuth Kit recovery tool is available. The existing tOSERK scanner tests remain separate.

## Implementation status

techBrute now has a native recovery pipeline covering raw acquisition, filesystem metadata inspection, structure-aware extraction, and signature carving. The graphical workspace applies 70% window opacity and rounded corners. On Wayland builds with Qt Wayland client/private development files, it requests compositor-owned techBlur for the rounded window surface; if the compositor does not advertise techBlur, no fake blur is substituted. The workspace currently covers device inventory, diagnostics, and the initial disk-imaging workflow; advanced recovery browsing, full GUI event monitoring, and the independent tRE recovery compositor remain future implementation work. It is not a full forensic suite: no custom filesystem reconstruction engine, guaranteed recovery of overwritten data, filesystem repair, partition-table rewriting, hardware-level firmware recovery, or end-to-end bootable tRE/tOSERK image is delivered. Production signing keys, encrypted /base, and the tUH service are separate tOS architecture work.

For more information, visit https://t-os.onepage.me.
