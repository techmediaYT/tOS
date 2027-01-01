# Recovery tooling

## techBrute (native C++)

techDESV's automatic emergency assessment is read-only. It validates partition bounds and logical-sector alignment using overflow-safe arithmetic. An unallocated partition-map range is not proof that a controller has sanitized those LBAs; techDESV never authorizes writes on that basis.

The native executables are in [techbrute/](techbrute/). They are built with CMake and do not require Python. `techbrute-ptemp-copy` is a separately installed staging helper; it only copies a recovery filesystem tree when source and destination resolve to disjoint physical disks. It never authorizes same-disk `/ptemp` writes and does not perform a boot/runtime handoff. The helper checks physical ancestry before creating the destination and checks again immediately before copying. The current staging copy verifies file bytes and basic tree shape but is not yet a metadata-complete recovery image (ownership, ACLs, xattrs, capabilities, hard-link topology, and sparse extents are not preserved).

### Build dependencies

Debian/Ubuntu:

```sh
sudo apt install build-essential cmake libpam0g-dev coreutils util-linux smartmontools gddrescue testdisk sleuthkit hdparm sg3-utils
# Optional: NVMe controller-native sanitize support
sudo apt install nvme-cli
# Optional: Qt 6 GUI with compositor-owned techBlur on Wayland
sudo apt install qt6-base-dev qt6-wayland-dev qt6-wayland-private-dev qt6-base-private-dev
# Optional: native Wayland techBlur integration and Qt private platform interface
sudo apt install qt6-wayland-dev qt6-base-private-dev
cmake -S tools/techbrute -B build/techbrute -DCMAKE_BUILD_TYPE=Release
cmake --build build/techbrute --parallel
sudo techbrute-ptemp-copy --help
```

### Straightforward workflow

```sh
sudo techBrute
sudo techBrute scan
sudo techBrute scan /dev/sda
sudo techBrute recover
sudo techBrute recover /dev/sda
sudo techBrute -g
```

## techBoot graphical UEFI menu prototype

A first native C++17/Qt 6 Widgets techBoot application is available in `tools/techboot/`. It reads existing UEFI boot entries through `efibootmgr -v`, displays detected entries with OS marks, and shows the entry number and available EFI device-path detail. For distro artwork, techBoot first checks the shared `/usr/share/techBoot/logos/` directory (also `/usr/local/share/techBoot/logos/`) for `<distro-id>` names and common `-logo`, `-logo-icon`, and `-icon` filename variants, then common pixmaps and hicolor icon directories. Supported label-to-ID mappings include Debian, Ubuntu, Fedora, Arch, openSUSE, Linux Mint, Manjaro, Kali, Pop!_OS, elementary, Zorin, NixOS, Gentoo, Alpine, Rocky, AlmaLinux, Oracle Linux, Garuda, MX Linux, Void, Solus, Deepin, Bazzite, Nobara, Mageia and Clear Linux. Other entries can use a filename based on the normalized UEFI label (for example, `Garuda Linux` becomes `garuda-linux.png`). PNG, WebP and JPEG logos are supported. If a logo is not installed on the running system, techBoot can resolve the GPT partition GUID from the UEFI entry, mount that entry's EFI System Partition read-only, inspect matching systemd-boot or GRUB configuration for a unique `root=UUID=`, `root=PARTUUID=` or `root=/dev/...` target, then mount that root filesystem read-only and read its `/etc/os-release` and logo assets. Successfully decoded artwork is re-encoded as PNG and cached under `/var/cache/techBoot/logos/` (including a normalized UEFI-label alias). Mounts use `ro,nosuid,nodev,noexec`; ext filesystems additionally use `noload`, Btrfs uses `nologreplay`, and XFS uses `norecovery` to avoid journal/log replay. techBoot refuses already-mounted root devices and unknown filesystem types, and unmounts each temporary mount after inspection. Symlinked `/etc/os-release` or logo paths escaping the mounted root, oversized files/images, ambiguous GRUB roots, and unsupported or encrypted layouts are rejected. This is best-effort discovery, not a general bootloader parser: entries without a safely identifiable root keep their built-in or neutral fallback. No other OS files are modified. The discovery path uses the host's existing `blkid`, `findmnt`, `mount`, and `umount` utilities and does not add a build dependency. Selecting an entry and pressing **Boot selected** (or double-clicking it) asks for confirmation, sets the one-time UEFI `BootNext` value, and requests a reboot. It does not delete or reorder firmware entries. The **Startup check** action is read-only; **Advanced startup** lists registered recovery-like UEFI entries and provides Startup check and UEFI firmware settings; recovery boot is enabled only when a matching entry is present. **Power** offers only Restart, Shut down, and Cancel. UEFI firmware settings and recovery are intentionally not power actions.

This is a running-system boot selector prototype, not yet a pre-OS EFI boot manager. It requires a UEFI-booted Linux session, Qt 6 Widgets, `efibootmgr`, and permission to change `BootNext` / request system power actions. Build and install:

```sh
sudo apt install build-essential cmake g++ qt6-base-dev efibootmgr
cmake -S tools/techboot -B build/techboot -DCMAKE_BUILD_TYPE=Release
cmake --build build/techboot --parallel
sudo cmake --install build/techboot
sudo techboot
```

Fedora (including Fedora Xfce):

```sh
sudo dnf install -y git cmake gcc-c++ qt6-qtbase-devel efibootmgr
cmake -S tools/techboot -B build/techboot -DCMAKE_BUILD_TYPE=Release
cmake --build build/techboot --parallel
sudo cmake --install build/techboot
sudo techboot
```

For a safe first test, launch the app and use **Startup check** and **Advanced startup** without selecting a boot target. Boot selection writes a one-time `BootNext` variable and restarts the machine; test it only when the chosen UEFI entry is known to be valid. Restart and Shut down are real system power actions. A VM is preferable for initial UI and command-path testing.

## Sanitize whole drives or individual partitions

`sanitize /dev/sdX` uses controller-native NVMe/ATA/SCSI sanitize and erases the entire drive. `sanitize /dev/sdX1` targets only that partition. Its Linux `BLKSECDISCARD` backend refuses devices that reject secure discard and never falls back to ordinary discard or host overwrites. The operation is named `sanitize` for both whole-drive and partition targets; backend terminology appears only as technical detail. Partition-table metadata and neighboring partitions are outside the requested range. Secure-discard semantics depend on device firmware and are not forensic proof of every flash cell.

System-drive or system-partition targets trigger a prominent warning. Bypassing the warning requires the exact phrase `I understand this will permanently erase the system drive` and PAM authentication for the invoking account (plus root when separate). This authorization does not make an active root filesystem safe to erase; the OS may crash or the kernel/device may reject the request. The system-drive `--multi-pass` path is unconditionally forbidden; no override can enable it. Both operation types require typed target identity and final confirmation.

```sh
# Partition-only preview (same SANITIZE operation name)
sudo techBrute sanitize /dev/sdX1 --dry-run
# Destructive partition-only sanitize
sudo techBrute sanitize /dev/sdX1 --execute
# Two partition-range sanitize passes; forbidden on the system drive
sudo techBrute sanitize /dev/sdX1 --multi-pass --execute
# Preview whole-drive controller-native sanitize
sudo techBrute sanitize /dev/sdX --method auto --dry-run
# Destructive whole-drive sanitize
sudo techBrute sanitize /dev/sdX --method auto --execute
# Two full controller-native passes; forbidden on the system drive
sudo techBrute sanitize /dev/sdX --method auto --multi-pass --execute
# Optional broker-mediated USB power-off after verified completion
sudo techBrute sanitize /dev/sdX --method auto --execute --auto-disconnect
```

`--multi-pass` repeats the same selected sanitize backend exactly twice. For whole drives, pass 2 is requested only after the controller reports pass 1 complete. For partitions, the same `BLKSECDISCARD` request is issued a second time only after the first ioctl returns successfully. A failure stops the sequence; techBrute never switches backend. It is unconditionally rejected for any target on the main/system drive, with no override.

With no arguments, techBrute enumerates physical disks, presents detected model/capacity/transport information, lets the user choose a source, and offers a scan or recovery workflow. `recover` prepares the dated session and selects its Images output automatically. `scan` writes diagnostics to the terminal. `-g` launches the native Qt 6 graphical workspace when `techbrute-gui` is installed. The GUI reads inventory and runs diagnostics/recovery through the same `techbrute` executable, preserving the CLI engine's source/destination validation and confirmation flow. Build `techbrute-gui` with Qt 6 Widgets development files (`qt6-base-dev`). For compositor-owned techBlur on Wayland, also install `qt6-wayland-dev` and `qt6-base-private-dev`; the GUI then requests the techBlur protocol over its actual Wayland surface. The whole window uses 70% opacity and rounded corners. If techBlur is unavailable from the compositor, the client leaves blur unapplied rather than faking it. The GUI currently provides the overview, device inventory, diagnostic output, destination selection, and initial disk-imaging workflow. It is not yet a full recovery browser and does not yet implement full live USB event monitoring in the GUI or the independent tRE recovery compositor.

Advanced/manual commands remain available:

```sh
techbrute inventory
techbrute health /dev/sdX
techbrute device-state /dev/sdX [expected-VID:PID]
techbrute report /dev/sdX /mnt/recovery/device-report.txt
sudo techbrute prepare-session /dev/sdX /recovery
sudo techbrute rescue-image /dev/sdX /mnt/recovery/disk.img
sudo techbrute resume /dev/sdX /mnt/recovery/disk.img
techbrute status /mnt/recovery/disk.img
techbrute inspect-image /mnt/recovery/disk.img
sudo techbrute filesystem-info /mnt/recovery/disk.img [PARTITION_START_SECTOR]
sudo techbrute structure-rescue /mnt/recovery/disk.img /mnt/healthy-empty-drive/recovered deleted PARTITION_START_SECTOR
sudo techbrute deep-rescue /mnt/recovery/disk.img /mnt/healthy-empty-drive/carved
```
### Dated sessions and advanced detection

Prepare a dated, per-device session on a separate healthy recovery disk:

```sh
sudo techbrute prepare-session /dev/sdX /recovery
```

This creates `/recovery/techBrute/YYYY-MM-DD/dev/sdX/` with `Images/`, `Logs/`, `Reports/`, and sequential `par1/`, `par2/` directories (each containing `Detection.txt`, `Structure/`, and `Deep/`). `Reports/DeviceReport.txt`, `Reports/PartitionMap.txt`, and `Logs/Detection.txt` record detected identity, SMART, udev properties, USB topology/speed where available, sysfs metadata, current-boot kernel messages, and partition mapping. Existing files are never overwritten.

Run a standalone diagnostic report with `techbrute report /dev/sdX [report.txt]`. Detection is best-effort: missing permissions/tools are reported as unavailable. Metadata anomalies are not proof of counterfeit capacity; techBrute deliberately does not run destructive capacity tests on the source.

### techPowerDetector and techPortBroker

The native **techPowerDetector** daemon and separate root-owned **techPortBroker** are built and installed with techBrute. tPD runs as an unprivileged dedicated account and can publish telemetry only; it cannot request port operations. It reads explicitly configured outgoing-voltage/current and incoming-voltage/current sensor attributes from Linux sysfs and sends port-scoped events to techBrute and the broker. It never fabricates sensor values, writes sensor sysfs, or directly resets/power-cycles USB ports.

After installation, copy the example configuration, add only hardware-verified sensor paths and thresholds, create the service account, then enable both services:

```sh
sudo install -Dm644 /usr/local/etc/techpowerdetector.conf.example /etc/techpowerdetector.conf
sudoedit /etc/techpowerdetector.conf
sudo systemd-sysusers /usr/local/lib/sysusers.d/techpowerdetector.sysusers
sudo systemctl daemon-reload
sudo systemctl enable --now techportbroker.service
sudo systemctl enable --now techpowerdetector.service
```

techBrute communicates with the broker using allowlisted requests:

```sh
sudo techbrute port-request 1-2 STATUS
sudo techbrute port-request 1-2 DISABLE_PORT
sudo techbrute port-request 1-2 ENABLE_PORT
sudo techbrute port-request 1-2 RESET_PORT
sudo techbrute port-request 1-2 REENUMERATE
```

The broker authenticates local peer credentials, accepts telemetry only from the dedicated tPD account, rejects arbitrary operations, and persists fault latches. Healthy telemetry cannot clear a fault. Physical imaging also requires the broker to independently authorize a safe state.

**Hardware backend:** techPortBroker includes a generic Linux USB hub-class backend over usbfs. It discovers the upstream hub and port from sysfs, inspects the standard USB 2.0/SuperSpeed hub descriptor, and permits electrical port-power switching only when the hub explicitly advertises individual switching. Ganged-power hubs and hubs without switching support are rejected. The broker independently reads the root-owned per-port sensor configuration and current sysfs measurements before `STATUS SAFE`, `ENABLE_PORT`, `RESET_PORT`, or `REENUMERATE`. Port disable remains a containment action and is allowed during a latched overcurrent fault when individual switching is supported. USB 3.x warm reset is intentionally unsupported; re-enumeration uses a verified per-port power cycle where available. Hardware with no suitable hub or calibrated per-port sensors continues to fail closed. No extra build library is required; the adapter uses the Linux USB device filesystem ioctl interface. Never test a short circuit by physically shorting a port.

See [TECHPOWERDETECTOR_PROTOCOL.md](techbrute/TECHPOWERDETECTOR_PROTOCOL.md) for the protocol, units, thresholds and limitations.
### Universal hardware discovery

The `techpowerdetector-discover` utility inventories USB devices/hubs and Linux hwmon channels using standard sysfs interfaces. It is read-only and requires no board-specific driver. It reports whether USB authorization and runtime-PM policy attributes exist, but explicitly does **not** misrepresent either as electrical port power switching. Sensor channels are not automatically mapped to USB ports without documented evidence. Run `techpowerdetector-discover --json` for machine-readable capability data. The broker-side USB hub adapter is installed, but actual switching remains conditional on the connected hub advertising individual port power control and on independently validated per-port sensors.

### Real hardware failure detection

This functionality is part of the installed Linux CLI, not just the virtual-device test. `techbrute device-state /dev/sdX [expected-VID:PID]` checks whether the block node exists, makes a bounded read-only capacity request, and can compare the current USB VID:PID against the expected value. USB identity is read from the real sysfs USB-device ancestry; resume also compares the recorded USB Hardware ID before starting ddrescue. During imaging, techBrute watches for the block node disappearing and checks the bounded block-capacity ioctl every five seconds. On disconnect or failed communication check it terminates the ddrescue process group and preserves the raw image, mapfile, and source identity record.

A missing block node with the original USB ID still present is reported as storage unavailable; a missing USB ID and block node is reported as disconnected. A present block node whose bounded capacity request fails is reported as not responding. These observations cannot by themselves establish electrical damage, a short circuit, or overcurrent. techBrute does not automatically power-cycle or reset a USB port. Test-only environment-variable identity injection is accepted only for explicitly enabled virtual-device test mode.
### Recovery workflow

1. Inventory source and destination devices with techbrute inventory; inspect SMART data with techbrute health /dev/DEVICE.
2. Acquire a raw image with rescue-image. GNU ddrescue uses a persistent mapfile, allowing the same command to resume after interruption. The first pass avoids scraping; a separately confirmed direct retry pass can stress failing media.
3. Inspect the image using inspect-image and filesystem-info. The latter uses Sleuth Kit mmls and fsstat; supply a partition start sector to inspect its filesystem.
4. Use structure-rescue to recover directory entries and paths through Sleuth Kit tsk_recover. Modes: deleted (unallocated entries), allocated (allocated entries), and all. For a partitioned image, supply the start sector from filesystem-info. Metadata must remain readable for original names and paths to be reconstructed.
5. If filesystem metadata is unusable, use deep-rescue (PhotoRec) for signature carving. This can recover file contents but usually loses original filenames and directory paths.

The source device/image is never an output destination. Recovered files may be written alongside the image in the same dated recovery session, but must be on a different physical disk from the original source device. The `.techbrute-source` identity record is required for this verification. Destination folders must already exist and be empty; existing files are never overwritten. The tool checks the destination physical device and SMART health where possible, and refuses a destination reporting SMART failure. Unknown health is warned about. The source image is read-only during filesystem extraction and carving. The destination may be another directory on the same recovery disk as the image; techBrute verifies that it is not the original source disk using the image's `.techbrute-source` identity record.

### Limits

This is a layered recovery workflow, not a guarantee of restoration. It cannot reconstruct overwritten sectors, decrypt encrypted volumes, repair filesystems, rewrite partition tables, or recover all fragmented files after severe metadata damage. Keep the original image and ddrescue mapfile unchanged. Do not run repair tools against a failing source device.

## tOSERK scanner (native C++)

The standalone `toserkscan` executable is implemented in C++17 with Qt 6 Core. It is separate from techBrute and has no Python runtime dependency.

Build on Debian/Ubuntu:

```sh
sudo apt install build-essential cmake g++ qt6-base-dev
cmake -S tools/toserkscan -B build/toserkscan -DCMAKE_BUILD_TYPE=Release
cmake --build build/toserkscan --parallel
sudo cmake --install build/toserkscan
sudo toserkscan --scan-disks
sudo toserkscan --scan-disks --json
```

It discovers supported GNU/Linux roots, identifies tOS and tDE, and marks reinstall unavailable for every non-tOS distribution. Its signed-manifest check is an assessment only, not authorization for repair or destructive actions. It uses read-only temporary mounts for supported unmounted filesystems; LUKS unlocking and unsupported filesystem types remain out of scope.


Image partition discovery:
```bash
techbrute partition-map /recovery/path/disk.img /recovery/path/Reports/ImagePartitionMap.txt
```
This reads the image with Sleuth Kit `mmls`, reports detected partition start/end sectors, and preserves raw `mmls` output when requested. It does not modify the source image.

### Extreme-risk override (`--assume-risk`)

The override requires the exact phrase `I understand the risks of this operation`, PAM authentication for the invoking OS account, and a second PAM authentication for root when the invoking account is not root. A locked root account or unavailable root password fails closed. Passwords are read through a private process input channel in the GUI, verified by PAM, and never written to logs or configuration. The override relaxes techBrute-owned source-mounted, SMART-health, insufficient-capacity, source-identity, output-overwrite, non-empty extraction-destination, and live telemetry/heartbeat/kernel-fault/disconnect stops. Passwords are not written to logs or configuration; terminal echo is disabled for PAM password prompts. The same-physical-device source/destination prohibition remains absolute. The independent techPortBroker `STATUS SAFE` check and its sensor validation/fault latches remain active and cannot be bypassed.


### /ptemp preservation timing planner (experimental)

The native C++ `techBrute ptemp-plan` subcommand, compiled into the `techbrute` executable (no standalone planner binary) calculates a preparation trigger for copying the complete internal tRE filesystem tree to `/ptemp`. Its measured copy duration is specifically the tRE copy time. The existing timing budget is retained: setup, tRE copy, verification, 15 attempts, handoff, a fixed 30-second preparation margin, and a 15-second handoff lead before estimated erasure. External tOSERK (ERK) is already independent media and is not copied to `/ptemp`.

```sh
sudo techBrute ptemp-plan --tre-root /path/to/internal-tRE --erase-at-percent 80 --seconds-per-percent 10 --setup-seconds 10 --copy-seconds 20 --verify-seconds 5 --attempt-seconds 2 --handoff-seconds 5
```

The capacity target is based on the full tRE filesystem capacity, not merely currently used files: tRE capacity plus the greater of 5% or 64 MiB, rounded up to a 16 MiB boundary. This leaves modest room for filesystem metadata and copy-time variation. The planner reports this target; it does not allocate it yet. The `--tre-root` argument must be the actual mounted internal tRE filesystem. The intended internal-tRE path is a complete tRE filesystem-tree copy followed by verification and controlled handoff; it is not a general live migration of the installed OS. When running from external ERK, no copy is needed and ERK remains on its external device. Percentage and `lsblk` observations do not prove which LBAs are complete or safe to rewrite. Same-device writes remain disabled until a controller can independently guarantee a completed range will not be revisited and a tested recovery-root handoff exists. See [PTEMP_PRESERVATION.md](../docs/PTEMP_PRESERVATION.md).

### Whole-drive sanitize

`techBrute sanitize /dev/sdX --multi-pass` repeats the selected controller-native sanitize operation exactly twice. Pass 2 is issued only after pass 1 has positively reported completion; a command failure, communication loss, timeout, or uncertain completion aborts the sequence without starting another pass. It never switches to host overwrites or a different erase method. `--multi-pass` is categorically refused for the main/system drive before authorization prompts, regardless of `--safe-mode` or `--assume-risk`.\n\n`techBrute sanitize /dev/sdX` operates on the whole physical disk. It defaults to a non-destructive method/capability preview. `--method auto` prefers cryptographic erase when advertised, otherwise controller block erase; `--method crypto` and `--method block` require that exact capability. `--execute` sends the controller sanitize command only after two separate confirmations: the exact `SANITIZE <device-path> <serial>` identity string and the exact phrase `${phrase}`. The command waits for the controller's completion status and reports failure or timeout rather than claiming success. NVMe uses controller-level NVMe Sanitize; ATA uses the ATA Sanitize Device feature set through hdparm; SCSI/SAS and compatible USB mass-storage devices use the SCSI SANITIZE command through sg3_utils, but only when REPORT SUPPORTED OPERATION CODES advertises the selected erase service action. Many USB flash drives do not implement SANITIZE and will be refused. USB bridges that do not pass through SCSI commands are refused. Network/FC bridges, RAID/device-mapper holders, and mounted non-system targets are refused. A single-pass system-drive sanitize triggers the separate warning and authorization flow; `--multi-pass` is always refused for the system drive. There is deliberately no weaker overwrite fallback for SSDs or devices with unknown remapping behaviour. Controller-reported success is not a forensic certification of every physical cell. The drive is left unpartitioned and unformatted.

If the ATA/NVMe status utility or the device communication path fails during polling, techBrute stops polling and reports `DRIVE COMMUNICATION LOST`, preserving the captured utility diagnostic under `Cause:`. It marks completion `UNKNOWN`, does not retry the sanitize command, and does not request port power-off, reset, or re-enumeration. The drive firmware may still be sanitizing independently; keep the drive powered and do not retry blindly. Sanitize utility subprocesses are bounded by a 60-second command timeout (the synchronous SCSI `--wait` path is allowed up to 24 hours); timed-out process groups are terminated and a failed/timed-out sanitize-start command is also treated as `UNKNOWN`, because the device may have accepted the request before the utility became unavailable.

Automatic disconnection is opt-in per operation with `--auto-disconnect` (the GUI checkbox is unchecked by default). Without that flag, techBrute never requests a port operation. When enabled, only after the controller's completion state is positively verified does techBrute enter the post-sanitize disconnect step. For USB-attached drives it resolves the USB downstream port from sysfs and asks techPortBroker to issue `DISABLE_PORT`; the broker must independently verify a supported individual-switching hub and its safety policy. If the broker cannot verify power-off, techBrute tells the operator to use the OS safe-removal flow instead. For internally connected SATA/ATA/NVMe/SAS/SCSI drives, techBrute warns that the computer/enclosure must be shut down and physically accessed before disconnecting the drive. It never cuts power or resets a target whose sanitize completion is unknown.

The proposed `/ptemp` self-copy workflow is not enabled yet. A candidate region is accepted only if the device/controller supplies a documented, independently verifiable completed-LBA map and confirms host writes to those ranges are safe while sanitize continues. A percentage-derived byte offset, retry counter, or successful write/read-back is not that guarantee. Until such a capability exists, techBrute must not create partitions or write its runtime into the target; it must use a recovery copy on a different physical device or a verified RAM-backed runtime.

The sanitize percentage is not an LBA completion map. ATA/NVMe do not generally expose a host-verifiable list of completed, independently writable sectors during controller-managed whole-drive sanitize. techBrute therefore does not create `/ptemp`, partitions, or recovery files in percentage-guessed regions of the target. Self-preservation copies must use a verified location outside the target drive; writing into the target during sanitize could interfere with the controller operation.


### techDESV — Device Emergency Space Verification (embedded)

techDESV is a small read-only emergency subsystem compiled into the `techbrute` executable; it is not a separate daemon or standalone utility. It activates automatically when techBrute detects that it is itself running from the system drive selected for sanitization. The `desv-assess` subcommand is retained for diagnostics and simulation, not as the required operational trigger. Run `techBrute desv-assess --disk /dev/nvme0n1 --tre-root /path/to/internal-tRE` to calculate the complete-tRE `/ptemp` capacity target and inspect unallocated partition-map ranges, or use `--required-bytes N` for a supplied target size. It uses `lsblk` partition topology and exact start/size extents to calculate gaps without modifying the disk.

**Emergency safety boundary:** a range reported as unallocated is unallocated in the partition map; that fact alone does not prove that an in-progress controller sanitize has completed that LBA range or will not revisit it. techDESV therefore reports `write_authorized=NO` and `sanitize_completion_state=UNVERIFIED_BY_PARTITION_MAP`; it never creates partitions, writes `/ptemp`, pauses/resets sanitization, or performs a partial tRE copy. A fitting range is reported as a candidate only, not as safe-to-write storage. This read-only assessment is the implemented first stage; controller-backed completed-range verification and the bootable recovery handoff remain unimplemented.
