# techOperatingSystem (tOS)

This repository contains the tOS project entry point and recovery tooling.

## Current implementation

- [tOSERK scanner prototype](tools/toserkscan.py) — read-only signed-manifest assessment. It remains a prototype and is not yet a production trust system.
- [techBrute native C++ utility](tools/techbrute/) — storage inventory, SMART diagnostics, and resumable disk imaging through GNU ddrescue. No Python runtime is used by techBrute.

## Build techBrute

Dependencies on Debian/Ubuntu:

```sh
sudo apt install build-essential cmake util-linux smartmontools gddrescue testdisk
cmake -S tools/techbrute -B build/techbrute -DCMAKE_BUILD_TYPE=Release
cmake --build build/techbrute --parallel
sudo cmake --install build/techbrute
```

Commands:

```sh
techbrute inventory
techbrute health /dev/sdX
sudo techbrute rescue-image /dev/sdX /path/on/a/different-drive/disk.img
techbrute inspect-image /path/disk.img
sudo techbrute deep-rescue /path/disk.img /mnt/healthy-empty-drive/recovered
```

Imaging uses a persistent `.map` file and can resume after interruption by rerunning the same command with the same source and image path. The source is never used as an output destination. techBrute refuses to overwrite an existing image or mapfile, checks the destination's physical disk and SMART health, and requires explicit confirmation. GNU ddrescue performs the initial low-stress pass; a retry pass is separately confirmed because it can stress failing media.

**Current scope is deliberately limited:** techBrute performs raw imaging, read-only image inspection, and PhotoRec-based signature carving to a separate empty destination. Carving cannot preserve original directory paths or reliably restore original filenames and metadata. Filesystem reconstruction, structure-aware directory recovery, filesystem repair, and partition-table rewriting are not implemented. The raw image preserves the source's sectors for later analysis. Do not treat an image as proof of recovered files.

## Architecture

- [Recovery and Trust Architecture](docs/RECOVERY_ARCHITECTURE.md) — design baseline for tUH, the encrypted `/base` rebuild vault, tRE/tRDE, techBrute, tOSERK, network lockdown, and staged implementation.

**tOSERK is a recovery-focused configuration of tOS Live, not a separate OS distribution.** It reuses the tOS Live base and tDE desktop with recovery-specific packages, services, policies, and startup assessment.

## CI

GitHub Actions builds techBrute with CMake and runs its CLI smoke test. The existing tOSERK scanner tests remain separate.

## Implementation status

techBrute now has a native executable and a first resumable imaging workflow, but is not yet the complete ddrescue-plus recovery suite previously specified. No production signing keys, bootable tRE/tOSERK image, encrypted `/base`, tUH service, filesystem reconstruction engine, or end-to-end recovery workflow is delivered yet.

For more information, visit https://t-os.onepage.me.
