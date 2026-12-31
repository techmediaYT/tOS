# Recovery tooling

## techBrute (native C++)

The native executable is in [techbrute/](techbrute/). It is built with CMake
and does not require Python.

### Build dependencies

Debian/Ubuntu:

```sh
sudo apt install build-essential cmake util-linux smartmontools gddrescue
cmake -S tools/techbrute -B build/techbrute -DCMAKE_BUILD_TYPE=Release
cmake --build build/techbrute --parallel
```

### Commands

```sh
techbrute inventory
techbrute health /dev/sdX
sudo techbrute rescue-image /dev/sdX /mnt/recovery/disk.img
techbrute inspect-image /mnt/recovery/disk.img
sudo techbrute deep-rescue /mnt/recovery/disk.img /mnt/healthy-empty-drive/recovered
```

The inventory reports block devices, sizes, model/vendor, transport,
read-only/removable flags, filesystem identifiers and mountpoints. SMART
diagnostics use smartmontools. Disk imaging uses GNU ddrescue, first with a
low-stress no-scrape pass and optionally a separately confirmed direct retry
pass. The ddrescue mapfile is retained to resume interrupted work.

The output image and mapfile must be new paths on a filesystem mounted from a
different physical disk than the source. The tool refuses an existing output,
an existing mapfile, or a destination whose physical parent cannot be proven.
A destination with a reported SMART failure is rejected with the warning:
"This drive has signs of critical damage. We recommend to not save the recovered
data to this drive."

### Scope and safety boundaries

The current native engine performs raw disk imaging only. It does not write to
the source, format devices, rewrite partition tables, repair filesystems,
reconstruct filesystems, carve files, or export individual files. The raw
image is a preservation artifact for subsequent analysis. A future Structure
Rescue / Deep Rescue layer can analyze that image read-only and recover
directory trees or carved files to a separate healthy destination.

## tOSERK scanner prototype

`toserkscan.py` remains a separate read-only signed-manifest assessor. It is
not part of techBrute and is not a production trust system.
