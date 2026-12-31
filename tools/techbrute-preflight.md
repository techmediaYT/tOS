# techBrute safety preflight

This is an early, deliberately non-destructive techBrute component.

## Commands

```sh
python3 tools/techbrute-preflight.py list
python3 tools/techbrute-preflight.py check-destination /dev/sda2 /dev/sdb1
```

The checker uses `lsblk` to resolve partitions to their parent block devices
and refuses a source/destination pair that shares the same physical block
device. It checks read-only state but does not assess SMART/NVMe health,
capacity, filesystem writability, USB negotiated speed, or destination free
space yet.

**It does not recover data, image drives, write files, or repair filesystems.**
Do not interpret PASS as a guarantee that a destination is healthy. Device
topology can be complex (device mapper, multipath, RAID, virtual disks); before
production use, the identity resolver must explicitly model those topologies
and fail closed when it cannot prove separation.
