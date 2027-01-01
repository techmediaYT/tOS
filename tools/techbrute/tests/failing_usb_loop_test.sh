#!/usr/bin/env bash
# Safe integration test: a disposable image is exposed as a loop device, then
# device-mapper returns deterministic EIO ranges. This models a Kingston DT106
# failure profile but is NOT a USB-bus enumeration or a real 128 GB device.
# No USB or host disk is opened for writing.
set -Eeuo pipefail

for tool in dd ddrescue losetup dmsetup blockdev cmp; do
  command -v "$tool" >/dev/null || { echo "missing test dependency: $tool" >&2; exit 77; }
done
if [[ $EUID -ne 0 ]]; then
  echo "run as root (the CI job uses sudo)" >&2
  exit 77
fi

tmp=$(mktemp -d)
loop=""
dm="kingston_dt106_128gb_sim_$$"
cleanup() {
  dmsetup remove "$dm" >/dev/null 2>&1 || true
  [[ -z "$loop" ]] || losetup -d "$loop" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

# Real-device profile, based on Kingston's published DT106/128GB specification.
# Serial is deliberately synthetic. Kingston's public datasheet does not define
# a universal USB VID:PID or serial number, so neither is invented here.
echo "[fault-test] Synthetic device identity (test profile; not real USB enumeration):"
cat <<'PROFILE'
  Manufacturer : Kingston
  Product      : DataTraveler 106
  Model / P-N  : DT106/128GB
  Capacity     : 128 GB nominal (64 MiB scaled CI image)
  Interface    : USB 3.1 Gen 1 (USB 3.0 compatible)
  Read spec    : up to 130 MB/s (manufacturer claim; not simulated)
  Dimensions   : 60 x 21.2 x 10 mm
  Serial       : SIM-DT106-128GB-CI-0001 (synthetic)
  USB VID:PID  : not asserted (not a USB-bus emulation)
PROFILE

# A small, disposable image keeps CI fast while exercising the same recovery
# code paths. The fault pattern is deliberately brutal: 32 separate 1 MiB
# unreadable extents, covering 50% of the image, distributed across the LBA
# range. Eight extents remain bad through the partial-repair phase.
image_bytes=$((64 * 1024 * 1024))
dd if=/dev/urandom of="$tmp/virtual-dt106.img" bs=1M count=64 status=none
loop=$(losetup --find --show "$tmp/virtual-dt106.img")
sectors=$(blockdev --getsz "$loop")
bad_regions=32
bad_len=2048                   # 2048 sectors × 512 bytes = 1 MiB
bad_stride=4096                # 2 MiB between region starts
bad_start=2048                 # first damaged extent starts at 1 MiB
bad_bytes=$((bad_regions * bad_len * 512))
persistent_regions=8

build_fault_table() {
  local count="$1" cursor=0 start end table=""
  for ((i = 0; i < count; i++)); do
    start=$((bad_start + i * bad_stride))
    end=$((start + bad_len))
    (( sectors >= end )) || { echo "test image too small for DT106 fault pattern" >&2; return 1; }
    if (( start > cursor )); then
      table+=$(printf '%s %s linear %s %s' "$cursor" "$((start-cursor))" "$loop" "$cursor")
      table+=$'\n'
    fi
    table+=$(printf '%s %s error' "$start" "$bad_len")
    table+=$'\n'
    cursor=$end
  done
  if (( cursor < sectors )); then
    table+=$(printf '%s %s linear %s %s' "$cursor" "$((sectors-cursor))" "$loop" "$cursor")
  fi
  printf '%s' "$table"
}

initial_table=$(build_fault_table "$bad_regions")
echo "[fault-test] Creating DT106-like virtual block device: $((image_bytes / 1024 / 1024)) MiB test image"
echo "[fault-test] Injecting $bad_regions unreadable 1 MiB regions: $((bad_bytes / 1024 / 1024)) MiB / 50% of the image"
dmsetup create "$dm" --table "$initial_table"

if [[ -x "${TECHBRUTE_BIN:-}" ]]; then
  echo "[techBrute] Live device inventory:"
  "${TECHBRUTE_BIN}" inventory
  echo "[techBrute] Diagnostics for injected DT106-like failing device:"
  "${TECHBRUTE_BIN}" report "/dev/mapper/$dm"
fi

echo "[fault-test] Phase 1/3: first-pass imaging against the severely failing virtual DT106"
ddrescue --force --no-scrape "/dev/mapper/$dm" "$tmp/recovered.img" "$tmp/recovery.map"

grep -Eq ' [?/\\*-]$' "$tmp/recovery.map" || {
  echo "ddrescue did not record unreadable ranges in its mapfile" >&2
  cat "$tmp/recovery.map" >&2
  exit 1
}

echo "[fault-test] Phase 2/3: partial repair; $((persistent_regions * bad_len * 512 / 1024 / 1024)) MiB remains unreadable"
dmsetup remove "$dm"
partial_table=$(build_fault_table "$persistent_regions")
dmsetup create "$dm" --table "$partial_table"
ddrescue --force --retry-passes=1 "/dev/mapper/$dm" "$tmp/recovered.img" "$tmp/recovery.map"

grep -Eq ' [?/\\*-]$' "$tmp/recovery.map" || {
  echo "expected persistent bad ranges after partial repair, but mapfile has none" >&2
  cat "$tmp/recovery.map" >&2
  exit 1
}
echo "[fault-test] PASS: mapfile retained unresolved regions after partial repair."

echo "[fault-test] Phase 3/3: final controller/transport recovery; resume same image and mapfile"
dmsetup remove "$dm"
dmsetup create "$dm" --table "0 $sectors linear $loop 0"
ddrescue --force --retry-passes=1 "/dev/mapper/$dm" "$tmp/recovered.img" "$tmp/recovery.map"

echo "[fault-test] Byte-compare final image against original test payload"
cmp "$tmp/virtual-dt106.img" "$tmp/recovered.img"
echo "PASS: severe DT106-profile faults were recorded, partial recovery retained bad ranges, and final resume restored a byte-identical image."
