#!/usr/bin/env bash
# Safe integration test: a disposable image is exposed as a loop device, then
# device-mapper returns deterministic EIO for a small sector range. No USB or
# host disk is opened for writing.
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
dm="techbrute-fault-test-$$"
cleanup() {
  dmsetup remove "$dm" >/dev/null 2>&1 || true
  [[ -z "$loop" ]] || losetup -d "$loop" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

# 64 MiB disposable USB-like source with deterministic test data.
dd if=/dev/urandom of="$tmp/virtual-usb.img" bs=1M count=64 status=none
loop=$(losetup --find --show "$tmp/virtual-usb.img")
sectors=$(blockdev --getsz "$loop")
bad_start=8192
bad_len=32
bad_end=$((bad_start + bad_len))
(( sectors > bad_end )) || { echo "test image too small" >&2; exit 1; }

# Make exactly 16 KiB unreadable while all other sectors remain readable.
dmsetup create "$dm" --table "$(printf '0 %s linear %s 0\n%s %s error\n%s %s linear %s %s' \
  "$bad_start" "$loop" "$bad_start" "$bad_len" "$bad_end" "$((sectors-bad_end))" "$loop" "$bad_end")"

if [[ -x "${TECHBRUTE_BIN:-}" ]]; then
  echo "[techBrute] Live device inventory:"
  "${TECHBRUTE_BIN}" inventory
  echo "[techBrute] Diagnostics for injected failing device:"
  "${TECHBRUTE_BIN}" report "/dev/mapper/$dm"
fi

echo "[fault-test] First pass against virtual failing USB"
ddrescue --force --no-scrape "/dev/mapper/$dm" "$tmp/recovered.img" "$tmp/recovery.map"

# The mapfile must record that the first pass could not read everything.
grep -Eq ' [?/\\*-]$' "$tmp/recovery.map" || {
  echo "ddrescue did not record an unreadable range in its mapfile" >&2
  cat "$tmp/recovery.map" >&2
  exit 1
}

echo "[fault-test] Repair the simulated transport, then resume from the same map"
dmsetup remove "$dm"
dmsetup create "$dm" --table "0 $sectors linear $loop 0"
ddrescue --force --retry-passes=1 "/dev/mapper/$dm" "$tmp/recovered.img" "$tmp/recovery.map"

echo "[fault-test] Compare recovered image with the original virtual USB"
cmp "$tmp/virtual-usb.img" "$tmp/recovered.img"
echo "PASS: injected read errors were recorded and the resumed image is byte-identical."
 "$tmp/recovery.map" || {
  echo "ddrescue did not record an unreadable range in its mapfile" >&2
  cat "$tmp/recovery.map" >&2
  exit 1
}

echo "[fault-test] Repair the simulated transport, then resume from the same map"
dmsetup remove "$dm"
dmsetup create "$dm" --table "0 $sectors linear $loop 0"
ddrescue --force --retry-passes=1 "/dev/mapper/$dm" "$tmp/recovered.img" "$tmp/recovery.map"

echo "[fault-test] Compare recovered image with the original virtual USB"
cmp "$tmp/virtual-usb.img" "$tmp/recovered.img"
echo "PASS: injected read errors were recorded and the resumed image is byte-identical."
