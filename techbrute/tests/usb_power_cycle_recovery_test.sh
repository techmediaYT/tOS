#!/usr/bin/env bash
# Safe USB power-interruption/recovery simulation for techBrute.
# Uses a disposable image, read-only loop backing, device-mapper and tmpfs.
# This is NOT a physical USB power-cycle or controller reset test.
set -Eeuo pipefail
: "${TECHBRUTE_BIN:?set TECHBRUTE_BIN}" "${TEST_OUTPUT:?set TEST_OUTPUT}"
for t in truncate mkfs.ext4 losetup dmsetup blockdev mount umount mountpoint timeout; do
  command -v "$t" >/dev/null || { echo "missing dependency: $t" >&2; exit 77; }
done
[[ -x "$TECHBRUTE_BIN" && $EUID -eq 0 ]] || exit 77

work=$(mktemp -d)
dest="$work/recovery"
loop=""
dm="tbrute_power_$$"
replacement="tbrute_power_reenum_$$"
mkdir -p "$dest" "$TEST_OUTPUT"
cleanup() {
  set +e
  dmsetup remove "$replacement" 2>/dev/null
  dmsetup remove "$dm" 2>/dev/null
  [[ -z "$loop" ]] || losetup -d "$loop"
  mountpoint -q "$dest" && umount "$dest"
  rm -rf "$work"
}
trap cleanup EXIT
mount -t tmpfs -o size=1G,mode=0755 tmpfs "$dest"

# Build a disposable 128 MiB source and expose it read-only through dm-linear.
source_image="$work/virtual-usb.img"
truncate -s 128M "$source_image"
mkfs.ext4 -F -q "$source_image"
loop=$(losetup --find --show --read-only "$source_image")
sectors=$(blockdev --getsz "$loop")
dmsetup create "$dm" --table "0 $sectors linear $loop 0"
src="/dev/mapper/$dm"
image="$dest/power-cycle.img"
echo "[power-cycle-test] disposable source: $src ($sectors sectors)"

"$TECHBRUTE_BIN" device-state "$src" >"$TEST_OUTPUT/device-before-cycle.log" 2>&1
grep -q "DEVICE DETECTED — STORAGE RESPONDING" "$TEST_OUTPUT/device-before-cycle.log" || {
  cat "$TEST_OUTPUT/device-before-cycle.log"
  echo "FAIL: source was not responsive before the simulated power interruption"
  exit 1
}

# Create a genuine techBrute recovery session and its persistent map/identity files.
printf 'RECOVER\nRETRY\n' | env TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1666 \
  "$TECHBRUTE_BIN" rescue-image "$src" "$image" >"$TEST_OUTPUT/initial-imaging.log" 2>&1
cat "$TEST_OUTPUT/initial-imaging.log"
[[ -s "$image.map" && -s "$image.techbrute-source" ]] || {
  echo "FAIL: initial imaging did not create its persistent session files"
  exit 1
}

# Simulate a temporary loss of device availability, then restoration, without
# changing the device-mapper identity. No physical USB power is switched.
dmsetup suspend "$dm"
sleep 1
dmsetup resume "$dm"
"$TECHBRUTE_BIN" device-state "$src" >"$TEST_OUTPUT/device-after-cycle.log" 2>&1
grep -q "DEVICE DETECTED — STORAGE RESPONDING" "$TEST_OUTPUT/device-after-cycle.log" || {
  cat "$TEST_OUTPUT/device-after-cycle.log"
  echo "FAIL: source did not respond after the simulated power restoration"
  exit 1
}
echo "PASS: storage became responsive after the simulated power interruption."

# Resume the exact same session against the same source identity and mapfile.
printf 'RECOVER\nRETRY\n' | env TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1666 \
  "$TECHBRUTE_BIN" resume "$src" "$image" >"$TEST_OUTPUT/resume-after-cycle.log" 2>&1
cat "$TEST_OUTPUT/resume-after-cycle.log"
grep -q "Verified source identity against saved image metadata" "$TEST_OUTPUT/resume-after-cycle.log" || {
  echo "FAIL: techBrute did not verify and resume the original session after power restoration"
  exit 1
}
[[ -s "$image.map" && -s "$image.techbrute-source" ]] || {
  echo "FAIL: recovery session files were lost after power restoration"
  exit 1
}
echo "PASS: original source identity verified and recovery session resumed after simulated power restoration."

# Simulate a controller that does not return: the old block node stays absent.
dmsetup remove "$dm"
set +e
"$TECHBRUTE_BIN" device-state "$src" >"$TEST_OUTPUT/controller-not-enumerated.log" 2>&1
missing_rc=$?
set -e
cat "$TEST_OUTPUT/controller-not-enumerated.log"
if [[ $missing_rc -ne 3 ]] || ! grep -q "DEVICE DISCONNECTED" "$TEST_OUTPUT/controller-not-enumerated.log"; then
  echo "FAIL: missing device after simulated failed re-enumeration was not reported as disconnected"
  exit 1
fi
[[ -s "$image.map" && -s "$image.techbrute-source" ]] || {
  echo "FAIL: recovery session was not preserved while the controller remained absent"
  exit 1
}
echo "PASS: failed re-enumeration reported disconnected; recovery session remained intact."

# Simulate a controller returning in a different USB identity/bootloader mode.
dmsetup create "$replacement" --table "0 $sectors linear $loop 0"
newsrc="/dev/mapper/$replacement"
set +e
printf 'RECOVER\n' | env TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1667 timeout 15s \
  "$TECHBRUTE_BIN" resume "$newsrc" "$image" >"$TEST_OUTPUT/controller-identity-changed.log" 2>&1
identity_rc=$?
set -e
cat "$TEST_OUTPUT/controller-identity-changed.log"
if [[ $identity_rc -eq 0 ]] || ! grep -q "DEVICE IDENTITY CHANGED" "$TEST_OUTPUT/controller-identity-changed.log"; then
  echo "FAIL: techBrute accepted a controller that returned with a changed USB Hardware ID"
  exit 1
fi
[[ -s "$image.map" && -s "$image.techbrute-source" ]] || {
  echo "FAIL: recovery session was lost after changed-identity rejection"
  exit 1
}
echo "PASS: changed USB identity rejected; original recovery map and identity record preserved."
echo "LIMITATION: power interruption and controller behavior are simulated at the Linux block layer; no physical USB power switch, bus reset, or hardware controller was exercised."
