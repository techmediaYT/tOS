#!/usr/bin/env bash
# Safe virtual USB disconnect/re-enumeration test for techBrute.
# Uses only a disposable image, read-only loop backing, device-mapper and tmpfs.
set -Eeuo pipefail
: "${TECHBRUTE_BIN:?set TECHBRUTE_BIN}" "${TEST_OUTPUT:?set TEST_OUTPUT}"
for t in truncate mkfs.ext4 losetup dmsetup blockdev mount umount findmnt timeout udevadm python3; do
  command -v "$t" >/dev/null || { echo "missing dependency: $t" >&2; exit 77; }
done
[[ -x "$TECHBRUTE_BIN" && $EUID -eq 0 ]] || exit 77
work=$(mktemp -d)
src_mount="$work/source"
dest="$work/recovery"
loop=""
dm="tbrute_usb_$$"
replacement="tbrute_reenum_$$"
monitor_dm=""
event_dm=""
event_pid=""
udev_log="$TEST_OUTPUT/udev-events.log"
mkdir -p "$src_mount" "$dest" "$TEST_OUTPUT"
monitor_pid=""
rescue_pid=""
monitor_rescue_pid=""
cleanup() {
  set +e
  [[ -z "$rescue_pid" ]] || kill "$rescue_pid" 2>/dev/null
  [[ -z "$monitor_rescue_pid" ]] || kill "$monitor_rescue_pid" 2>/dev/null
  [[ -z "$monitor_pid" ]] || kill "$monitor_pid" 2>/dev/null
  [[ -z "$monitor_dm" ]] || dmsetup remove "$monitor_dm" 2>/dev/null
  [[ -z "$event_pid" ]] || kill "$event_pid" 2>/dev/null
  [[ -z "$event_dm" ]] || dmsetup remove "$event_dm" 2>/dev/null
  dmsetup remove "$replacement" 2>/dev/null
  dmsetup remove "$dm" 2>/dev/null
  [[ -z "$loop" ]] || losetup -d "$loop"
  mountpoint -q "$dest" && umount "$dest"
  mountpoint -q "$src_mount" && umount "$src_mount"
  rm -rf "$work"
}
trap cleanup EXIT
mount -t tmpfs -o size=1G,mode=0755 tmpfs "$dest"
image="$work/virtual-usb.img"
truncate -s 256M "$image"
mkfs.ext4 -F -q "$image"
loop=$(losetup --find --show "$image")
mount "$loop" "$src_mount"
mkdir -p "$src_mount/payload"
dd if=/dev/urandom of="$src_mount/payload/test.bin" bs=1M count=32 status=none
sync
umount "$src_mount"
losetup -d "$loop"; loop=""
loop=$(losetup --find --show --read-only "$image")
sectors=$(blockdev --getsz "$loop")
dmsetup create "$dm" --table "0 $sectors delay $loop 0 20"
src="/dev/mapper/$dm"
echo "[disconnect-test] disposable virtual USB: $src ($sectors sectors)"
# Exercise the installed CLI state probe against a real Linux block interface (dm test node).
"$TECHBRUTE_BIN" device-state "$src" >"$TEST_OUTPUT/device-state-responsive.log" 2>&1
grep -q "DEVICE DETECTED — STORAGE RESPONDING" "$TEST_OUTPUT/device-state-responsive.log" || { cat "$TEST_OUTPUT/device-state-responsive.log"; echo "FAIL: device-state did not report a responsive block device"; exit 1; }
udevadm monitor --kernel --udev --subsystem-match=block >"$udev_log" 2>&1 &
monitor_pid=$!
sleep 1
# Start techBrute itself. The recovery image, mapfile and identity record live on tmpfs.
printf 'RECOVER\nRETRY\n' | env TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1666 "$TECHBRUTE_BIN" rescue-image "$src" "$dest/recovery.img" >"$TEST_OUTPUT/techbrute-media-errors.log" 2>&1 &
rescue_pid=$!
for _ in $(seq 1 100); do
  [[ -s "$dest/recovery.img.map" ]] && break
  kill -0 "$rescue_pid" 2>/dev/null || break
  sleep 0.05
done
[[ -s "$dest/recovery.img.map" ]] || { cat "$TEST_OUTPUT/techbrute-media-errors.log"; echo "FAIL: techBrute did not create its mapfile"; exit 1; }
sleep 0.2
kill -0 "$rescue_pid" 2>/dev/null || { cat "$TEST_OUTPUT/techbrute-media-errors.log"; echo "FAIL: imaging completed before the disconnect could be injected"; exit 1; }
# Simulate sudden media failure while techBrute/ddrescue has the device open:
# suspend I/O, replace the active table with an EIO target, then resume.
dmsetup suspend "$dm"
dmsetup load "$dm" --table "0 $sectors error"
dmsetup resume "$dm"
set +e
wait "$rescue_pid"
rescue_rc=$?
set -e
rescue_pid=""
cat "$TEST_OUTPUT/techbrute-media-errors.log"
echo "[disconnect-test] media-error pass techBrute exit=$rescue_rc"
# Prove that a still-present storage node reporting a different USB VID:PID
# is rejected before any resume I/O is attempted.
set +e
printf 'RECOVER\n' | env TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1667 timeout 15s "$TECHBRUTE_BIN" resume "$src" "$dest/recovery.img" >"$TEST_OUTPUT/hardware-id-change.log" 2>&1
hardware_id_rc=$?
set -e
cat "$TEST_OUTPUT/hardware-id-change.log"
if [[ $hardware_id_rc -eq 0 ]] || ! grep -q "DEVICE IDENTITY CHANGED" "$TEST_OUTPUT/hardware-id-change.log"; then
  echo "FAIL: techBrute did not identify and reject a changed USB Hardware ID"
  exit 1
fi
[[ -s "$dest/recovery.img.map" ]] || { echo "FAIL: mapfile was lost after disconnect"; exit 1; }
[[ -s "$dest/recovery.img.techbrute-source" ]] || { echo "FAIL: source identity record was lost"; exit 1; }
[[ -s "$dest/recovery.img.events.log" ]] || { echo "FAIL: timestamped monitoring event log was not preserved"; exit 1; }
grep -q "ddrescue exited status=" "$dest/recovery.img.events.log" || { echo "FAIL: ddrescue completion was not recorded in event log"; exit 1; }
if grep -q "^.* STOP " "$dest/recovery.img.events.log"; then
  echo "FAIL: ordinary block read errors were incorrectly classified as a device disconnect"
  exit 1
fi
cp "$dest/recovery.img.map" "$TEST_OUTPUT/mapfile-after-disconnect"
cp "$dest/recovery.img.techbrute-source" "$TEST_OUTPUT/source-identity-before-reenumeration"
# Remove the vanished device node and create a replacement under a new name.
dmsetup remove "$dm"
for _ in $(seq 1 50); do [[ ! -e "$src" ]] && break; sleep 0.05; done
[[ ! -e "$src" ]] || { echo "FAIL: old /dev/mapper node still exists after removal"; exit 1; }
dmsetup create "$replacement" --table "0 $sectors linear $loop 0"
newsrc="/dev/mapper/$replacement"
echo "[disconnect-test] re-enumerated device node: $newsrc"
# A different kernel device identity/name must NOT silently inherit the old session.
set +e
printf 'RECOVER\n' | env TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1667 timeout 15s "$TECHBRUTE_BIN" resume "$newsrc" "$dest/recovery.img" >"$TEST_OUTPUT/re-enumeration-resume.log" 2>&1
resume_rc=$?
set -e
cat "$TEST_OUTPUT/re-enumeration-resume.log"
if [[ $resume_rc -eq 0 ]] || ! grep -q "DEVICE IDENTITY CHANGED" "$TEST_OUTPUT/re-enumeration-resume.log"; then
  echo "FAIL: techBrute did not refuse resume against a changed USB Hardware ID"
  exit 1
fi
cmp -s "$TEST_OUTPUT/mapfile-after-disconnect" "$dest/recovery.img.map" || { echo "FAIL: mapfile changed during rejected re-enumeration"; exit 1; }
echo "PASS: changed USB Hardware ID rejected; disconnect state persisted; old node disappeared; new device node rejected for resume."
# Exercise the active process supervisor: a fake ddrescue child blocks while its block node vanishes.
# This isolates cancellation/process-group behavior; the preceding scenario uses real ddrescue.
monitor_dm="tbrute_monitor_$$"
dmsetup create "$monitor_dm" --table "0 $sectors linear $loop 0"
monitor_src="/dev/mapper/$monitor_dm"
fakebin="$work/fakebin"
mkdir -p "$fakebin"
cat >"$fakebin/ddrescue" <<'FAKE'
#!/usr/bin/env bash
set -e
for arg in "$@"; do mapfile_path="$arg"; done
printf '# simulated ddrescue mapfile\n' >"$mapfile_path"
touch "$FAKE_DDRESCUE_STARTED"
exec sleep 30
FAKE
chmod +x "$fakebin/ddrescue"
monitor_image="$dest/monitor.img"
printf 'RECOVER\n' | env PATH="$fakebin:$PATH" FAKE_DDRESCUE_STARTED="$work/fake-ddrescue-started" TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1666 "$TECHBRUTE_BIN" rescue-image "$monitor_src" "$monitor_image" >"$TEST_OUTPUT/active-disconnect.log" 2>&1 &
monitor_rescue_pid=$!
for _ in $(seq 1 100); do [[ -e "$work/fake-ddrescue-started" ]] && break; sleep 0.05; done
[[ -e "$work/fake-ddrescue-started" ]] || { cat "$TEST_OUTPUT/active-disconnect.log"; echo "FAIL: fake ddrescue child did not start"; exit 1; }
dmsetup remove "$monitor_dm"
set +e
wait "$monitor_rescue_pid"
monitor_rc=$?
monitor_rescue_pid=""
set -e
cat "$TEST_OUTPUT/active-disconnect.log"
if [[ $monitor_rc -ne 125 ]] || ! grep -q "DEVICE DISCONNECTED" "$TEST_OUTPUT/active-disconnect.log"; then
  echo "FAIL: techBrute did not terminate active imaging after the block node disappeared"
  exit 1
fi
[[ -s "$monitor_image.map" && -s "$monitor_image.techbrute-source" ]] || { echo "FAIL: active-disconnect mapfile or identity record was not preserved"; exit 1; }
[[ -s "$monitor_image.events.log" ]] || { echo "FAIL: active-disconnect event log was not preserved"; exit 1; }
echo "PASS: active ddrescue process group stopped on block-node disappearance; mapfile and identity record remained."
monitor_rescue_pid=""
# Inject a techPowerDetector electrical event through the test-only virtual-device hook.
event_dm="tbrute_event_$$"
dmsetup create "$event_dm" --table "0 $sectors linear $loop 0"
event_src="/dev/mapper/$event_dm"
event_image="$dest/overcurrent.img"
printf 'RECOVER\n' | env PATH="$fakebin:$PATH" FAKE_DDRESCUE_STARTED="$work/fake-overcurrent-started" TECHBRUTE_TEST_MODE=1 TECHBRUTE_TEST_USB_HARDWARE_ID=0951:1666 "$TECHBRUTE_BIN" rescue-image "$event_src" "$event_image" >"$TEST_OUTPUT/overcurrent-stop.log" 2>&1 &
event_pid=$!
for _ in $(seq 1 100); do [[ -e "$work/fake-overcurrent-started" ]] && break; sleep 0.05; done
[[ -e "$work/fake-overcurrent-started" ]] || { cat "$TEST_OUTPUT/overcurrent-stop.log"; echo "FAIL: fake ddrescue did not start for overcurrent test"; exit 1; }
for _ in $(seq 1 100); do [[ -S /run/techbrute/techpowerdetector.sock ]] && break; sleep 0.02; done
[[ -S /run/techbrute/techpowerdetector.sock ]] || { echo "FAIL: techBrute did not create its techPowerDetector event socket"; exit 1; }
python3 -c 'import socket; s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); s.sendto(b"{\"event\":\"POWER_OVERCURRENT\",\"port\":\"test-port\",\"severity\":\"critical\"}", "/run/techbrute/techpowerdetector.sock")'
set +e
wait "$event_pid"
event_rc=$?
event_pid=""
set -e
cat "$TEST_OUTPUT/overcurrent-stop.log"
if [[ $event_rc -ne 125 ]] || ! grep -q "ELECTRICAL FAULT" "$TEST_OUTPUT/overcurrent-stop.log"; then
  echo "FAIL: techBrute did not stop on an overcurrent event"
  exit 1
fi
[[ -s "$event_image.map" && -s "$event_image.techbrute-source" ]] || { echo "FAIL: overcurrent stop did not preserve session files"; exit 1; }
[[ -s "$event_image.events.log" ]] || { echo "FAIL: overcurrent stop did not preserve its event log"; exit 1; }
grep -q "STOP ELECTRICAL FAULT" "$event_image.events.log" || { echo "FAIL: overcurrent reason missing from event log"; exit 1; }
dmsetup remove "$event_dm"
echo "PASS: techPowerDetector overcurrent event stopped imaging and preserved the session."
echo "LIMITATION: this is a block-layer disconnect/re-enumeration simulation, not physical USB bus removal or power cycling."
