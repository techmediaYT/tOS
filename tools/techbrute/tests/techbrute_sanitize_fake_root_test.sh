#!/usr/bin/env bash
# Exercises the production sanitize CLI against a disposable loop device while
# faking only the system-root inventory. No host disk receives an erase command.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run this test as root (CI invokes it with sudo)." >&2
  exit 2
fi
binary=${1:?usage: techbrute_sanitize_fake_root_test.sh /path/to/techbrute}
binary=$(readlink -f "$binary")
tmp=$(mktemp -d)
loopdev=""
cleanup() {
  if [[ -n "$loopdev" ]]; then losetup -d "$loopdev" || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

truncate -s 64M "$tmp/backing.img"
loopdev=$(losetup --find --show "$tmp/backing.img")
mkdir -p "$tmp/fakebin"
export TECHBRUTE_TEST_TARGET="$loopdev"
export TECHBRUTE_TEST_LOG="$tmp/commands.log"

cat >"$tmp/fakebin/findmnt" <<'SH'
#!/usr/bin/env bash
# Pretend the running system's root is on the same physical device as target.
printf '/dev/fake-root-part\n'
SH

cat >"$tmp/fakebin/lsblk" <<'SH'
#!/usr/bin/env bash
args="$*"
if [[ "$args" == *"PATH,TYPE,MODEL,SERIAL,TRAN,RO,MAJ:MIN"* ]]; then
  printf 'PATH="%s" TYPE="disk" MODEL="Disposable loop test" SERIAL="FAKE-ROOT-TEST-001" TRAN="sata" RO="0" MAJ:MIN="7:0"\n' "$TECHBRUTE_TEST_TARGET"
elif [[ "$args" == *"MAJ:MIN"* ]]; then
  # The root ancestry deliberately aliases the disposable target ancestry.
  printf '7:0\n'
elif [[ "$args" == *"MOUNTPOINT"* ]]; then
  :
else
  echo "Unexpected lsblk invocation: $args" >&2
  exit 90
fi
SH

cat >"$tmp/fakebin/hdparm" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TECHBRUTE_TEST_LOG"
if [[ "${1:-}" == "-I" ]]; then
  cat <<'CAPS'
          Commands/features:
             Sanitize Device feature set
                Block Erase
                Crypto Scramble
CAPS
  exit 0
fi
echo "FAIL: destructive hdparm command reached fake device shim" >&2
exit 91
SH
chmod +x "$tmp/fakebin/"*
export PATH="$tmp/fakebin:$PATH"

run_case() {
  local label="$1" input="$2" extra="$3"
  local output="$tmp/$label.out" rc=0
  : >"$TECHBRUTE_TEST_LOG"
  set +e
  printf '%b' "$input" | "$binary" sanitize "$loopdev" --method block --execute $extra >"$output" 2>&1
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    cat "$output"
    echo "FAIL: $label unexpectedly succeeded" >&2
    exit 1
  fi
  grep -q 'running system/root device' "$output" || {
    cat "$output"; echo "FAIL: $label did not classify target as the running root device" >&2; exit 1;
  }
  if grep -Eq -- '--sanitize-(block-erase|crypto-scramble)' "$TECHBRUTE_TEST_LOG"; then
    echo "FAIL: $label reached a destructive sanitize command" >&2
    cat "$TECHBRUTE_TEST_LOG" >&2
    exit 1
  fi
  if [[ "$label" == "safe-mode-second-confirmation" ]]; then
    grep -q -- '--safe-mode: Are you CERTAIN you want to continue?' "$output" || {
      cat "$output"; echo "FAIL: safe-mode second certainty prompt missing" >&2; exit 1;
    }
  else
    grep -q 'Are you CERTAIN you want to continue?' "$output" || {
      cat "$output"; echo "FAIL: certainty prompt missing" >&2; exit 1;
    }
  fi
  echo "PASS: $label — fake / ancestry detected; cancellation prevented all destructive commands."
}

# First certainty question declined.
run_case "first-confirmation-cancel" "NO\n" ""
# Safe mode: first YES accepted, second certainty question declined.
run_case "safe-mode-second-confirmation" "YES\nNO\n" "--safe-mode"

echo "PASS: fake-root sanitize safety test completed on disposable loop device $loopdev."
