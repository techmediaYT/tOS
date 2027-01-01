#!/usr/bin/env bash
# Exercises the production sanitize CLI against a disposable loop device while
# faking only the system-root inventory. PAM success is stubbed only for this
# test process; the destructive hdparm command is always intercepted and fails.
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
export TECHBRUTE_PAM_LOG="$tmp/pam.log"

cat >"$tmp/fakebin/findmnt" <<'SH'
#!/usr/bin/env bash
if [[ "$*" == *"/proc/self/exe"* ]]; then
  printf '/dev/fake-brute-part\n'
else
  printf '/dev/fake-root-part\n'
fi
SH

cat >"$tmp/fakebin/lsblk" <<'SH'
#!/usr/bin/env bash
args="$*"
if [[ "$args" == *"PATH,TYPE,MODEL,SERIAL,TRAN,RO,MAJ:MIN"* ]]; then
  printf 'PATH="%s" TYPE="disk" MODEL="Disposable loop test" SERIAL="FAKE-ROOT-TEST-001" TRAN="sata" RO="0" MAJ:MIN="7:0"\n' "$TECHBRUTE_TEST_TARGET"
elif [[ "$args" == *"MAJ:MIN"* && "$args" == *"fake-brute-part"* ]]; then
  printf '8:0\n'
elif [[ "$args" == *"MAJ:MIN"* ]]; then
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
echo "TEST GUARD: destructive hdparm command intercepted; no device command was issued." >&2
exit 92
SH
chmod +x "$tmp/fakebin/"*
export PATH="$tmp/fakebin:$PATH"

cat >"$tmp/fake_pam.c" <<'C'
#define _GNU_SOURCE
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
static const struct pam_conv *active_conversation;
static void record(const char *event) {
  const char *path = getenv("TECHBRUTE_PAM_LOG");
  if (!path) return;
  FILE *f = fopen(path, "a");
  if (f) { fprintf(f, "%s\n", event); fclose(f); }
}
int pam_start(const char *service, const char *user,
              const struct pam_conv *conversation, pam_handle_t **handle) {
  if (!service || !user || !conversation || !conversation->conv || !handle)
    return PAM_SYSTEM_ERR;
  active_conversation = conversation;
  *handle = (pam_handle_t *)0x1;
  char event[256];
  snprintf(event, sizeof(event), "pam_start:%s:%s", service, user);
  record(event);
  return PAM_SUCCESS;
}
int pam_authenticate(pam_handle_t *handle, int flags) {
  (void)handle; (void)flags;
  struct pam_message message = { PAM_PROMPT_ECHO_OFF, "Password: " };
  const struct pam_message *messages[] = { &message };
  struct pam_response *responses = NULL;
  if (!active_conversation ||
      active_conversation->conv(1, messages, &responses,
                                active_conversation->appdata_ptr) != PAM_SUCCESS ||
      !responses || !responses[0].resp)
    return PAM_AUTH_ERR;
  free(responses[0].resp);
  free(responses);
  record("pam_authenticate");
  return PAM_SUCCESS;
}
int pam_acct_mgmt(pam_handle_t *handle, int flags) {
  (void)handle; (void)flags; record("pam_acct_mgmt"); return PAM_SUCCESS;
}
int pam_end(pam_handle_t *handle, int status) {
  (void)handle; (void)status; record("pam_end"); return PAM_SUCCESS;
}
C
cc -shared -fPIC -o "$tmp/fake_pam.so" "$tmp/fake_pam.c"

run_cancel_case() {
  local label="$1" input="$2" extra="$3"
  local output="$tmp/$label.out" rc=0
  : >"$TECHBRUTE_TEST_LOG"
  set +e
  printf '%b' "$input" | "$binary" sanitize "$loopdev" --method block --execute $extra >"$output" 2>&1
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    cat "$output"; echo "FAIL: $label unexpectedly succeeded" >&2; exit 1
  fi
  grep -q 'SYSTEM DRIVE DETECTED' "$output" && grep -q 'System disk:  YES' "$output" || {
    cat "$output"; echo "FAIL: $label did not classify target as the running root device" >&2; exit 1;
  }
  [[ ! -s "$TECHBRUTE_TEST_LOG" ]] || {
    echo "FAIL: $label reached hdparm despite cancellation" >&2; cat "$TECHBRUTE_TEST_LOG" >&2; exit 1;
  }
  if [[ "$label" == "safe-mode-second-confirmation" ]]; then
    grep -q -- '--safe-mode: Are you CERTAIN you want to continue?' "$output" || {
      cat "$output"; echo "FAIL: safe-mode second certainty prompt missing" >&2; exit 1;
    }
  else
    grep -q 'Are you CERTAIN you want to continue?' "$output" || {
      cat "$output"; echo "FAIL: certainty prompt missing" >&2; exit 1;
    }
  fi
  echo "PASS: $label — fake / ancestry detected; cancellation blocked all erase commands."
}

run_authorized_case() {
  local label="$1" extra="$2"
  local output="$tmp/$label.out" rc=0
  local input="YES\n"
  if [[ "$extra" == "--safe-mode" ]]; then input+="YES\n"; fi
  input+="I understand this will permanently erase the system drive\n"
  input+="test-only-password\n"
  input+="SANITIZE $loopdev FAKE-ROOT-TEST-001\n"
  input+="I understand this will permanently erase all data on this drive\n"
  : >"$TECHBRUTE_TEST_LOG"
  : >"$TECHBRUTE_PAM_LOG"
  set +e
  printf '%b' "$input" |
    LD_PRELOAD="$tmp/fake_pam.so" "$binary" sanitize "$loopdev" --method block --execute $extra >"$output" 2>&1
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    cat "$output"; echo "FAIL: $label unexpectedly reported sanitize success" >&2; exit 1
  fi
  grep -q 'SYSTEM SANITIZE OVERRIDE AUTHORIZED' "$output" || {
    cat "$output"; echo "FAIL: $label did not pass the phrase/PAM authorization branch" >&2; exit 1;
  }
  grep -q 'First confirmation' "$output" || {
    cat "$output"; echo "FAIL: $label did not reach device-identity confirmation" >&2; exit 1;
  }
  grep -q 'Final confirmation' "$output" || {
    cat "$output"; echo "FAIL: $label did not reach final erase confirmation" >&2; exit 1;
  }
  grep -q 'DRIVE COMMUNICATION LOST' "$output" && grep -q 'TEST GUARD: destructive hdparm command intercepted' "$output" || {
    cat "$output"; echo "FAIL: $label did not preserve UNKNOWN state after the guarded ATA command boundary" >&2; exit 1;
  }
  grep -q '^pam_start:login:root$' "$TECHBRUTE_PAM_LOG" || {
    echo "FAIL: $label did not invoke the login PAM service for root" >&2; cat "$TECHBRUTE_PAM_LOG" >&2; exit 1;
  }
  grep -q '^pam_authenticate$' "$TECHBRUTE_PAM_LOG" &&
    grep -q '^pam_acct_mgmt$' "$TECHBRUTE_PAM_LOG" &&
    grep -q '^pam_end$' "$TECHBRUTE_PAM_LOG" || {
      echo "FAIL: $label did not complete the PAM call sequence" >&2; cat "$TECHBRUTE_PAM_LOG" >&2; exit 1;
    }
  grep -q -- '--yes-i-know-what-i-am-doing --sanitize-block-erase' "$TECHBRUTE_TEST_LOG" || {
    echo "FAIL: $label did not reach the fake hdparm interception point" >&2; cat "$TECHBRUTE_TEST_LOG" >&2; exit 1;
  }
  echo "PASS: $label — certainty, exact phrase, PAM, device identity and final confirmation completed; fake hdparm blocked the erase."
}

run_multi_pass_forbidden() {
  local output="$tmp/system-multi-pass.out"
  : >"$TECHBRUTE_TEST_LOG"
  if "$binary" sanitize "$loopdev" --method block --execute --multi-pass >"$output" 2>&1; then
    cat "$output"; echo "FAIL: system-drive --multi-pass unexpectedly proceeded" >&2; exit 1
  fi
  grep -q 'OPERATION FORBIDDEN: --multi-pass is prohibited on the main/system drive' "$output" || {
    cat "$output"; echo "FAIL: system-drive --multi-pass prohibition was not explicit" >&2; exit 1;
  }
  [[ ! -s "$TECHBRUTE_TEST_LOG" ]] || {
    cat "$TECHBRUTE_TEST_LOG" >&2; echo "FAIL: system-drive --multi-pass reached the erase utility" >&2; exit 1;
  }
  echo "PASS: system-drive --multi-pass is unconditionally forbidden before authorization or erase."
}

run_cancel_case "first-confirmation-cancel" "NO\n" ""
run_cancel_case "safe-mode-second-confirmation" "YES\nNO\n" "--safe-mode"
run_multi_pass_forbidden
run_authorized_case "full-authorization" ""
run_authorized_case "safe-mode-full-authorization" "--safe-mode"

echo "PASS: fake-root sanitize test completed on disposable loop device $loopdev."
