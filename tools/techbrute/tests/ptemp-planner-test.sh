#!/bin/sh
set -eu
bin="${1:?usage: ptemp-planner-test.sh /path/to/techbrute-ptemp-plan}"
out="$("$bin" --erase-at-percent 80 --seconds-per-percent 10 --setup-seconds 10 --copy-seconds 20 --verify-seconds 5 --attempt-seconds 2 --handoff-seconds 5)"
printf '%s\n' "$out" | grep -q 'attempts=15'
printf '%s\n' "$out" | grep -q 'total_required_seconds=100.00'
printf '%s\n' "$out" | grep -q 'estimated_trigger_percent=70.00'
printf '%s\n' "$out" | grep -q 'NO_DISK_WRITES_OR_PROCESS_MIGRATION_PERFORMED'
if "$bin" --erase-at-percent 5 --seconds-per-percent 1 --setup-seconds 10 --copy-seconds 20 --verify-seconds 5 --attempt-seconds 2 --handoff-seconds 5 >/dev/null 2>&1; then
    echo "expected insufficient-window exit status" >&2
    exit 1
else
    rc=$?
    [ "$rc" -eq 2 ]
fi
echo "ptemp planner tests passed"
