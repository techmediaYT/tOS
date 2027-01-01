#!/bin/sh
set -eu
bin="$1"
[ -n "$bin" ] || { echo "usage: ptemp-planner-test.sh /path/to/techbrute-ptemp-plan" >&2; exit 2; }
out="$("$bin" --erase-at-percent 80 --seconds-per-percent 10 --setup-seconds 10 --copy-seconds 20 --verify-seconds 5 --attempt-seconds 2 --handoff-seconds 5)"
printf '%s\n' "$out" | grep -q 'attempts=15'
printf '%s\n' "$out" | grep -q 'total_required_seconds=115.00'
printf '%s\n' "$out" | grep -q 'estimated_trigger_percent=68.50'
printf '%s\n' "$out" | grep -q 'NO_DISK_WRITES_OR_PROCESS_MIGRATION_PERFORMED'
if "$bin" --erase-at-percent 5 --seconds-per-percent 1 --setup-seconds 10 --copy-seconds 20 --verify-seconds 5 --attempt-seconds 2 --handoff-seconds 5 >/dev/null 2>&1; then
    echo "expected insufficient-window failure" >&2
    exit 1
else
    rc=$?
    [ "$rc" -eq 2 ]
fi
echo "ptemp planner tests passed"
