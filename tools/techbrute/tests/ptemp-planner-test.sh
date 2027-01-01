#!/bin/sh
set -eu
bin="$1"
[ -n "$bin" ] || { echo "usage: ptemp-planner-test.sh /path/to/techbrute" >&2; exit 2; }
out="$("$bin" ptemp-plan --tre-root /tmp --erase-at-percent 80 --seconds-per-percent 10 --setup-seconds 10 --copy-seconds 20 --verify-seconds 5 --attempt-seconds 2 --handoff-seconds 5)"
printf '%s\n' "$out" | grep -q 'source=internal_tRE'
printf '%s\\n' "$out" | grep -q 'sizing_rule=TRE_CAPACITY_PLUS_MAX_5_PERCENT_OR_64_MIB_ROUNDED_UP_TO_16_MIB'
printf '%s\\n' "$out" | grep -Eq 'ptemp_target_capacity_bytes=[1-9][0-9]*'
printf '%s\n' "$out" | grep -q 'erk_copy=NOT_REQUIRED_EXTERNAL'
printf '%s\n' "$out" | grep -q 'migration_scope=COMPLETE_tRE_FILESYSTEM_TREE_ONLY'
printf '%s\n' "$out" | grep -q 'attempts=15'
printf '%s\n' "$out" | grep -q 'total_required_seconds=115.00'
printf '%s\n' "$out" | grep -q 'estimated_trigger_percent=68.50'
printf '%s\n' "$out" | grep -q 'NO_COPY_OR_HANDOFF_PERFORMED_BY_PLANNER'
if "$bin" ptemp-plan --tre-root /tmp --erase-at-percent 5 --seconds-per-percent 1 --setup-seconds 10 --copy-seconds 20 --verify-seconds 5 --attempt-seconds 2 --handoff-seconds 5 >/dev/null 2>&1; then
    echo "expected insufficient-window failure" >&2
    exit 1
else
    rc=$?
    [ "$rc" -eq 2 ]
fi
echo "ptemp planner tests passed"
