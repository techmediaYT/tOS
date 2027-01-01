#!/bin/sh
set -eu
bin="$1"
[ -x "$bin" ] || { echo "usage: ptemp-copy-test.sh /path/to/techbrute-ptemp-copy" >&2; exit 2; }
"$bin" --help | grep -q 'disjoint physical disks'
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$tmp/source/sub" "$tmp/destination"
printf 'recovery-payload\n' > "$tmp/source/sub/payload"
if "$bin" --source-root "$tmp/source" --destination "$tmp/destination" >"$tmp/out" 2>&1; then
    echo "expected same-physical-device copy to be refused" >&2
    exit 1
fi
grep -Eq 'same-physical-device|physical disk ancestry|resolve filesystem' "$tmp/out"
[ ! -e "$tmp/destination/sub/payload" ]
if "$bin" --source-root "$tmp/source" --destination "$tmp/source/inside" >"$tmp/nested.out" 2>&1; then
    echo "expected nested destination to be refused" >&2
    exit 1
fi
grep -q 'inside its tree' "$tmp/nested.out"
echo "ptemp copy safety tests passed"
