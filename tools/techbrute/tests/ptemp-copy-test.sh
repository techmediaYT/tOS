#!/bin/sh
set -eu
bin="$1"
[ -x "$bin" ] || { echo "usage: ptemp-copy-test.sh /path/to/techbrute-ptemp-copy" >&2; exit 2; }
"$bin" --help | grep -q 'disjoint physical disks'
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$tmp/source/sub"
printf 'recovery-payload\n' > "$tmp/source/sub/payload"

# Source and destination parent are on this same physical disk. The helper
# must reject before it creates the destination path.
if "$bin" --source-root "$tmp/source" --destination "$tmp/not-created" >"$tmp/out" 2>&1; then
    echo "expected same-physical-device copy to be refused" >&2
    exit 1
fi
grep -Eq 'same-physical-device|physical disk ancestry|resolve filesystem' "$tmp/out"
[ ! -e "$tmp/not-created" ]

# A symlinked destination parent that resolves into the source must be refused.
ln -s "$tmp/source" "$tmp/source-alias"
if "$bin" --source-root "$tmp/source" --destination "$tmp/source-alias/inside" >"$tmp/nested.out" 2>&1; then
    echo "expected symlinked source-nested destination to be refused" >&2
    exit 1
fi
grep -Eq 'inside the source tree|inside its tree' "$tmp/nested.out"
[ ! -e "$tmp/source/inside" ]
echo "ptemp copy safety tests passed"
