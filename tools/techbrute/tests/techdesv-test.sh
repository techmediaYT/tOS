#!/bin/sh
set -eu
bin="$1"
[ -x "$bin" ] || { echo "usage: techdesv-test.sh /path/to/techbrute" >&2; exit 2; }
"$bin" desv-assess --help | grep -q "Read-only assessment"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$tmp/bin"
cat > "$tmp/bin/lsblk" <<'MOCK'
#!/bin/sh
cat <<'ROWS'
NAME="fake0" PATH="/dev/fake0" TYPE="disk" PKNAME="" START="" SIZE="33554432" LOG-SEC="512" MAJ:MIN="7:0"
NAME="fake0p1" PATH="/dev/fake0p1" TYPE="part" PKNAME="fake0" START="2048" SIZE="8388608" LOG-SEC="512" MAJ:MIN="7:1"
NAME="fake0p2" PATH="/dev/fake0p2" TYPE="part" PKNAME="fake0" START="20480" SIZE="8388608" LOG-SEC="512" MAJ:MIN="7:2"
ROWS
MOCK
chmod +x "$tmp/bin/lsblk"
set +e
PATH="$tmp/bin:$PATH" "$bin" desv-assess --disk /dev/fake0 --required-bytes 1048576 >"$tmp/fit.out" 2>&1
fit_rc=$?
set -e
[ "$fit_rc" -eq 3 ]
grep -q 'range_0_space_class=UNALLOCATED_PARTITION_MAP_SPACE' "$tmp/fit.out"
grep -q 'capacity_fit=YES' "$tmp/fit.out"
grep -q 'sanitize_completion_state=UNVERIFIED_BY_PARTITION_MAP' "$tmp/fit.out"
grep -q 'write_authorized=NO' "$tmp/fit.out"
set +e
PATH="$tmp/bin:$PATH" "$bin" desv-assess --disk /dev/fake0 --required-bytes 14680065 >"$tmp/no-fit.out" 2>&1
no_fit_rc=$?
set -e
[ "$no_fit_rc" -eq 2 ]
grep -q 'result=PTEMP_CAPACITY_INSUFFICIENT' "$tmp/no-fit.out"
if PATH="$tmp/bin:$PATH" "$bin" desv-assess --disk /dev/fake0 --required-bytes 1 --tre-root /tmp >/dev/null 2>&1; then
    echo "expected mutually exclusive sizing arguments to fail" >&2
    exit 1
fi
if "$bin" desv-assess --disk /dev/fake0 --required-bytes 0 >/dev/null 2>&1; then
    echo "expected missing disk argument to fail" >&2
    exit 1
fi
# A partition extent misaligned to 4 KiB logical sectors must fail closed.
cat > "$tmp/bin/lsblk" <<'MOCK'
#!/bin/sh
cat <<'ROWS'
NAME="fake0" PATH="/dev/fake0" TYPE="disk" PKNAME="" START="" SIZE="33554432" LOG-SEC="4096" MAJ:MIN="7:0"
NAME="fake0p1" PATH="/dev/fake0p1" TYPE="part" PKNAME="fake0" START="2049" SIZE="8388608" LOG-SEC="4096" MAJ:MIN="7:1"
ROWS
MOCK
chmod +x "$tmp/bin/lsblk"
if PATH="$tmp/bin:$PATH" "$bin" desv-assess --disk /dev/fake0 --required-bytes 1 >"$tmp/misaligned.out" 2>&1; then
    echo "expected misaligned 4 KiB partition extent to fail" >&2
    exit 1
fi
grep -q 'not aligned to the device logical sector size' "$tmp/misaligned.out"
echo "techDESV tests passed"
