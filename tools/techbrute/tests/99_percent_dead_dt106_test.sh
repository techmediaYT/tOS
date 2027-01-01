#!/usr/bin/env bash
# Catastrophic 99%-unreadable DT106-like virtual-media test.
# Device-mapper injects EIO over a disposable read-only loop image only.
set -Eeuo pipefail
: "${TECHBRUTE_BIN:?set TECHBRUTE_BIN}" "${TDE_REPO:?set TDE_REPO}" "${CRITICAL_OUTPUT:?set CRITICAL_OUTPUT}"
for t in truncate mkfs.ext4 mount umount losetup dmsetup blockdev timeout python3 findmnt; do command -v "$t" >/dev/null || { echo "missing dependency: $t" >&2; exit 77; }; done
[[ -x "$TECHBRUTE_BIN" && -d "$TDE_REPO" && $EUID -eq 0 ]] || exit 77
tmp=$(mktemp -d); mnt="$tmp/source"; dest=/mnt/techbrute-99pct-tmpfs
loop=""; dm="techbrute_99dead_$$"; mounted=0; tmpfs=0
mkdir -p "$CRITICAL_OUTPUT" "$mnt" "$dest"
cleanup(){ set +e; dmsetup remove "$dm" >/dev/null 2>&1; ((mounted)) && umount "$mnt"; [[ -z "$loop" ]] || losetup -d "$loop"; ((tmpfs)) && umount "$dest"; rm -rf "$tmp" "$dest"; }
trap cleanup EXIT
mount -t tmpfs -o size=2G,mode=0755 tmpfs "$dest"; tmpfs=1
mkdir -p "$dest/image" "$dest/deleted" "$dest/allocated" "$dest/all" "$dest/carved"
commit=$(git -C "$TDE_REPO" rev-parse HEAD 2>/dev/null || echo unknown)
echo "[99-test] tDE reference commit: $commit"
image="$tmp/dt106-99dead.img"; truncate -s 512M "$image"; mkfs.ext4 -F -q "$image"
loop=$(losetup --find --show "$image"); mount "$loop" "$mnt"; mounted=1
mkdir -p "$mnt/tDE"; (cd "$TDE_REPO" && tar --exclude=.git -cf - .) | (cd "$mnt/tDE" && tar -xf -); sync
umount "$mnt"; mounted=0; losetup -d "$loop"; loop=""
loop=$(losetup --find --show --read-only "$image")
sectors=$(blockdev --getsz "$loop"); readable=$(( (sectors+99)/100 )); dead=$((sectors-readable))
dmsetup create "$dm" --table "0 $readable linear $loop 0
$readable $dead error"
src="/dev/mapper/$dm"
echo "[99-test] Kingston DataTraveler 106 / DT106-128GB profile (synthetic identity only)"
echo "[99-test] 512 MiB scaled image; readable sectors: $readable (1%); EIO sectors: $dead (99%)."
echo "[99-test] This is block-layer fault injection, not USB VID:PID or real flash emulation."
"$TECHBRUTE_BIN" inventory | tee "$CRITICAL_OUTPUT/inventory.txt"
"$TECHBRUTE_BIN" report "$src" | tee "$CRITICAL_OUTPUT/device-report.txt"
echo "[techBrute] Imaging and retry pass 1"
printf 'RECOVER\nRETRY\n' | env TECHBRUTE_TEST_MODE=1 timeout --signal=TERM --kill-after=5s 180s "$TECHBRUTE_BIN" rescue-image "$src" "$dest/image/dt106.img" >"$CRITICAL_OUTPUT/imaging.log" 2>&1 || true
cat "$CRITICAL_OUTPUT/imaging.log"
echo "[techBrute] Resume and additional retry pass"
printf 'RECOVER\nRETRY\n' | env TECHBRUTE_TEST_MODE=1 timeout --signal=TERM --kill-after=5s 180s "$TECHBRUTE_BIN" resume "$src" "$dest/image/dt106.img" >"$CRITICAL_OUTPUT/resume.log" 2>&1 || true
cat "$CRITICAL_OUTPUT/resume.log"
env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" status "$dest/image/dt106.img" >"$CRITICAL_OUTPUT/session-status.txt" 2>&1 || true
cat "$CRITICAL_OUTPUT/session-status.txt"
run_optional(){ name="$1"; shift; echo "[techBrute] Running $name"; timeout --signal=TERM --kill-after=5s 90s "$@" >"$CRITICAL_OUTPUT/$name.log" 2>&1 || rc=$?; rc=${rc:-0}; echo "$name=$rc" >>"$CRITICAL_OUTPUT/method-exit-codes.txt"; cat "$CRITICAL_OUTPUT/$name.log"; unset rc; }
echo "[techBrute] Partition and filesystem metadata inspection"
run_optional partition-map env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" partition-map "$dest/image/dt106.img" "$CRITICAL_OUTPUT/partition-map.txt"
run_optional filesystem-info env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" filesystem-info "$dest/image/dt106.img"
run_optional inspect-image env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" inspect-image "$dest/image/dt106.img"
echo "[techBrute] Structure-aware recovery: deleted, allocated, and all"
printf 'STRUCTURE\n' | env TECHBRUTE_TEST_MODE=1 timeout --signal=TERM --kill-after=5s 90s "$TECHBRUTE_BIN" structure-rescue "$dest/image/dt106.img" "$dest/deleted" deleted >"$CRITICAL_OUTPUT/structure-deleted.log" 2>&1 || true
printf 'STRUCTURE\n' | env TECHBRUTE_TEST_MODE=1 timeout --signal=TERM --kill-after=5s 90s "$TECHBRUTE_BIN" structure-rescue "$dest/image/dt106.img" "$dest/allocated" allocated >"$CRITICAL_OUTPUT/structure-allocated.log" 2>&1 || true
printf 'STRUCTURE\n' | env TECHBRUTE_TEST_MODE=1 timeout --signal=TERM --kill-after=5s 90s "$TECHBRUTE_BIN" structure-rescue "$dest/image/dt106.img" "$dest/all" all >"$CRITICAL_OUTPUT/structure-all.log" 2>&1 || true
for f in "$CRITICAL_OUTPUT"/structure-*.log; do cat "$f"; done
echo "[techBrute] PhotoRec signature carving"
printf 'CARVE\n' | env TECHBRUTE_TEST_MODE=1 TERM=xterm timeout --signal=TERM --kill-after=5s 90s "$TECHBRUTE_BIN" deep-rescue "$dest/image/dt106.img" "$dest/carved" >"$CRITICAL_OUTPUT/photorec.log" 2>&1 || true
cat "$CRITICAL_OUTPUT/photorec.log"
# The pristine checkout is accessed only now, after all techBrute methods ran.
python3 - "$TDE_REPO" "$dest/allocated" "$dest/all" "$dest/carved" "$commit" "$CRITICAL_OUTPUT" <<'PY'
import hashlib,json,os,sys
repo,alloc,allroot,carved,commit,out=sys.argv[1:]
def scan(root):
 d={}
 for base,dirs,names in os.walk(root):
  dirs.sort()
  for n in sorted(names):
   p=os.path.join(base,n)
   if os.path.isfile(p) and not os.path.islink(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
     for b in iter(lambda:f.read(1048576),b''): h.update(b)
    d[os.path.relpath(p,root)]=h.hexdigest()
 return d
base=scan(repo); a=scan(alloc); b=scan(allroot); c=scan(carved)
exact=[]; mismatch=[]; missing=[]
for p,h in base.items():
 got=a.get(p,b.get(p))
 if got is None: missing.append(p)
 elif got==h: exact.append(p)
 else: mismatch.append(p)
s={"test":"99%-unreadable virtual DT106 profile","repo_commit":commit,"baseline_files":len(base),
"exact_path_hash_matches":len(exact),"mismatches":len(mismatch),"missing_or_not_path-recovered":len(missing),
"allocated_files":len(a),"all_mode_files":len(b),"photorec_carved_files":len(c),
"readable_lba_percent":1,"inaccessible_lba_percent":99,"final_status":"CRITICAL",
"note":"PhotoRec carved files without original paths are counted separately, not as exact recovery.",
"exact_paths":exact,"mismatch_paths":mismatch,"missing_paths":missing}
json.dump(s,open(os.path.join(out,"99-test-summary.json"),"w"),indent=2)
with open(os.path.join(out,"99-test-summary.txt"),"w") as f:
 for k,v in s.items(): f.write(f"{k}: {len(v) if isinstance(v,list) else v}\n")
print(json.dumps({k:v for k,v in s.items() if not isinstance(v,list)},indent=2))
print("CRITICAL: 99% of source LBAs remain unreadable; preserve the image, mapfile, and report.")
PY
echo "CRITICAL: catastrophic virtual-media test completed."
