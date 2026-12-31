#!/usr/bin/env bash
# End-to-end techBrute test using a real checkout of techDesktopEnvironment.
# A disposable ext4 image is backed by a loop file; dm-error extents damage file data.
set -Eeuo pipefail
TECHBRUTE_BIN=$(printenv TECHBRUTE_BIN 2>/dev/null || true)
TDE_REPO=$(printenv TDE_REPO 2>/dev/null || true)
for tool in mkfs.ext4 mount umount losetup dmsetup blockdev filefrag python3 findmnt; do
  command -v "$tool" >/dev/null || { echo "missing repository-test dependency: $tool" >&2; exit 77; }
done
[[ -n "$TECHBRUTE_BIN" && -x "$TECHBRUTE_BIN" ]] || { echo "set TECHBRUTE_BIN to the built techbrute binary" >&2; exit 77; }
[[ -n "$TDE_REPO" && -d "$TDE_REPO" ]] || { echo "set TDE_REPO to the tDE checkout" >&2; exit 77; }
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 77; }

tmp=$(mktemp -d)
mnt="$tmp/source-mount"
dest_root="/mnt/techbrute-repo-test-tmpfs"
loop=""
dm="techbrute_tde_dt106_$$"
mounted=0
tmpfs_mounted=0
cleanup() {
  set +e
  dmsetup remove "$dm" >/dev/null 2>&1
  if (( mounted )); then umount "$mnt" >/dev/null 2>&1; fi
  [[ -z "$loop" ]] || losetup -d "$loop" >/dev/null 2>&1
  if (( tmpfs_mounted )); then umount "$dest_root" >/dev/null 2>&1; fi
  rm -rf "$tmp" "$dest_root"
}
trap cleanup EXIT
mkdir -p "$mnt" "$dest_root"

echo "[repo-test] Source repository: $TDE_REPO"
repo_commit=$(git -C "$TDE_REPO" rev-parse HEAD 2>/dev/null || echo unknown)
echo "[repo-test] tDE commit: $repo_commit"
repo_bytes=$(du -sb --exclude=.git "$TDE_REPO" | awk '{print $1}')
image_bytes=$(( ((repo_bytes + 256*1024*1024 + 255*1024*1024 - 1) / (256*1024*1024)) * (256*1024*1024) ))
(( image_bytes >= 512*1024*1024 )) || image_bytes=$((512*1024*1024))
(( image_bytes <= 2*1024*1024*1024 )) || { echo "tDE checkout too large for bounded CI image: $repo_bytes bytes" >&2; exit 1; }
image="$tmp/dt106-tde.img"
truncate -s "$image_bytes" "$image"
mkfs.ext4 -F -q "$image"
loop=$(losetup --find --show "$image")
mount "$loop" "$mnt"
mounted=1
mkdir -p "$mnt/tDE"
(cd "$TDE_REPO" && tar --exclude=.git -cf - .) | (cd "$mnt/tDE" && tar -xf -)
sync

python3 - "$mnt/tDE" "$tmp/baseline.json" "$tmp/damage.json" <<'PY'
import hashlib, json, os, re, subprocess, sys
root, baseline_path, damage_path = sys.argv[1:]
files=[]
for base, dirs, names in os.walk(root):
    dirs.sort()
    for name in sorted(names):
        path=os.path.join(base,name)
        if os.path.isfile(path) and not os.path.islink(path):
            rel=os.path.relpath(path,root)
            h=hashlib.sha256()
            with open(path,'rb') as f:
                for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
            files.append({"path":rel,"size":os.path.getsize(path),"sha256":h.hexdigest()})
with open(baseline_path,'w') as f: json.dump(files,f,indent=2)
large=[x for x in files if x["size"] >= 8192]
targets=large[::4][:48]
ranges=[]
for item in targets:
    path=os.path.join(root,item["path"])
    result=subprocess.run(["filefrag","-v","-b512",path],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True)
    extents=[]
    for line in result.stdout.splitlines():
        m=re.match(r'^\s*\d+:\s*\d+\.\.\s*\d+:\s*(\d+)\.\.\s*(\d+):\s*(\d+):',line)
        if m:
            start,end,length=map(int,m.groups())
            if length >= 8: extents.append((start,end,length))
    if extents:
        start,end,length=extents[0]
        ranges.append({"path":item["path"],"start":start+max(0,((length-8)//2)),"length":8})
if not ranges: raise SystemExit("could not locate repository file extents to damage")
with open(damage_path,'w') as f: json.dump(ranges,f,indent=2)
print(f"[repo-test] Baseline: {len(files)} regular files, {sum(x['size'] for x in files)} bytes")
print(f"[repo-test] Injecting {len(ranges)} unreadable 4 KiB file-data extents")
for x in ranges: print("[repo-test] damaged:",x["path"])
PY

sectors=$(blockdev --getsz "$loop")
python3 - "$loop" "$sectors" "$tmp/dm.table" "$tmp/damage.json" <<'PY'
import json,sys
dev,sectors,out,damage=sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]
ranges=sorted((x["start"],x["length"]) for x in json.load(open(damage)))
cursor=0
lines=[]
for start,length in ranges:
    if start < cursor or start+length > sectors: raise SystemExit("invalid/overlapping fault extent")
    if start>cursor: lines.append(f"{cursor} {start-cursor} linear {dev} {cursor}")
    lines.append(f"{start} {length} error")
    cursor=start+length
if cursor<sectors: lines.append(f"{cursor} {sectors-cursor} linear {dev} {cursor}")
open(out,'w').write("\n".join(lines)+"\n")
PY

umount "$mnt"
mounted=0
losetup -d "$loop"
loop=""
loop=$(losetup --find --show --read-only "$image")
dmsetup create "$dm" --table "$(cat "$tmp/dm.table")"
source_dev="/dev/mapper/$dm"

mount -t tmpfs -o size=3G,mode=0755 tmpfs "$dest_root"
tmpfs_mounted=1
mkdir -p "$dest_root/recovered" "$dest_root/extracted"
echo "[techBrute] Inventory:"
"$TECHBRUTE_BIN" inventory
echo "[techBrute] Advanced device diagnostics:"
"$TECHBRUTE_BIN" report "$source_dev"
echo "[techBrute] Running techBrute's own imaging command:"
printf 'RECOVER\nSKIP\n' | env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" rescue-image "$source_dev" "$dest_root/recovered/tde.img"
echo "[techBrute] Session status:"
"$TECHBRUTE_BIN" status "$dest_root/recovered/tde.img"
echo "[techBrute] Structure-aware recovery:"
printf 'STRUCTURE\n' | env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" structure-rescue "$dest_root/recovered/tde.img" "$dest_root/extracted" allocated

python3 - "$dest_root/extracted/tDE" "$tmp/baseline.json" "$tmp/damage.json" "$repo_commit" <<'PY'
import hashlib,json,os,sys
recovered,baseline_path,damage_path,commit=sys.argv[1:]
baseline=json.load(open(baseline_path))
damaged={x["path"] for x in json.load(open(damage_path))}
exact=partial=missing=0
mismatches=[]
for item in baseline:
    path=os.path.join(recovered,item["path"])
    if not os.path.isfile(path):
        missing+=1; mismatches.append((item["path"],"MISSING")); continue
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    if h.hexdigest()==item["sha256"]: exact+=1
    else: partial+=1; mismatches.append((item["path"],"HASH_MISMATCH"))
total=len(baseline)
report={"repository":"techmediaYT/techDesktopEnvironment","commit":commit,
 "baseline_files":total,"exact_hash_matches":exact,"hash_mismatches":partial,
 "missing_files":missing,"injected_damaged_files":len(damaged),
 "damaged_file_paths":sorted(damaged),
 "file_integrity_percent":round(100*exact/total,2) if total else 0,
 "mismatches":mismatches}
print(json.dumps(report,indent=2))
if total==0: raise SystemExit("empty tDE repository baseline")
if exact==0: raise SystemExit("techBrute recovered no byte-identical repository files")
if exact < total*0.50: raise SystemExit("less than 50% of repository files recovered byte-identically")
if not partial: raise SystemExit("fault injection did not produce observable file corruption")
print(f"PASS: {exact}/{total} repository files recovered byte-identically; {partial} differ; {missing} missing.")
PY
