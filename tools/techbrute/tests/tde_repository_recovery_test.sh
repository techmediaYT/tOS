#!/usr/bin/env bash
# End-to-end multi-pass techBrute test using a real tDE checkout.
# Faults are injected only into a disposable ext4 image via loop + device-mapper.
set -Eeuo pipefail
TECHBRUTE_BIN=$(printenv TECHBRUTE_BIN 2>/dev/null || true)
TDE_REPO=$(printenv TDE_REPO 2>/dev/null || true)
DIFF_OUTPUT=$(printenv DIFF_OUTPUT 2>/dev/null || true)
for tool in mkfs.ext4 mount umount losetup dmsetup blockdev filefrag python3 findmnt; do
  command -v "$tool" >/dev/null || { echo "missing repository-test dependency: $tool" >&2; exit 77; }
done
[[ -n "$TECHBRUTE_BIN" && -x "$TECHBRUTE_BIN" ]] || { echo "set TECHBRUTE_BIN to the built techbrute binary" >&2; exit 77; }
[[ -n "$TDE_REPO" && -d "$TDE_REPO" ]] || { echo "set TDE_REPO to the tDE checkout" >&2; exit 77; }
[[ -n "$DIFF_OUTPUT" ]] || { echo "set DIFF_OUTPUT to a persistent artifact directory" >&2; exit 77; }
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
mkdir -p "$mnt" "$dest_root" "$DIFF_OUTPUT/mismatches"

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

# Hash baseline is recorded before damage, but the pristine checkout is not
# passed to techBrute. It is read again only by the post-recovery comparator.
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
# Prepare three device-mapper tables. The same dm device is reloaded in place,
# preserving its major:minor identity so techBrute can validate resume identity.
python3 - "$loop" "$sectors" "$tmp" "$tmp/damage.json" <<'PY'
import json,sys
dev,sectors,out,damage=sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]
ranges=sorted((x["start"],x["length"]) for x in json.load(open(damage)))
def table_for(active):
    cursor=0; lines=[]
    for start,length in active:
        if start<cursor or start+length>sectors: raise SystemExit("invalid/overlapping fault extent")
        if start>cursor: lines.append(f"{cursor} {start-cursor} linear {dev} {cursor}")
        lines.append(f"{start} {length} error")
        cursor=start+length
    if cursor<sectors: lines.append(f"{cursor} {sectors-cursor} linear {dev} {cursor}")
    return "\n".join(lines)+"\n"
open(out+"/table-full","w").write(table_for(ranges))
# Leave only the last quarter of injected ranges failing on pass group 2.
remaining=max(1,len(ranges)//4)
open(out+"/table-partial","w").write(table_for(ranges[-remaining:]))
open(out+"/table-healthy","w").write(table_for([]))
print(f"[repo-test] Pass 1: {len(ranges)} damaged extents")
print(f"[repo-test] Pass group 2: {remaining} extents remain damaged")
print("[repo-test] Pass group 3: all injected extents readable")
PY

umount "$mnt"
mounted=0
losetup -d "$loop"
loop=""
loop=$(losetup --find --show --read-only "$image")
dmsetup create "$dm" --table "$(cat "$tmp/table-full")"
source_dev="/dev/mapper/$dm"

mount -t tmpfs -o size=3G,mode=0755 tmpfs "$dest_root"
tmpfs_mounted=1
mkdir -p "$dest_root/recovered" "$dest_root/extracted"
echo "[techBrute] Inventory:"
"$TECHBRUTE_BIN" inventory
echo "[techBrute] Advanced device diagnostics:"
"$TECHBRUTE_BIN" report "$source_dev"
echo "[techBrute] Pass group 1/3: create image and persistent mapfile (low-stress first pass)"
printf 'RECOVER\nSKIP\n' | env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" rescue-image "$source_dev" "$dest_root/recovered/tde.img"
"$TECHBRUTE_BIN" status "$dest_root/recovered/tde.img"

echo "[repo-test] Releasing most simulated bad extents; retaining one quarter."
dmsetup suspend "$dm"
dmsetup reload "$dm" --table "$(cat "$tmp/table-partial")"
dmsetup resume "$dm"
echo "[techBrute] Pass group 2/3: resume same image/mapfile and run three retry passes"
printf 'RECOVER\nRETRY\n' | env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" resume "$source_dev" "$dest_root/recovered/tde.img"
"$TECHBRUTE_BIN" status "$dest_root/recovered/tde.img"

echo "[repo-test] Restoring all remaining simulated sectors."
dmsetup suspend "$dm"
dmsetup reload "$dm" --table "$(cat "$tmp/table-healthy")"
dmsetup resume "$dm"
echo "[techBrute] Pass group 3/3: resume same image/mapfile and run three final retry passes"
printf 'RECOVER\nRETRY\n' | env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" resume "$source_dev" "$dest_root/recovered/tde.img"
"$TECHBRUTE_BIN" status "$dest_root/recovered/tde.img"

echo "[techBrute] Structure-aware recovery from the final image:"
printf 'STRUCTURE\n' | env TECHBRUTE_TEST_MODE=1 "$TECHBRUTE_BIN" structure-rescue "$dest_root/recovered/tde.img" "$dest_root/extracted" allocated

# Post-recovery comparator: produce exact hashes, byte offsets, byte counts,
# text unified diffs, and binary hex windows. Never modify the source checkout.
python3 - "$TDE_REPO" "$dest_root/extracted/tDE" "$tmp/baseline.json" "$tmp/damage.json" "$repo_commit" "$DIFF_OUTPUT" <<'PY'
import difflib, hashlib, json, os, sys
original,recovered,baseline_path,damage_path,commit,out=sys.argv[1:]
baseline=json.load(open(baseline_path))
damaged={x["path"] for x in json.load(open(damage_path))}
os.makedirs(os.path.join(out,"mismatches"),exist_ok=True)
results=[]; exact=missing=0
for index,item in enumerate(baseline,1):
    rel=item["path"]; src=os.path.join(original,rel); dst=os.path.join(recovered,rel)
    if not os.path.isfile(dst):
        missing+=1
        results.append({"path":rel,"status":"MISSING","injected_damage":rel in damaged,
                        "original_size":item["size"],"original_sha256":item["sha256"]})
        continue
    a=open(src,"rb").read(); b=open(dst,"rb").read()
    sha_a=hashlib.sha256(a).hexdigest(); sha_b=hashlib.sha256(b).hexdigest()
    if sha_a==sha_b:
        exact+=1
        results.append({"path":rel,"status":"EXACT","injected_damage":rel in damaged,
                        "size":len(a),"sha256":sha_a})
        continue
    first=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
    differing=sum(x!=y for x,y in zip(a,b))+abs(len(a)-len(b))
    entry={"path":rel,"status":"HASH_MISMATCH","injected_damage":rel in damaged,
           "original_size":len(a),"recovered_size":len(b),
           "original_sha256":sha_a,"recovered_sha256":sha_b,
           "first_differing_byte":first,"differing_byte_count":differing}
    results.append(entry)
    stem=f"{index:03d}-{os.path.basename(rel)}"
    try:
        ta=a.decode("utf-8"); tb=b.decode("utf-8")
        if "\x00" not in ta and "\x00" not in tb:
            diff="".join(difflib.unified_diff(ta.splitlines(True),tb.splitlines(True),
                    fromfile="pristine/"+rel,tofile="recovered/"+rel,n=3))
            with open(os.path.join(out,"mismatches",stem+".diff"),"w",encoding="utf-8") as f:
                f.write(diff[:200000])
            entry["diff_file"]="mismatches/"+stem+".diff"
        else: raise UnicodeDecodeError("binary",b,0,1,"binary content")
    except (UnicodeDecodeError,UnicodeError):
        start=max(0,first-32); end=min(max(len(a),len(b)),first+96)
        with open(os.path.join(out,"mismatches",stem+".hex.txt"),"w") as f:
            f.write(f"first differing byte: {first}\n")
            f.write(f"original bytes [{start}:{min(end,len(a))}]: {a[start:end].hex(' ')}\n")
            f.write(f"recovered bytes [{start}:{min(end,len(b))}]: {b[start:end].hex(' ')}\n")
        entry["diff_file"]="mismatches/"+stem+".hex.txt"
total=len(baseline)
summary={"repository":"techmediaYT/techDesktopEnvironment","commit":commit,
 "baseline_files":total,"exact_hash_matches":exact,"hash_mismatches":total-exact-missing,
 "missing_files":missing,"injected_damaged_files":len(damaged),
 "damaged_file_paths":sorted(damaged),
 "file_integrity_percent":round(100*exact/total,2) if total else 0,
 "results":results}
with open(os.path.join(out,"summary.json"),"w") as f: json.dump(summary,f,indent=2)
with open(os.path.join(out,"summary.txt"),"w") as f:
    f.write(f"tDE commit: {commit}\nFiles: {total}; exact: {exact}; mismatched: {total-exact-missing}; missing: {missing}\n")
    for x in results:
        if x["status"]!="EXACT":
            f.write(f"{x['status']} injected={x.get('injected_damage',False)} {x['path']}\n")
            if "first_differing_byte" in x:
                f.write(f"  first differing byte={x['first_differing_byte']} differing bytes={x['differing_byte_count']}\n")
            if "diff_file" in x: f.write(f"  diff={x['diff_file']}\n")
print(json.dumps({k:v for k,v in summary.items() if k!="results"},indent=2))
for x in results:
    if x["status"]!="EXACT": print("[diff]",x["status"],"injected="+str(x.get("injected_damage",False)),x["path"],
        "offset="+str(x.get("first_differing_byte","n/a")),"changed="+str(x.get("differing_byte_count","n/a")))
if total==0: raise SystemExit("empty tDE repository baseline")
if exact!=total or missing:
    print(f"[repo-test] INCOMPLETE: {exact}/{total} files byte-identical; {total-exact-missing} mismatches; {missing} missing.")
    raise SystemExit(1)
print(f"PASS: all {total} repository files recovered byte-identically after multi-pass retries.")
PY
