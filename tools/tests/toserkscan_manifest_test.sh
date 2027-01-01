#!/usr/bin/env bash
set -Eeuo pipefail
trap 'status=$?; echo "tOSERK manifest regression test failed at line ${LINENO} (exit ${status})" >&2' ERR

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
scanner="${1:?usage: toserkscan_manifest_test.sh /path/to/toserkscan}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
keys="$tmp/keys"
out="$tmp/release"
mkdir -p "$root/etc" "$root/usr/bin" "$root/usr/lib/tos" "$root/var/lib/tos" "$keys" "$out"
printf 'ID=tos\n' > "$root/etc/tos-release"
printf '#!/bin/sh\nexit 0\n' > "$root/usr/bin/techconfig"
printf 'runtime\n' > "$root/var/lib/tos/runtime-state"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$keys/release-private.pem" >/dev/null 2>&1
openssl pkey -in "$keys/release-private.pem" -pubout -out "$keys/release-public.pem" >/dev/null 2>&1

bash "$repo_root/tools/toserkscan-manifest" \
  --root "$root" \
  --private-key "$keys/release-private.pem" \
  --public-key "$keys/release-public.pem" \
  --output-manifest "$out/integrity.manifest.json" \
  --inventory-root usr/bin \
  --inventory-root var/lib/tos \
  --critical usr/bin/techconfig \
  --mutable var/lib/tos/runtime-state

openssl dgst -sha256 -verify "$keys/release-public.pem" \
  -signature "$out/integrity.manifest.json.sig" "$out/integrity.manifest.json"
jq -e '
  .format == 2 and
  (.critical_paths == ["usr/bin/techconfig"]) and
  (.mutable_paths == ["var/lib/tos/runtime-state"]) and
  ([.files[] | select(.path == "usr/bin/techconfig" and .critical == true)] | length == 1) and
  ([.files[] | select(.path == "var/lib/tos/runtime-state")] | length == 0)
' "$out/integrity.manifest.json" >/dev/null

install -m 0644 "$out/integrity.manifest.json" "$root/usr/lib/tos/integrity.manifest.json"
install -m 0644 "$out/integrity.manifest.json.sig" "$root/usr/lib/tos/integrity.manifest.sig"
expect_critical() {
  local expression="$1" json rc
  set +e
  json="$("$scanner" --identify-root "$root" --public-key "$keys/release-public.pem" --json)"
  rc=$?
  set -e
  if [[ $rc -ne 3 ]]; then
    printf '%s\n' "$json" >&2
    echo "Expected scanner exit status 3 for a critical integrity result; got $rc" >&2
    exit 1
  fi
  jq -e "$expression" <<<"$json" >/dev/null
}

set +e
healthy_json="$("$scanner" --identify-root "$root" --public-key "$keys/release-public.pem" --json)"
healthy_rc=$?
set -e
if [[ $healthy_rc -ne 0 ]] || ! jq -e '.integrity_status == "healthy" and .recommended_mode == "manual-maintenance"' <<<"$healthy_json" >/dev/null; then
  printf '%s\n' "$healthy_json" >&2
  echo "Healthy signed-manifest assessment failed (exit=$healthy_rc)." >&2
  exit 1
fi

# Replace a signed critical payload with a symlink after signing. The scanner
# must reject the payload without following the link or hashing its target.
mv "$root/usr/bin/techconfig" "$root/usr/bin/techconfig.real"
ln -s techconfig.real "$root/usr/bin/techconfig"
expect_critical '.integrity_status == "critical" and
                  any(.integrity_checks[]; .name == "usr/bin/techconfig" and .status == "critical")'
rm "$root/usr/bin/techconfig"
mv "$root/usr/bin/techconfig.real" "$root/usr/bin/techconfig"

# Manifest and detached signature are also opened without following symlinks.
mv "$root/usr/lib/tos/integrity.manifest.json" "$root/usr/lib/tos/integrity.manifest.real"
ln -s integrity.manifest.real "$root/usr/lib/tos/integrity.manifest.json"
expect_critical '.integrity_status == "critical"'
rm "$root/usr/lib/tos/integrity.manifest.json"
mv "$root/usr/lib/tos/integrity.manifest.real" "$root/usr/lib/tos/integrity.manifest.json"

mv "$root/usr/lib/tos/integrity.manifest.sig" "$root/usr/lib/tos/integrity.manifest.sig.real"
ln -s integrity.manifest.sig.real "$root/usr/lib/tos/integrity.manifest.sig"
expect_critical '.integrity_status == "critical"'
rm "$root/usr/lib/tos/integrity.manifest.sig"
mv "$root/usr/lib/tos/integrity.manifest.sig.real" "$root/usr/lib/tos/integrity.manifest.sig"

# The externally supplied trust key must also be a regular non-symlink file.
mv "$keys/release-public.pem" "$keys/release-public.real"
ln -s release-public.real "$keys/release-public.pem"
expect_critical '.integrity_status == "critical" and
                  any(.integrity_checks[]; .name == "manifest_trust" and .status == "critical")'
rm "$keys/release-public.pem"
mv "$keys/release-public.real" "$keys/release-public.pem"

# An unlisted symlinked directory inside a protected inventory root is critical.
mkdir -p "$tmp/outside-inventory"
printf 'outside\\n' > "$tmp/outside-inventory/unlisted"
ln -s "$tmp/outside-inventory" "$root/usr/bin/unexpected-directory"
expect_critical '.integrity_status == "critical" and
                  any(.integrity_checks[]; .name == "closed_world_inventory" and .status == "critical")'
rm "$root/usr/bin/unexpected-directory"

# A correctly signed but unsupported manifest version is still untrusted.
cp "$root/usr/lib/tos/integrity.manifest.json" "$tmp/manifest-v2.json"
cp "$root/usr/lib/tos/integrity.manifest.sig" "$tmp/manifest-v2.sig"
jq '.format = 3' "$tmp/manifest-v2.json" > "$root/usr/lib/tos/integrity.manifest.json"
openssl dgst -sha256 -sign "$keys/release-private.pem" \
  -out "$root/usr/lib/tos/integrity.manifest.sig" "$root/usr/lib/tos/integrity.manifest.json"
expect_critical '.integrity_status == "critical" and
                  any(.integrity_checks[]; .name == "manifest_format" and .status == "critical")'
cp "$tmp/manifest-v2.json" "$root/usr/lib/tos/integrity.manifest.json"
cp "$tmp/manifest-v2.sig" "$root/usr/lib/tos/integrity.manifest.sig"

# A signed manifest containing an empty relative path must be rejected cleanly.
jq '.files += [{"path":"","sha256":"'$(printf '0%.0s' {1..64})'","critical":true}]' \
  "$root/usr/lib/tos/integrity.manifest.json" > "$tmp/empty-path.json"
cp "$tmp/empty-path.json" "$root/usr/lib/tos/integrity.manifest.json"
openssl dgst -sha256 -sign "$keys/release-private.pem" \
  -out "$root/usr/lib/tos/integrity.manifest.sig" "$root/usr/lib/tos/integrity.manifest.json"
expect_critical '.integrity_status == "critical" and
                  any(.integrity_checks[]; .name == "manifest_entry" and .status == "critical")'

# An unexpected symlink must prevent manifest creation.
ln -s /etc/passwd "$root/usr/bin/unexpected-link"
if bash "$repo_root/tools/toserkscan-manifest" \
  --root "$root" --private-key "$keys/release-private.pem" \
  --public-key "$keys/release-public.pem" \
  --output-manifest "$out/should-not-exist.json" \
  --inventory-root usr/bin --critical usr/bin/techconfig; then
  echo "Expected symlink inventory rejection" >&2
  exit 1
fi
[[ ! -e "$out/should-not-exist.json" && ! -e "$out/should-not-exist.json.sig" ]]

# A critical file omitted from the build tree must fail.
rm "$root/usr/bin/techconfig"
if bash "$repo_root/tools/toserkscan-manifest" \
  --root "$root" --private-key "$keys/release-private.pem" \
  --public-key "$keys/release-public.pem" \
  --output-manifest "$out/missing-critical.json" \
  --inventory-root usr/bin --critical usr/bin/techconfig; then
  echo "Expected missing critical file rejection" >&2
  exit 1
fi
[[ ! -e "$out/missing-critical.json" && ! -e "$out/missing-critical.json.sig" ]]

echo "tOSERK manifest generator tests passed"
