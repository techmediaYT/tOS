#!/usr/bin/env bash
set -euo pipefail

scanner="$1"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

make_root() {
  local root="$1" id="$2" name="$3"
  mkdir -p "$root/etc"
  printf 'ID=%s\nNAME="%s"\nPRETTY_NAME="%s"\n' "$id" "$name" "$name" > "$root/etc/os-release"
}

make_root "$tmp/ubuntu" ubuntu "Ubuntu"
out="$("$scanner" --identify-root "$tmp/ubuntu" --json)"
grep -q '"is_tos": false' <<<"$out"
grep -q '"is_tde": false' <<<"$out"
grep -q '"reinstall_available": false' <<<"$out"
grep -q 'Reinstall unavailable' <<<"$out"

make_root "$tmp/fedora-tde" fedora "Fedora Linux"
mkdir -p "$tmp/fedora-tde/var/lib"
touch "$tmp/fedora-tde/var/lib/techde-baked"
out="$("$scanner" --identify-root "$tmp/fedora-tde" --json)"
grep -q '"is_tde": true' <<<"$out"
grep -q '"is_tos": false' <<<"$out"
grep -q '"reinstall_available": false' <<<"$out"

make_root "$tmp/debian-tde" debian "Debian GNU/Linux"
mkdir -p "$tmp/debian-tde/usr/share/wayland-sessions"
cat > "$tmp/debian-tde/usr/share/wayland-sessions/techcompositor.desktop" <<'EOF'
[Desktop Entry]
Name=techDE
EOF
out="$("$scanner" --identify-root "$tmp/debian-tde" --json)"
grep -q '"is_tde": true' <<<"$out"
grep -q '"reinstall_available": false' <<<"$out"

echo "Native tOSERK scanner identification tests passed."
