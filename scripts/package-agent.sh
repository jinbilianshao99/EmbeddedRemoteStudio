#!/bin/sh
# Offline Linux release check. Do not execute the candidate binary, even with ldd.
# cmake --install BUILD_DIR --prefix "$PWD/staging"
# sh scripts/package-agent.sh x86_64 staging/bin/device-agent release
set -eu
export LC_ALL=C
fail() { printf '%s\n' "$*" >&2; exit 2; }
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || fail "Usage: $0 armv7hf|aarch64|x86_64 STAGE/bin/device-agent [output-dir]"
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
arch=$1
binary=$2
dest=${3:-"$root/release"}
case "$arch" in
  armv7hf) class=ELF32; machine=ARM ;;
  aarch64) class=ELF64; machine=AArch64 ;;
  x86_64) class=ELF64; machine='Advanced Micro Devices X86-64' ;;
  *) fail "Unsupported Agent architecture: $arch" ;;
esac
[ -f "$binary" ] && [ ! -L "$binary" ] && [ -x "$binary" ] || fail "Expected a regular executable file: $binary"
mkdir -p -- "$dest"
dest=$(CDPATH='' cd "$dest" && pwd)
name=device-agent-$arch.tar.gz
work=$(mktemp -d "$dest/.agent-package.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
dir=$work/payload
mkdir "$dir" "$dir/bin" "$dir/config" "$dir/service" "$dir/scripts"
install -m 755 -- "$binary" "$dir/bin/device-agent"
cd "$dir"
file=bin/device-agent
reader=${READELF:-readelf}
"$reader" -h "$file" >"$work/header"
grep -Eq "Class:[[:space:]]+$class$" "$work/header" &&
grep -Eq "Machine:[[:space:]]+$machine$" "$work/header" &&
grep -Eq 'Data:.*little endian' "$work/header" &&
grep -Eq 'Type:[[:space:]]+(EXEC|DYN) .*([Ee]xecutable)' "$work/header" ||
    fail "ELF architecture or type does not match $arch"
grep -aqF 'config-check' "$file" || fail 'Missing Agent config-check marker'
"$reader" -A "$file" >"$work/attributes"
if [ "$arch" = armv7hf ]; then
    grep -Eq 'Tag_CPU_arch:[[:space:]]+v7$' "$work/attributes" &&
    grep -Eq 'Tag_ABI_VFP_args:[[:space:]]+VFP registers' "$work/attributes" ||
        fail 'Expected ARMv7 hard-float ABI'
fi
"$reader" -d "$file" >"$work/dynamic"
if grep -Eq '\((RUNPATH|RPATH)\)' "$work/dynamic"; then
    fail 'Package the installed binary (cmake --install BUILD_DIR --prefix STAGE), not a binary with RPATH/RUNPATH'
fi
"$reader" -l "$file" >"$work/segments"
"$reader" -V "$file" >"$work/versions"
{
    printf 'Architecture: %s\n' "$arch"
    cat "$work/header" "$work/attributes" "$work/segments"
    printf '\nShared library and symbol version requirements (not an on-board compatibility test)\n'
    cat "$work/dynamic" "$work/versions"
} >ABI.txt
# Explicit allowlist: no state directories, certificates, tokens or user profiles.
install -m 644 "$root/deploy/agent.json" config/agent.json
install -m 644 "$root/deploy/device-agent.service" service/device-agent.service
install -m 755 "$root/deploy/networkd-backend.py" scripts/networkd-backend.py
install -m 755 "$root/deploy/managed-backend.py" scripts/managed-backend.py
install -m 644 "$root/deploy/agent-package.md" README.md
sha256sum "$file" config/agent.json service/device-agent.service scripts/networkd-backend.py scripts/managed-backend.py ABI.txt README.md > SHA256SUMS
tar --sort=name --format=ustar --owner=0 --group=0 --numeric-owner --mtime=@0 \
    -cf "$work/agent.tar" bin config service scripts README.md ABI.txt SHA256SUMS
gzip -n -c "$work/agent.tar" >"$work/$name"
cd "$work"
sha256sum "$name" >"$name.sha256"
mv -f -- "$name" "$name.sha256" "$dest/"
printf '%s\n' "$dest/$name"
