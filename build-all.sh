#!/usr/bin/env bash
# Build release artifacts on Linux x86_64. No network access or publication.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd "$root"

usage() {
    cat <<'HELP'
用法：./build-all.sh [all | linux | win64 | armv7hf | aarch64] [--check]
默认构建全部平台。linux 包含 Host AppImage 和 x86_64 Agent。
--check 仅检查工具和离线输入。成功后在 build-release/binaries/ 取包。
HELP
}
fail() { echo "错误：$*" >&2; exit 1; }
target=
check=0
for arg in "$@"; do
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        --check) check=1 ;;
        all|linux|win64|armv7hf|aarch64)
            [[ -z $target ]] || fail '请选择一个目标或使用 all'
            target=$arg ;;
        *) usage >&2; exit 2 ;;
    esac
done
target=${target:-all}
selected() { [[ $target == all || $target == "$1" ]]; }
[[ $(uname -sm) == 'Linux x86_64' ]] || fail '请在 Linux x86_64 构建机运行'
need() {
    local tool
    for tool; do command -v "$tool" >/dev/null || fail "缺少工具 $tool"; done
}
vendor() {
    local file="third_party/sources/$1" hash
    [[ -f $file ]] || fail "缺少 $file，请按 docs/review/vendor-inputs.sha256 补齐离线包"
    hash=$(awk -v f="$file" '$2==f {print $1}' docs/review/vendor-inputs.sha256)
    printf '%s  %s\n' "$hash" "$file" | sha256sum -c -
}
need cmake sha256sum flock
if selected linux; then
    need ninja c++ cc pkg-config mksquashfs ldd readelf tar gzip
    [[ -n ${QT_PLUGIN_ROOT:-} ]] || need qmake6
    if [[ -z ${APPIMAGE_RUNTIME:-} ]]; then
        for runtime in "$HOME"/.cache/electron-builder/appimage-12.0.1/*/runtime-x64; do
            if [[ -f $runtime ]]; then export APPIMAGE_RUNTIME="$runtime"; break; fi
        done
    fi
    [[ -f ${APPIMAGE_RUNTIME:-} ]] || fail '请设置 APPIMAGE_RUNTIME 指向 x64 Type 2 runtime'
    printf '%s  %s\n' "${APPIMAGE_RUNTIME_SHA256:-24da8e0e149b7211cbfb00a545189a1101cb18d1f27d4cfc1895837d2c30bc30}" "$APPIMAGE_RUNTIME" | sha256sum -c -
fi
armv7hf_prefix=${ARMV7HF_PREFIX:-/opt/gcc-linaro-7.5.0-2019.12-x86_64_arm-linux-gnueabihf/bin/arm-linux-gnueabihf-}
aarch64_prefix=${AARCH64_PREFIX:-/opt/gcc-linaro-7.4.1-2019.02-x86_64_aarch64-linux-gnu/bin/aarch64-linux-gnu-}
if selected armv7hf || selected aarch64; then
    need perl make ninja file readelf tar gzip
    vendor openssl.tar.gz
    vendor json-c.tar.xz
    for arch in armv7hf aarch64; do
        selected "$arch" || continue
        var=${arch}_prefix
        need "${!var}gcc" "${!var}g++"
    done
fi
if selected win64; then
    mingw=${STUDIO_MINGW_PREFIX:-/opt/xpack-mingw-w64-gcc-15.2.0-2/bin/x86_64-w64-mingw32-}
    need wine winepath "${mingw}gcc" "${mingw}g++" "${mingw}ar"
    if [[ -z ${STUDIO_QT_WINDOWS_DIR:-} ]]; then
        need 7z
        vendor qt-win-base.7z
    else
        [[ -f $STUDIO_QT_WINDOWS_DIR/bin/windeployqt.exe ]] || fail '请检查 STUDIO_QT_WINDOWS_DIR'
    fi
fi
if ((check)); then echo '基础工具及离线输入检查通过'; exit 0; fi

out=$root/build-release
mkdir -p "$out"
exec 9>"$out/build.lock"
flock -n 9 || fail '已有构建正在运行'
[[ ! -e $out/binaries || -L $out/binaries ]] || fail 'binaries 已存在且不是符号链接'
run=$(mktemp -d "$out/run.XXXXXXXX")
packages=$run/packages
mkdir "$packages"
step() {
    local label=$1
    shift
    echo "正在执行 $label，日志 $run/$label.log"
    "$@" >"$run/$label.log" 2>&1 || { tail -40 "$run/$label.log" >&2; fail "$label 失败"; }
}
agent() {
    local arch=$1 build=$2
    step "install-$arch" cmake --install "$build" --prefix "$run/$arch"
    step "package-$arch" sh scripts/package-agent.sh "$arch" "$run/$arch/bin/device-agent" "$run"
    (cd "$run" && sha256sum -c "device-agent-$arch.tar.gz.sha256")
    mv "$run/device-agent-$arch.tar.gz" "$packages/"
}
if selected linux; then
    build=$root/build-release/native
    step configure cmake -S . -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
    step linux cmake --build "$build" -j4
    agent x86_64 "$build"
    step appimage bash scripts/package-linux.sh "$build"
    cp "$build/Host-Studio-x86_64.AppImage" "$packages/"
fi
for arch in armv7hf aarch64; do
    selected "$arch" || continue
    var=${arch}_prefix
    step "$arch" sh scripts/build-target.sh "$root" "$arch" "${!var}"
    agent "$arch" "$root/build-cross/$arch/studio"
done
if selected win64; then
    if [[ -z ${STUDIO_QT_WINDOWS_DIR:-} ]]; then
        export STUDIO_QT_WINDOWS_DIR="$run/qt-win"
        step qt-win 7z x -y "-o$STUDIO_QT_WINDOWS_DIR" third_party/sources/qt-win-base.7z
    fi
    step win64 sh scripts/build-win.sh
    step zip sh scripts/package-win.sh
    cp build-cross/Host-Studio-win64.zip "$packages/"
fi
(cd "$packages" && sha256sum -- * >SHA256SUMS && sha256sum -c SHA256SUMS)
ln -s "$(basename "$run")/packages" "$run/latest"
mv -Tf "$run/latest" "$out/binaries"
echo "完成：$out/binaries/ （本次目录 $packages）"
