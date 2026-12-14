#!/bin/sh
set -eu
if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
    echo "Usage: $0 PROJECT_ROOT armv7hf|aarch64 [cross-prefix] [openssl-platform]" >&2
    exit 2
fi
root=$(CDPATH='' cd "$1" && pwd)
target=$2
prefix=${3:-}
platform=${4:-}
# 工具链默认取 /opt 下的 Linaro 工具。
case "$target" in
    armv7hf)
        [ -z "$prefix" ] && prefix=/opt/gcc-linaro-7.5.0-2019.12-x86_64_arm-linux-gnueabihf/bin/arm-linux-gnueabihf-
        [ -z "$platform" ] && platform=linux-armv4
        ;;
    aarch64)
        [ -z "$prefix" ] && prefix=/opt/gcc-linaro-7.4.1-2019.02-x86_64_aarch64-linux-gnu/bin/aarch64-linux-gnu-
        [ -z "$platform" ] && platform=linux-aarch64
        ;;
    *)
        echo "Unknown target: $target (expected armv7hf or aarch64)" >&2
        exit 2
        ;;
esac
for tool in gcc g++; do
    command -v "${prefix}$tool" >/dev/null || { echo "Missing compiler: ${prefix}$tool" >&2; exit 2; }
    triple=$("${prefix}$tool" -dumpmachine)
    case "$target:$triple" in
        armv7hf:arm*-linux-gnueabihf|aarch64:aarch64*-linux-gnu) ;;
        *) echo "Compiler target $triple does not match $target" >&2; exit 2 ;;
    esac
done
base=$("${prefix}g++" -print-sysroot)
[ -n "$base" ] && [ -d "$base" ] || { echo "Compiler has no usable target sysroot" >&2; exit 2; }
base=$(CDPATH='' cd "$base" && pwd -P)
[ "$base" != / ] || { echo "Refusing host root as cross sysroot" >&2; exit 2; }
area="$root/build-cross/$target"
mkdir -p "$area/sysroot" "$area/openssl-src" "$area/json-c-src"
if [ ! -e "$area/sysroot/usr/lib/libssl.a" ]; then
cp -as "$base/." "$area/sysroot/"
tar -xf "$root/third_party/sources/openssl.tar.gz" --strip-components=1 -C "$area/openssl-src"
tar -xf "$root/third_party/sources/json-c.tar.xz" --strip-components=1 -C "$area/json-c-src"
(
 cd "$area/openssl-src"
 perl Configure "$platform" no-shared no-tests no-legacy no-module --cross-compile-prefix="$prefix" --prefix=/usr --libdir=lib --openssldir=/etc/ssl
 make -j 4 build_libs
 make install_dev DESTDIR="$area/sysroot"
)
fi
cmake -S "$area/json-c-src" -B "$area/json-build" -G Ninja -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_C_COMPILER="${prefix}gcc" -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF
cmake --build "$area/json-build" -j 2
DESTDIR="$area/sysroot" cmake --install "$area/json-build"
cmake -S "$root" -B "$area/studio" -G Ninja -DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/linux-target.cmake" \
    -DERS_TARGET_ARCH="$target" -DERS_CROSS_PREFIX="$prefix" -DERS_TARGET_SYSROOT="$area/sysroot" \
    -DCMAKE_BUILD_TYPE=Release -DSTUDIO_HOST=OFF -DBUILD_TESTING=OFF -DOPENSSL_USE_STATIC_LIBS=TRUE
cmake --build "$area/studio" -j 4
file "$area/studio/device-agent"
