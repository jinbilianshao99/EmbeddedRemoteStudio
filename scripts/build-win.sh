#!/bin/sh
# Cross-build the Qt Host and its connection check; never run the resulting EXEs.
set -eu
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
qt=${STUDIO_QT_WINDOWS_DIR:-"$root/build-cross/qt-win"}
prefix=${STUDIO_MINGW_PREFIX:-/opt/xpack-mingw-w64-gcc-15.2.0-2/bin/x86_64-w64-mingw32-}
dest="$root/build-cross/windows-x64"
for tool in gcc g++; do
    triple=$("${prefix}$tool" -dumpmachine)
    [ "$triple" = x86_64-w64-mingw32 ] || {
        echo "Expected a Windows x64 MinGW compiler, got: $triple" >&2
        exit 2
    }
done
# Use a native Qt 6 resource compiler for both binaries.
rcc=${STUDIO_QT_RCC:-}
if [ -z "$rcc" ]; then
    for tool in rcc6 /usr/lib/qt6/libexec/rcc /usr/lib/qt6/bin/rcc /usr/lib/qt6/rcc; do
        if command -v "$tool" >/dev/null; then rcc=$tool; break; fi
    done
fi
if [ -z "$rcc" ] || ! "$rcc" --version 2>&1 | grep -Eq 'rcc 6[.]'; then
    echo "Set STUDIO_QT_RCC to a native Qt 6 resource compiler" >&2
    exit 2
fi

mkdir -p "$dest"
work=$(mktemp -d "$dest/.build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
lists="$work/sources"
"${CMAKE:-cmake}" "-DSTUDIO_SOURCE_STAGE=$lists" -P "$root/cmake/StudioSources.cmake"
IFS= read -r schema < "$lists/HOST_SCHEMA"
"$rcc" --name migrations --no-compress "$root/$schema" -o "$work/qrc_migrations.cpp"

# Match the native targets: C11 libvterm, C++11 common, C++17 Qt. Numbered
# objects avoid basename collisions; each run starts with empty archives.
vterm="$root/third_party/libvterm"
archive() {
    group=$1
    library=$2
    shift 2
    while IFS= read -r source; do
        obj="$work/$group-$#.o"
        case "$group" in
            VTERM_SOURCES)
                "${prefix}gcc" -std=c11 -O2 -I"$vterm/include" -c "$root/$source" -o "$obj" ;;
            PROTOCOL_SOURCES)
                "${prefix}g++" -std=c++11 -O2 -DNDEBUG -Wall -Wextra -Werror -pedantic-errors \
                    -I"$root/common" -c "$root/$source" -o "$obj" ;;
        esac
        set -- "$@" "$obj"
    done < "$lists/$group"
    [ "$#" -gt 0 ] || { echo "Empty source inventory: $group" >&2; exit 2; }
    "${prefix}ar" rcs "$work/$library" "$@"
}
archive VTERM_SOURCES libstudio-vterm.a
archive PROTOCOL_SOURCES libstudio-protocol.a

compile() {
    entry=$1
    output=$2
    shift 2
    IFS= read -r source < "$lists/$entry"
    set -- "$@" "$root/$source"
    while IFS= read -r source; do
        set -- "$@" "$root/$source"
    done < "$lists/HOST_SHARED_SOURCES"
    "${prefix}g++" -std=c++17 -O2 -DNDEBUG -I"$root/common" -I"$qt/include" -I"$vterm/include" \
        -I"$qt/include/QtCore" -I"$qt/include/QtGui" -I"$qt/include/QtWidgets" \
        -I"$qt/include/QtNetwork" -I"$qt/include/QtSql" "$work/qrc_migrations.cpp" "$@" \
        "$work/libstudio-protocol.a" "$work/libstudio-vterm.a" -L"$qt/lib" \
        -lQt6Widgets -lQt6Network -lQt6Sql -lQt6Gui -lQt6Core -o "$work/$output"
}
compile HOST_ENTRY_SOURCE host-studio.exe -mwindows
compile CONNECTION_SOURCE host-connection-test.exe
# A failed compile must not mix a new desktop with an older test binary.
mv "$work/host-studio.exe" "$work/host-connection-test.exe" "$dest/"
