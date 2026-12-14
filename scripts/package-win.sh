#!/bin/sh
# Cross-deploy Qt using a private Wine prefix and the matching MinGW runtime.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
qt=${STUDIO_QT_WINDOWS_DIR:-"$root/build-cross/qt-win"}
prefix=${STUDIO_MINGW_PREFIX:-/opt/xpack-mingw-w64-gcc-15.2.0-2/bin/x86_64-w64-mingw32-}
runtime=$(dirname "$prefix")/../x86_64-w64-mingw32
export WINEPREFIX="$root/build-cross/wine-validation" WINEDEBUG=-all WINEDLLOVERRIDES='mscoree,mshtml='
build="$root/build-cross/windows-x64"
stage=$(mktemp -d "$root/build-cross/package-win.XXXXXXXX")
app="$stage/Host-Studio"
mkdir "$app"
cp "$build/host-studio.exe" "$app/"
cp "$runtime/lib/libstdc++-6.dll" "$runtime/lib/libgcc_s_seh-1.dll" "$runtime/bin/libwinpthread-1.dll" "$app/"
export WINEPATH=$(winepath -w "$app")\;$(winepath -w "$qt/bin")
wine "$qt/bin/windeployqt.exe" --release --no-compiler-runtime --no-translations --no-opengl-sw \
    --qtpaths "$(winepath -w "$qt/bin/qtpaths.exe")" --include-plugins qsqlite,qschannelbackend \
    "$(winepath -w "$app/host-studio.exe")"
for lib in Qt6Core Qt6Gui Qt6Widgets Qt6Sql Qt6Network platforms/qwindows sqldrivers/qsqlite tls/qschannelbackend; do
    test -s "$app/$lib.dll" || { echo "Missing $lib.dll" >&2; exit 1; }
done
cp "$root/third_party/libvterm/LICENSE" "$app/LICENSE-libvterm.txt"
cmake "-DSTUDIO_DOCS_STAGE=$app" -P "$root/cmake/StudioDocumentation.cmake"
(cd "$stage" && cmake -E tar cf Host-Studio-win64.zip --format=zip Host-Studio)
mv "$stage/Host-Studio-win64.zip" "$root/build-cross/"
echo "$app"
