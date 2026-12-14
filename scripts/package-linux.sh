#!/bin/bash
# Build a type-2 AppImage using a verified x86_64 runtime and local Qt installation.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
build=$(realpath "${1:-$root/build-verify}")
runtime=${APPIMAGE_RUNTIME:-}
if [[ -z $runtime ]]; then
    for file in "$HOME"/.cache/electron-builder/appimage-12.0.1/*/runtime-x64; do
        if [[ -f $file ]]; then runtime=$file; break; fi
    done
fi
if [[ ! -f $runtime ]]; then echo "Set APPIMAGE_RUNTIME to an x86_64 type-2 runtime" >&2; exit 1; fi
digest=${APPIMAGE_RUNTIME_SHA256:-24da8e0e149b7211cbfb00a545189a1101cb18d1f27d4cfc1895837d2c30bc30}
printf '%s  %s\n' "$digest" "$runtime" | sha256sum -c -
work=$(mktemp -d "$build/appimage.XXXXXXXX")
dir=$work/HostStudio.AppDir
out=$build/Host-Studio-x86_64.AppImage
plugins=${QT_PLUGIN_ROOT:-$(qmake6 -query QT_INSTALL_PLUGINS)}
mkdir -p "$dir/usr/"{bin,lib,plugins,share/licenses} "$dir/usr/share/applications"
cp "$root/deploy/host-studio."{desktop,svg} "$dir"
cd "$dir"
cp host-studio.desktop usr/share/applications/
ln -s host-studio.svg .DirIcon
cp "$build/host-studio" usr/bin/
cp "$root/third_party/libvterm/LICENSE" usr/share/licenses/libvterm.txt
if [[ -d /usr/share/licenses/qt6-base ]]; then cp -r /usr/share/licenses/qt6-base usr/share/licenses/; fi
printf '[Paths]\nPrefix=..\nPlugins=plugins\n' >usr/bin/qt.conf
for plugin in platforms/libqxcb.so platforms/libqoffscreen.so tls/libqopensslbackend.so sqldrivers/libqsqlite.so; do
    mkdir -p "usr/plugins/${plugin%/*}"
    cp "$plugins/$plugin" "usr/plugins/$plugin"
done
if [[ -f $plugins/platforms/libqwayland.so ]]; then
    cp "$plugins/platforms/libqwayland.so" usr/plugins/platforms/
    for group in "$plugins"/wayland-*; do
        if [[ -d $group ]]; then cp -r "$group" usr/plugins/; fi
    done
fi
ldd usr/bin/host-studio usr/plugins/*/*.so >"$work/dependencies"
if grep 'not found' "$work/dependencies"; then exit 1; fi
while read -r name path; do
    case "$name" in
        /*|libc.so.*|libm.so.*|libpthread.so.*|libdl.so.*|librt.so.*|libresolv.so.*|libutil.so.*|libGL*|libOpenGL*|libEGL*|libdrm*|libgbm*) continue ;;
    esac
    cp -L "$path" "usr/lib/$name"
done < <(awk '$2=="=>" && $3~/^\// && !seen[$1]++ {print $1,$3}' "$work/dependencies")
cat >AppRun <<'RUN'
#!/bin/sh
set -eu
dir=$(CDPATH='' cd "$(dirname "$0")" && pwd)
export LD_LIBRARY_PATH="$dir/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export QT_PLUGIN_PATH="$dir/usr/plugins"
unset QT_QPA_PLATFORM_PLUGIN_PATH
exec "$dir/usr/bin/host-studio" "$@"
RUN
chmod 755 AppRun
mksquashfs . "$work/fs" -comp gzip -noappend -all-root -no-progress -processors 3 >"$work/squash.log"
cat "$runtime" "$work/fs" >"$work/image"
chmod 755 "$work/image"
[[ $("$work/image" --appimage-offset) == "$(stat -c %s "$runtime")" ]]
cd "$work"
./image --appimage-extract >extract.log
mkdir home
HOME=$work/home XDG_DATA_HOME=$work/home/data XDG_CONFIG_HOME=$work/home/config QT_QPA_PLATFORM=offscreen \
    timeout 15 ./squashfs-root/AppRun --self-test
mv image "$out"
sha256sum "$out" >"$out.sha256"
cat "$out.sha256"
