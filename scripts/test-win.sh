#!/bin/sh
# Verify a fresh deployment, with only the offscreen test plugin and harness added.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
qt=${STUDIO_QT_WINDOWS_DIR:-"$root/build-cross/qt-win"}
agent=${1:-"$root/build-verify/device-agent"}
stage=$(mktemp -d "$root/build-cross/test-win.XXXXXXXX")
mkdir "$stage/tests" "$stage/deploy"
cp "$root/tests/integration.py" "$root/tests/wire.py" "$root/tests/transfer_contract.py" \
    "$root/tests/monitor_reference.py" "$stage/tests/"
cp "$root/deploy/agent.json" "$stage/deploy/"
cp "$agent" "$stage/device-agent"
(cd "$stage" && cmake -E tar xf "$root/build-cross/Host-Studio-win64.zip")
app="$stage/Host-Studio"
cp "$root/build-cross/windows-x64/host-connection-test.exe" "$app/"
cp "$qt/plugins/platforms/qoffscreen.dll" "$app/platforms/"
# Keep the disposable Wine registry and generated credentials in this run only.
export TMPDIR="$stage" PYTHONDONTWRITEBYTECODE=1
export WINEPREFIX="$stage/wine-validation" WINEDEBUG=-all WINEDLLOVERRIDES='mscoree,mshtml=' STUDIO_HOST_RUNNER=wine
QT_QPA_PLATFORM=offscreen wine "$app/host-studio.exe" --self-test >"$stage/startup.log" 2>&1 || { cat "$stage/startup.log"; exit 1; }
echo "Wine x64 startup passed"
for scale in 1 1.5 2; do
    QT_SCALE_FACTOR=$scale python3 "$stage/tests/integration.py" "$stage/device-agent" \
        "$(command -v openssl)" "$app/host-connection-test.exe" >"$stage/scale-$scale.log" 2>&1 || {
            tail -20 "$stage/scale-$scale.log"
            exit 1
        }
    echo "Wine x64 scale $scale passed"
done
