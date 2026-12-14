"""Offline source ownership + MinGW command contract. No Windows tools or EXEs run."""
import argparse
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
LAYERS = ("common", "agent", "host")
INCLUDES = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]', re.MULTILINE)


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def check_includes(source, text):
    """Check direct, literal includes; this is not a C++ preprocessor."""
    layer = source.split("/")[0]
    for name in INCLUDES.findall(text):
        name = name.replace("\\", "/")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(source), name)
                                    if name.startswith(".") else name)
        owner = target.split("/")[0]
        forbidden = {"tests", "..", ""} | (set(LAYERS) - {layer, "common"})
        bad = (owner in forbidden or name.endswith((".c", ".cpp", ".cxx", ".cc"))
               or (layer != "host" and re.match(r"^(Q[A-Zt]|vterm[.])", name))
               or (layer == "common" and owner in {"openssl", "json-c"})
               or (layer != "common" and target.startswith(("common/detail/", "detail/")))
               or (layer != "host" and target.startswith("controllers/")))
        check(not bad, f"{source}: cross-layer or implementation include {name}")


def verify_tree(groups):
    def sources(key, *more):
        return [name for group in (key, *more) for name in groups[group]]

    expected = {
        "agent": sources("AGENT_CORE_SOURCES", "AGENT_LIFECYCLE_SOURCE"),
        "host": sources("HOST_ENTRY_SOURCE", "HOST_SHARED_SOURCES"),
        "common": sources("PROTOCOL_SOURCES"),
        "third_party/libvterm/src": sources("VTERM_SOURCES"),
    }
    for layer, listed in expected.items():
        found = set()
        for path in (ROOT / layer).rglob("*"):
            if path.suffix not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}:
                continue
            name = path.relative_to(ROOT).as_posix()
            if path.suffix in {".c", ".cc", ".cpp", ".cxx"}:
                found.add(name)
            if layer in LAYERS:
                check_includes(name, path.read_text(encoding="utf-8-sig"))
        check(len(listed) == len(set(listed)), f"{layer}: duplicate translation units")
        check(set(listed) == found, f"{layer}: update StudioSources.cmake: {sorted(set(listed)^found)}")
    for key, name in (("AGENT_LIFECYCLE_SOURCE", "agent/lifecycle.cpp"),
                      ("HOST_ENTRY_SOURCE", "host/main.cpp"),
                      ("CONNECTION_SOURCE", "tests/host_connection.cpp"),
                      ("HOST_SCHEMA", "host/db/migrations.qrc")):
        check(groups[key] == [name] and (ROOT/name).is_file(), f"Incorrect entry: {key}")
    # Keep the rule itself tested, including nested sources and Windows separators.
    for src, dep in (("common/a.cpp", "../host/b.hpp"), ("agent/dispatch/a.cpp", "../../tests/a.h"),
                     ("host/a.hpp", "..\\agent\\b.hpp"), ("agent/a.cpp", "QWidget"),
                     ("host/a.hpp", "main.cpp"), ("common/detail/a.hpp", "openssl/ssl.h"),
                     ("host/a.hpp", "../common/detail/ack_wire.hpp"),
                     ("agent/a.hpp", "controllers/credentials.hpp")):
        try:
            check_includes(src, '#include "' + dep + '"')
        except AssertionError:
            continue
        raise AssertionError("Layer rule missed " + dep)


# Minimal inert programs, created only inside this test's disposable directory.
# They record argv and write markers, never compile, link or load a candidate.
RECORDER = r'''#!/bin/sh
set -eu
printf '%s\n' "--tool--" "${0##*/}" "$@" >> "$TRACE"
case "$1" in
    -dumpmachine) echo "$TRIPLE"; exit 0 ;;
    --version) echo 'rcc 6.8.2'; exit 0 ;;
    rcs) printf 'archive marker\n' > "$2"; exit 0 ;;
esac
while [ "$#" -gt 1 ]; do
    if [ "$1" = -o ]; then
        case "$2" in */host-connection-test.exe) [ "$FAIL_LINK" = 0 ] || exit 8 ;; esac
        printf 'build marker\n' > "$2"
        exit 0
    fi
    shift
done
exit 9
'''


def verify_windows(folder, cmake, groups):
    script = folder / "scripts/build-win.sh"
    (folder / "scripts").mkdir()
    (folder / "cmake").mkdir()
    shutil.copyfile(ROOT / "scripts/build-win.sh", script)
    shutil.copyfile(ROOT / "cmake/StudioSources.cmake", folder / "cmake/StudioSources.cmake")
    for tool in ("gcc", "g++", "ar", "rcc"):
        path = folder / tool
        path.write_text(RECORDER)
        path.chmod(0o700)
    trace = folder / "trace"
    env = dict(PATH=os.environ["PATH"], CMAKE=cmake, TRACE=str(trace), FAIL_LINK="0",
               TRIPLE="x86_64-w64-mingw32", STUDIO_MINGW_PREFIX=str(folder)+"/",
               STUDIO_QT_RCC=str(folder/"rcc"), STUDIO_QT_WINDOWS_DIR=str(folder/"test Qt"))

    def run(**extra):
        return subprocess.run(["sh", str(script)], cwd=folder, timeout=10, text=True,
                              env={**env, **extra}, capture_output=True)

    result = run()
    check(result.returncode == 0, result.stderr)
    calls = [block.splitlines() for block in trace.read_text().split("--tool--\n") if block]
    for tool, standard, key in (("gcc", "c11", "VTERM_SOURCES"), ("g++", "c++11", "PROTOCOL_SOURCES")):
        compiles = [c for c in calls if c[0] == tool and "-c" in c]
        actual = [c[c.index("-c")+1] for c in compiles]
        check(actual == [str(folder/s) for s in groups[key]], f"{tool} input drift")
        check(all("-std="+standard in c for c in compiles), "wrong standard: " + key)
    schema = str(folder/groups["HOST_SCHEMA"][0])
    check(sum(c[0] == "rcc" and schema in c for c in calls) == 1, "SQL migrations not embedded")
    links = [c for c in calls if c[0] == "g++" and "-o" in c and "-c" not in c]
    check(len(links) == 2, "Desktop and connection-test link expected")
    outputs = folder / "build-cross/windows-x64"
    for call, key, output in zip(links, ("HOST_ENTRY_SOURCE", "CONNECTION_SOURCE"),
                                ("host-studio.exe", "host-connection-test.exe")):
        files = [Path(s) for s in call if s.endswith(".cpp")]
        check(files[0].name == "qrc_migrations.cpp" and
              files[1:] == [folder/s for s in groups[key]+groups["HOST_SHARED_SOURCES"]], key)
        check("-std=c++17" in call and ("-mwindows" in call) == (key == "HOST_ENTRY_SOURCE"), output)
        check(Path(call[call.index("-o")+1]).name == output and (outputs/output).is_file(), output)
        for lib in ("libstudio-protocol.a", "libstudio-vterm.a"):
            check(any(Path(arg).name == lib for arg in call), "missing " + lib)
    check(run(TRIPLE="x86_64-linux-gnu").returncode != 0, "wrong ABI accepted")
    (outputs/"host-studio.exe").write_text("prior")
    check(run(FAIL_LINK="1").returncode != 0 and (outputs/"host-studio.exe").read_text() == "prior",
          "failed link replaced previous desktop")
    check(not list(outputs.glob(".build.*")), "temporary files left behind")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cmake", default="cmake")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="studio modules ") as temp:
        directory = Path(temp)
        manifest = directory / "inventory"
        subprocess.run([args.cmake, "-DSTUDIO_SOURCE_STAGE="+str(manifest), "-P",
                        str(ROOT / "cmake/StudioSources.cmake")], timeout=10, check=True)
        inventory = {path.name: path.read_text().splitlines() for path in manifest.iterdir()}
        verify_tree(inventory)
        verify_windows(directory, args.cmake, inventory)
    print("Layer includes, source inventory and simulated Windows command contract passed; no EXEs run")
