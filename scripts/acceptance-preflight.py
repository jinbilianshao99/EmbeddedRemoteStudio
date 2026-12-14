"""Read-only triage for one local host. Never opens a device, socket or target."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import sys


def arch():
    if hasattr(os, "uname"):
        name = os.uname().machine.lower()
    else:
        name = (os.getenv("PROCESSOR_ARCHITEW6432") or os.getenv("PROCESSOR_ARCHITECTURE", "")).lower()
    return name if name in {"x86_64", "amd64", "i386", "i686", "x86", "arm64", "aarch64",
                            "armv8l", "armv7l", "armv6l", "riscv64"} else "other"


def count(directory, matches):
    try:
        return sum(1 for path in Path(directory).iterdir() if matches(path))
    except OSError:
        return None


def collect():
    # No hostname, user, port names, addresses, credentials or absolute paths
    # are needed to decide which evidence is still missing.
    report = {"format": "ers.preflight.v1", "utc": datetime.now(timezone.utc).isoformat(),
              "platform": sys.platform, "machine": arch(), "python_bits": 64 if sys.maxsize > 2**32 else 32,
              "tools_visible": {name: bool(shutil.which(name)) for name in
                                ("cmake", "ctest", "openssl", "readelf", "qemu-system-x86_64",
                                 "arm-linux-gnueabihf-g++", "aarch64-linux-gnu-g++",
                                 "x86_64-w64-mingw32-g++")},
              "tests_run": [], "acceptance": "NOT_EVALUATED"}
    if sys.platform.startswith("linux"):
        report.update(
            wsl_hint="microsoft" in os.uname().release.lower(),
            af_unix_python_constant=hasattr(socket, "AF_UNIX"),
            uart_device_candidates=count("/dev", lambda p:
                p.name.startswith(("ttyUSB", "ttyACM", "ttyS", "ttyAMA", "ttyPS")) and
                stat.S_ISCHR(p.lstat().st_mode)),
            network_device_links=count("/sys/class/net", lambda p: (p / "device").is_symlink()))
    return report


if __name__ == "__main__":
    print(json.dumps(collect(), indent=2, sort_keys=True))
