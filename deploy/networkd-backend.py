#!/usr/bin/python3 -I
"""Opt-in native edits of a dedicated networkd profile, with exact drop-in rollback."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

NETWORK = Path("/etc/systemd/network")
LINKS = Path("/run/systemd/netif/links")
OWNER = 0


def require(condition):
    if not condition:
        raise ValueError("networkd backend precondition failed")


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        status = os.fstat(fd)
        require(stat.S_ISREG(status.st_mode) and (status.st_uid == OWNER or path.parent == LINKS) and not status.st_mode & 0o022)
        data = stream.read(24577)
        require(len(data) <= 24576)
        return data.decode("utf-8")


def profile(row):
    name = row["iface"]
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name))
    state = read(LINKS / str(int(row["index"])))
    files = [line.split("=", 1)[1] for line in state.splitlines() if line.startswith("NETWORK_FILE=")]
    require(len(files) == 1)
    path = Path(files[0])
    require(path.parent == NETWORK and path.suffix == ".network")
    raw = read(path)
    section = ""
    matches = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        require(not line.endswith("\\"))
        if line.startswith("["):
            section = line
        elif section == "[Match]" and line.partition("=")[0].strip() == "Name":
            matches.append(line.partition("=")[2].strip())
    require(matches == [name])
    return path, raw


def update(row):
    if row["kind"] == "dhcp":
        return "dhcp", "[Network]\nAddress=\nGateway=\nDHCP=ipv4\n"
    if row["kind"] == "dns":
        require(row.get("native_dns") is True and type(row["servers"]) is list and 1 <= len(row["servers"]) <= 3)
        ips = [ipaddress.ip_address(x) for x in row["servers"]]
        require(len(set(ips)) == len(ips) and all(not a.is_multicast and not a.is_unspecified and
                    "%" not in str(a) for a in ips))
        return "dns", "[Network]\nDNS=\nDNS=" + " ".join(map(str, ips)) + "\n"
    if row["kind"] == "mtu":
        value = int(row["new_mtu"])
        require(1280 <= value <= 65536)
        return "mtu", f"[Link]\nMTUBytes={value}\n"
    require(type(row["new_present"]) is bool)
    prefix = int(row["prefix"])
    if row["kind"] == "address":
        address = ipaddress.ip_interface(f"{row['ip']}/{prefix}")
        content = f"[Address]\nAddress={address}\n"
    else:
        require(row["kind"] == "route")
        destination = ipaddress.ip_network(f"{row['destination']}/{prefix}")
        gateway = ipaddress.ip_address(row["gateway"])
        metric = int(row["metric"])
        require(0 <= metric <= 1000000 and gateway.version == destination.version)
        content = f"[Route]\nDestination={destination}\nGateway={gateway}\nMetric={metric}\n"
    return hashlib.sha256(content.encode()).hexdigest()[:24], content


def publish(path, content):
    if content is None:
        path.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(content.encode())
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
    for folder in (path.parent, path.parent.parent):
        fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def reconfigure(row, restore):
    for args in (["reload"], ["reconfigure", row["iface"]]):
        subprocess.run(["/usr/bin/networkctl", "--no-pager", *args], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=1)
    deadline = time.monotonic() + 1.3
    while time.monotonic() < deadline:
        if row["kind"] == "mtu":
            wanted = row["old_mtu" if restore else "new_mtu"]
            if int((Path("/sys/class/net") / row["iface"] / "mtu").read_text()) == wanted:
                return
        elif "ADMIN_STATE=configured" in read(LINKS / str(int(row["index"]))).splitlines():
            return
        time.sleep(.05)
    raise TimeoutError("networkd did not converge")


def process(row, operation):
    require(row["backend"] == "systemd-networkd")
    path, raw = profile(row)
    key, wanted = update(row)
    folder = path.with_name(path.name + ".d")
    dropin = folder / ("90-device-agent-" + key + ".conf")
    if folder.exists() or folder.is_symlink():
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and not info.st_mode & 0o022)
        for item in folder.glob("*.conf"):
            require("[Match]" not in read(item))
    current = read(dropin) if dropin.exists() or dropin.is_symlink() else None
    if row["kind"] in ("route", "address") and not row["new_present"]:
        # Never delete administrator-authored entries. Only our own exact drop-in qualifies.
        require(current == wanted or (operation == "restore" and current is None))
        wanted = None
    existing_dns = []
    managed = {}
    for item in sorted(folder.glob("*.conf")):
        if item != dropin:
            require(len(managed) < 32)
            managed[item.name] = hashlib.sha256(read(item).encode()).hexdigest()
    if row["kind"] in ("dns", "dhcp"):
        require(not managed)
        lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.strip().startswith(("#", ";"))]
        if row["kind"] == "dhcp":
            require("[Address]" not in lines and "[Route]" not in lines)
            entries = [line.split("=", 1)[1].strip() for line in lines if re.match(r"^Address\s*=", line)]
            require(entries == [row["old_ipv4"]] and not any(re.match(r"^DHCP\s*=\s*(yes|ipv4|both)", line, re.I)
                                                           for line in lines))
        else:
            for line in ((current or raw).splitlines()):
                if re.match(r"^DNS\s*=", line.strip()):
                    existing_dns.extend(str(ipaddress.ip_address(ip)) for ip in line.partition("=")[2].split())
    if operation == "snapshot":
        require(current != wanted)
        return {"ok": True, "snapshot": {"profile": path.name, "original": raw, "previous": current,
                                          "other_dropins": managed}, "old_servers": existing_dns}
    saved = row["native_config"]
    require(operation in ("apply", "restore") and saved["profile"] == path.name and saved["original"] == raw)
    restore = operation == "restore"
    require(saved.get("other_dropins", {}) == managed)
    require(current == saved["previous"] or (restore and current == wanted))
    target = saved["previous"] if restore else wanted
    if current != target:
        folder.mkdir(mode=0o755, exist_ok=True)
        publish(dropin, target)
    reconfigure(row, restore)
    require((read(dropin) if dropin.exists() else None) == target)
    return {"ok": True, "verified": True}


if __name__ == "__main__":
    print(json.dumps(process(json.load(sys.stdin), sys.argv[1]), ensure_ascii=True))
