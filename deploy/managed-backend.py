#!/usr/bin/python3 -I
"""Opt-in, single-interface native transactions. No shell, arbitrary paths or generic command API."""
import configparser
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
from uuid import NAMESPACE_OID, uuid5


def require(condition):
    if not condition:
        raise ValueError("Owned network profile precondition failed")


def unicast(raw):
    require(isinstance(raw, str) and "%" not in raw)
    ip = ipaddress.ip_address(raw)
    require(not ip.is_multicast and not ip.is_unspecified)
    return str(ip)


def servers(row):
    values = row["servers"]
    require(row.get("native_dns") is True and type(values) is list and 1 <= len(values) <= 3)
    require(len(set(values)) == len(values))
    return [unicast(v) for v in values]


def parse_ini(raw):
    doc = configparser.ConfigParser(interpolation=None, delimiters=("=",), empty_lines_in_values=False)
    doc.optionxform = str
    doc.read_string(raw)
    require(not doc.defaults() and all("\n" not in v for s in doc.sections() for v in doc[s].values()))
    return doc


def split_dns(value):
    result = [unicast(v) for v in re.split(r"[;\s]+", value.strip()) if v]
    require(len(result) <= 16)
    return result


def static_address(value, mask, row):
    ip = ipaddress.IPv4Interface(value if "/" in value else value + "/" + mask)
    require(str(ip) == row["old_ipv4"])


def mtu(row):
    value = row["new_mtu"]
    require(type(value) is int and 1280 <= value <= 65536)
    return str(value)


def update_ini(raw, edits):
    # Preserve unmanaged lines and comments, including their exact order.
    todo = {s: dict(values) for s, values in edits.items()}
    out = []
    section = None

    def flush():
        if section in todo:
            for key, value in todo.pop(section).items():
                if value is not None:
                    out.append(key + "=" + value + "\n")

    for line in raw.splitlines(keepends=True):
        if line.strip().startswith("["):
            flush()
            section = line.strip()[1:-1]
        elif section in todo and "=" in line:
            key = line.split("=", 1)[0].strip()
            if key in todo[section]:
                value = todo[section].pop(key)
                if value is not None:
                    out.append(key + "=" + value + "\n")
                continue
        out.append(line)
    flush()
    require(not todo)
    result = "".join(out)
    parse_ini(result)
    return result


def nm_update(raw, row):
    require(raw.endswith("\n") and not any(line.startswith((" ", "\t")) for line in raw.splitlines()))
    doc = parse_ini(raw)
    section = doc["connection"]
    require(section["interface-name"] == row["iface"] and section["type"] in ("ethernet", "802-3-ethernet"))
    require(not any(k in section for k in ("master", "controller", "slave-type", "port-type")))
    require(not any(k in doc for k in ("bridge", "bond", "vlan", "802-1x", "wifi-security")))
    kind = row["kind"]
    edits = {}
    previous = []
    wired = "ethernet" if "ethernet" in doc else "802-3-ethernet"
    if kind == "mtu":
        require(wired in doc)
        edits[wired] = {"mtu": mtu(row)}
    elif kind == "link_settings":
        require(wired in doc and type(row["new_autoneg"]) is bool and type(row["new_full"]) is bool)
        cfg = {"auto-negotiate": "true" if row["new_autoneg"] else "false", "speed": None, "duplex": None}
        if not row["new_autoneg"]:
            require(row["new_speed"] in (10, 100, 1000, 2500, 10000))
            cfg.update(speed=str(row["new_speed"]), duplex="full" if row["new_full"] else "half")
        edits[wired] = cfg
    elif kind == "dns":
        targets = servers(row)
        for family in (4, 6):
            section = "ipv" + str(family)
            chosen = [v for v in targets if ipaddress.ip_address(v).version == family]
            if section not in doc or doc[section].get("method") in ("disabled", "ignore"):
                require(not chosen)
                continue
            previous += split_dns(doc[section].get("dns", ""))
            edits[section] = {"dns": ";".join(chosen) + ";" if chosen else None, "ignore-auto-dns": "true"}
    elif kind == "dhcp":
        ip = doc["ipv4"]
        require(ip["method"] == "manual" and [k for k in ip if k.startswith("address")] == ["address1"])
        static_address(ip["address1"].split(",")[0], "", row)
        edits["ipv4"] = {"method": "auto", "address1": None, "gateway": None}
    else:
        require(kind in ("address", "route") and type(row["new_present"]) is bool)
        address = kind == "address"
        ip = ipaddress.ip_interface(row["ip"] + "/" + str(row["prefix"])) if address else ipaddress.ip_network(
            row["destination"] + "/" + str(row["prefix"]))
        section = "ipv" + str(ip.version)
        require(doc[section]["method"] in ("auto", "manual"))
        target = str(ip)
        if not address:
            gateway = unicast(row["gateway"])
            require(ipaddress.ip_address(gateway).version == ip.version and type(row["metric"]) is int and
                    0 <= row["metric"] <= 1000000)
            target += "," + gateway + "," + str(row["metric"])
        keys = [k for k in doc[section] if k.startswith(kind)]
        require(all(re.fullmatch(kind + r"[1-9]\d*", k) for k in keys))
        slots = [kind + str(i + 1) for i in range(len(keys))]
        require(set(keys) == set(slots))
        entries = [doc[section][k] for k in slots]
        require((target in entries) != row["new_present"])
        if row["new_present"]:
            entries.append(target)
        else:
            require(not address or len(entries) > 1)
            entries.remove(target)
        edits[section] = {k: None for k in slots}
        edits[section].update({kind + str(i + 1): v for i, v in enumerate(entries)})
    result = update_ini(raw, edits)
    require(result != raw)
    return result, previous


def ifup_update(raw, row):
    # One dedicated static IPv4 profile. Never import hook, source or mapping directives.
    name = row["iface"]
    require(raw.endswith("\n") and "\\" not in raw)
    lines = raw.splitlines(keepends=True)
    values = {}
    number = None
    enabled = False
    current = None
    for i, original in enumerate(lines):
        text = original.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split()
        if parts[0] in ("auto", "allow-hotplug"):
            require(len(parts) == 2 and parts[1] in ("lo", name))
            enabled |= parts[1] == name
            current = None
        elif parts[0] == "iface":
            if parts == ["iface", "lo", "inet", "loopback"]:
                current = None
                continue
            require(number is None and parts == ["iface", name, "inet", "static"])
            number = i
            current = name
        else:
            require(current == name and len(parts) >= 2 and parts[0] not in values and
                    parts[0] in ("address", "netmask", "gateway", "mtu", "dns-nameservers", "broadcast"))
            values[parts[0]] = (i, " ".join(parts[1:]))
    require(enabled and number is not None and "address" in values)
    previous = split_dns(values.get("dns-nameservers", (0, ""))[1])
    if row["kind"] == "dhcp":
        static_address(values["address"][1], values.get("netmask", (0, ""))[1], row)
        lines[number] = "iface " + name + " inet dhcp\n"
        for key in ("address", "netmask", "gateway", "broadcast"):
            if key in values:
                lines[values[key][0]] = ""
    else:
        require(row["kind"] in ("mtu", "dns"))
        key = "mtu" if row["kind"] == "mtu" else "dns-nameservers"
        value = mtu(row) if key == "mtu" else " ".join(servers(row))
        entry = "    " + key + " " + value + "\n"
        if key in values:
            lines[values[key][0]] = entry
        else:
            lines.insert(number + 1, entry)
    result = "".join(lines)
    require(result != raw)
    return result, previous


class Native:
    nm = "/usr/bin/nmcli"
    connman = "/usr/bin/connmanctl"
    interfaces = Path("/etc/network/interfaces")
    connections = Path("/etc/NetworkManager/system-connections")
    services = Path("/var/lib/connman")
    owner = 0
    sys_net = Path('/sys/class/net')
    vlan_dir = Path('/proc/net/vlan')

    def run(self, *args, timeout=2):
        require(args[0] in (self.nm, self.connman, "/sbin/ifdown", "/sbin/ifup"))
        with tempfile.TemporaryFile() as capture:
            subprocess.run(list(args), timeout=timeout, check=True, stdin=subprocess.DEVNULL,
                           stdout=capture, stderr=subprocess.DEVNULL, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
            capture.seek(0)
            data = capture.read(24577)
            require(len(data) <= 24576)
            return data.decode("utf-8").strip()

    def check_folder(self, folder):
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == self.owner and not info.st_mode & 0o022)
        require(folder.resolve(strict=True) == folder)

    def read(self, path):
        self.check_folder(path.parent)
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == self.owner and st.st_nlink == 1 and
                    not st.st_mode & 0o022 and 0 < st.st_size <= 24576)
            data = stream.read(24577)
            require(len(data) == st.st_size and b"\x00" not in data)
            return data.decode("utf-8")

    def publish(self, path, expected, target):
        # Preserve owner and mode; never overwrite a profile changed since the snapshot.
        require(self.read(path) == expected and len(target.encode("utf-8")) <= 24576)
        status = path.stat()
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(target.encode("utf-8"))
                stream.flush()
                os.fchown(stream.fileno(), status.st_uid, status.st_gid)
                os.fchmod(stream.fileno(), stat.S_IMODE(status.st_mode))
                os.fsync(stream.fileno())
                require(self.read(path) == expected)
                os.replace(temporary, path)
                directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                if temporary.exists():
                    temporary.unlink()

    def nm_profile(self, name):
        require(self.run(self.nm, "-t", "-f", "RUNNING", "general") == "running")
        reported = self.run(self.nm, "-t", "-f", "UUID,DEVICE,FILENAME", "connection", "show", "--active")
        matches = [r.split(":", 2) for r in reported.splitlines() if r.split(":")[1:2] == [name]]
        require(len(matches) == 1 and len(matches[0]) == 3)
        uuid, _, filename = matches[0]
        require(re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", uuid))
        path = Path(filename)
        require(path.parent == self.connections and re.fullmatch(r"[a-zA-Z0-9_. -]+\.nmconnection", path.name))
        self.check_folder(self.connections)
        require(not path.lstat().st_mode & 0o077)
        return path, uuid

    def lab_anchor(self, row):
        # The current link must be a dedicated, addressless Ethernet profile.
        path, identifier = self.nm_profile(row["iface"])
        raw = self.read(path)
        self.idle_profile(raw, row)
        require(parse_ini(raw)["connection"]["uuid"] == identifier)
        return {"anchor": raw, "anchor_file": path.name, "anchor_uuid": identifier}

    @staticmethod
    def idle_profile(raw, row):
        doc = parse_ini(raw)
        require(set(doc.sections()) in ({"connection", "ethernet", "ipv4", "ipv6"},
                                        {"connection", "802-3-ethernet", "ipv4", "ipv6"}))
        section = doc["connection"]
        require(section["interface-name"] == row["iface"] and section["type"] in ("ethernet", "802-3-ethernet"))
        require(set(section) <= {"id", "type", "uuid", "interface-name", "autoconnect", "timestamp"})
        for key in ("ipv4", "ipv6"):
            require(dict(doc[key]) == {"method": "disabled"})
        wired = doc["ethernet" if "ethernet" in doc else "802-3-ethernet"]
        require(set(wired) <= {"auto-negotiate", "speed", "duplex", "mtu", "mac-address"})
        if "mac-address" in wired:
            require("1:" + wired["mac-address"].replace(":", "").lower() == row["address"])

    def topology_profile(self, row):
        name, kind = row["target"], row["link_type"]
        require(re.fullmatch(r"ers-[a-z0-9]{1,11}", name) and
                row["iface"] not in (name, row["control_iface"]) and name != row["control_iface"])
        require(row["control_iface"] not in ("", "Unknown") and re.fullmatch(r"1:[a-f0-9]{12}", row["address"]))
        require(type(row["new_present"]) is bool and row["old_present"] is not row["new_present"]
                and type(row["old_present"]) is bool)
        if kind == "vlan":
            require(type(row["vlan_id"]) is int and 1 <= row["vlan_id"] <= 4094)
            options = f"parent={row['iface']}\nid={row['vlan_id']}\n"
        else:
            require(kind in ("bridge", "bond") and "vlan_id" not in row)
            options = "stp=false\n" if kind == "bridge" else "mode=active-backup\n"
        # Stable profile identity across preview, application, crash and restore.
        identity = "/".join(("ers-lab-v1", row["address"], name, kind, options))
        identifier = str(uuid5(NAMESPACE_OID, identity))
        profile = (f"# EmbeddedRemoteStudio: isolated lab object v1\n[connection]\nid={name}\nuuid={identifier}\n"
                   f"type={kind}\ninterface-name={name}\nautoconnect=true\nautoconnect-slaves=0\n"
                   f"[{kind}]\n{options}[ipv4]\nmethod=disabled\n[ipv6]\nmethod=disabled\n")
        return self.connections / (name + ".nmconnection"), identifier, profile

    def object_file(self, path, content):
        try:
            attrs = path.lstat()
        except FileNotFoundError:
            return False
        require(stat.S_IMODE(attrs.st_mode) == 0o600 and self.read(path) == content)
        return True

    def object_kernel(self, row):
        # Do not use the presence of a device name alone as evidence of ownership.
        name = row["target"]
        if name not in os.listdir(self.sys_net):
            return False
        device = self.sys_net / name
        attrs = set(os.listdir(device))
        require(not ({"device", "master", "wireless"} & attrs) and not any(k.startswith("upper_") for k in attrs))
        lowers = {k for k in attrs if k.startswith("lower_")}
        kind = row["link_type"]
        if kind == "vlan":
            require(lowers == {"lower_" + row["iface"]})
            info = (self.vlan_dir / name).read_text(encoding="ascii")
            require(re.findall(r"\bVID:\s*(\d+)", info) == [str(row["vlan_id"])] and
                    re.findall(r"\bDevice:\s*(\S+)", info) == [row["iface"]])
        elif kind == "bridge":
            require(not lowers and "bridge" in attrs and not os.listdir(device / "brif"))
        else:
            require(not lowers and "bonding" in attrs and not (device / "bonding/slaves").read_text().strip())
            require((device / "bonding/mode").read_text().strip().split() == ["active-backup", "1"])
        return True

    def object_state(self, row, path, identifier, content):
        # This narrow adapter supports only one virtual profile and no ports.
        # A second controller, duplicate UUID or uncertain inventory is unsafe.
        name, kind = row["target"], row["link_type"]
        lines = self.run(self.nm, "-t", "-e", "no", "-f", "UUID,NAME,TYPE,DEVICE,FILENAME",
                         "connection", "show").splitlines()
        require(0 < len(lines) <= 64)
        seen, loaded, active, anchor = set(), False, False, False
        for line in lines:
            fields = line.split(":")
            require(len(fields) == 5)
            uid, label, link, device, filename = fields
            require(uid and uid not in seen)
            seen.add(uid)
            if uid == identifier:
                require((label, link, filename) == (name, kind, str(path)) and device in ("", name))
                loaded, active = True, device == name
            else:
                require(link in ("802-3-ethernet", "ethernet", "loopback") and
                        name not in (device, label) and filename != str(path))
                if device == row["iface"]:
                    require(not anchor and link in ("802-3-ethernet", "ethernet"))
                    anchor = True
        require(anchor)
        present = self.object_file(path, content)
        live = self.object_kernel(row)
        require(not loaded or present)
        require(not live or (active and present))
        return present, loaded, active, live

    def sync_profiles(self):
        fd = os.open(self.connections, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def create_profile(self, path, content):
        # Never replace a pre-existing path, including a dangling symlink.
        with tempfile.NamedTemporaryFile(dir=self.connections, prefix=".ers-", delete=False) as stream:
            tmp = Path(stream.name)
            try:
                stream.write(content.encode("utf-8"))
                stream.flush()
                os.fchmod(stream.fileno(), 0o600)
                os.fsync(stream.fileno())
                os.link(tmp, path)
            finally:
                tmp.unlink()
        self.sync_profiles()

    def member_snapshot(self, row):
        # Read-only preflight. No keyfile generation, apply, delete or restore
        # command exists for port membership until verified on lab equipment.
        target, names, control = row["target"], row["members"], row["control_iface"]
        require(row["backend"] == "NetworkManager" and row["state"] == "PREVIEW_ONLY" and
                row["apply_allowed"] is False and "id" not in row and "plan_id" not in row and
                row["link_type"] in ("bridge", "bond") and re.fullmatch(r"ers-[a-z0-9]{1,11}", target))
        require(type(names) is list and 2 <= len(names) <= 4 and len(set(names)) == len(names) and
                names[0] == row["iface"] and control not in ("", "Unknown", target) and
                all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name) and
                    name not in (control, "lo", target) for name in names))
        self.check_folder(self.connections)
        require(target not in os.listdir(self.sys_net) and
                target + ".nmconnection" not in os.listdir(self.connections))
        require(self.run(self.nm, "-t", "-f", "RUNNING", "general") == "running")
        records = self.run(self.nm, "-t", "-e", "no", "-f", "UUID,NAME,TYPE,DEVICE,FILENAME",
                           "connection", "show").splitlines()
        require(len(names) <= len(records) <= 64)
        by_name, seen, paths = {}, set(), set()
        for line in records:
            fields = line.split(":")
            require(len(fields) == 5)
            uid, label, link, device, filename = fields
            require(uid and uid not in seen and link in ("802-3-ethernet", "ethernet", "loopback") and
                    target not in (device, label) and filename != str(self.connections / (target + ".nmconnection")))
            seen.add(uid)
            if device in names:
                path = Path(filename)
                require(link != "loopback" and device not in by_name and path not in paths and
                        path.parent == self.connections and re.fullmatch(r"[a-zA-Z0-9_. -]+\.nmconnection", path.name))
                require(not path.lstat().st_mode & 0o077)
                paths.add(path)
                by_name[device] = uid, path
        require(set(by_name) == set(names))
        ports = []
        for name in names:
            uid, path = by_name[name]
            base = self.sys_net / name
            attrs = set(os.listdir(base))
            require("device" in attrs and not (attrs & {"master", "bridge", "bonding", "wireless"}) and
                    not any(key.startswith(("upper_", "lower_")) for key in attrs))
            mac = "1:" + (base / "address").read_text(encoding="ascii").strip().lower().replace(":", "")
            index = int((base / "ifindex").read_text(encoding="ascii"))
            mtu_value = int((base / "mtu").read_text(encoding="ascii"))
            require(index > 0 and index == int((base / "iflink").read_text(encoding="ascii")))
            raw = self.read(path)
            self.idle_profile(raw, {"iface": name, "address": mac})
            require(parse_ini(raw)["connection"]["uuid"] == uid)
            ports.append(dict(iface=name, address=mac, index=index, profile=uid, controller="", mtu=mtu_value))
        actual = dict(backend="NetworkManager", target=target, link_type=row["link_type"],
                      control_iface=control, present=False, ports=ports)
        require(actual == row["inventory"])
        return {"ok": True, "snapshot": actual}

    def run_topology(self, row, operation):
        require(row["backend"] == "NetworkManager")
        path, identifier, content = self.topology_profile(row)
        saved = self.lab_anchor(row)
        saved.update(profile=content, uuid=identifier, name=path.name)
        current = self.object_state(row, path, identifier, content)
        before = (row["old_present"],) * 4
        if operation == "snapshot":
            require(current == before)
            return {"ok": True, "snapshot": saved}
        require(saved == row["native_config"])
        restore = operation == "restore"
        require(restore or current == before)
        wanted = row["old_present" if restore else "new_present"]
        if current != (wanted,) * 4:
            present, loaded, active, live = current
            if wanted:
                if not present:
                    self.create_profile(path, content)
                if not loaded:
                    self.run(self.nm, "connection", "load", str(path))
                # An autoconnect may have won the race. Only activate our UUID.
                present, loaded, active, live = self.object_state(row, path, identifier, content)
                require(present and loaded)
                if not active:
                    self.run(self.nm, "--wait", "6", "connection", "up", "uuid", identifier, timeout=8)
            elif loaded:
                # Do not issue a broad reload, device delete, or any fallback.
                self.run(self.nm, "--wait", "6", "connection", "delete", "uuid", identifier, timeout=8)
            elif present:
                # Power loss before loading a newly staged profile.
                require(restore and not live and self.object_file(path, content))
                path.unlink()
            self.sync_profiles()
        require(self.object_state(row, path, identifier, content) == (wanted,) * 4)
        require(self.lab_anchor(row)["anchor_uuid"] == saved["anchor_uuid"])
        return {"ok": True, "verified": True}

    def run_profile(self, row, operation):
        nm = row["backend"] == "NetworkManager"
        name = row["iface"]
        restore = operation == "restore"
        saved = row.get("native_config")
        if nm:
            if restore:
                # A failed reload can leave no active connection. Only reopen
                # the previously journaled profile after verifying its UUID.
                require(Path(saved["name"]).name == saved["name"] and saved["name"].endswith(".nmconnection"))
                self.check_folder(self.connections)
                path = self.connections / saved["name"]
                uuid = saved["uuid"]
                require(re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", uuid))
                require(self.run(self.nm, "-t", "-f", "RUNNING", "general") == "running")
                active = self.run(self.nm, "-t", "-f", "UUID,DEVICE", "connection", "show", "--active")
                require(all(line == uuid + ":" + name for line in active.splitlines() if line.endswith(":" + name)))
            else:
                path, uuid = self.nm_profile(name)
        else:
            path, uuid = self.interfaces, ""
        current = self.read(path)
        if nm:
            require(not path.lstat().st_mode & 0o077)
        original = current if operation == "snapshot" else saved["original"]
        if nm:
            require(parse_ini(original)["connection"]["uuid"] == uuid)
        if nm and row["kind"] == "link_settings" and "control_iface" in row:
            self.idle_profile(original, row)
            if operation == "apply":
                current_settings = self.run(self.nm, "-t", "-f", "connection,802-3-ethernet,ipv4,ipv6",
                                            "connection", "show", "uuid", uuid)
                require(current_settings == saved["settings"])
        target, old_servers = (nm_update if nm else ifup_update)(original, row)
        require(len(target.encode("utf-8")) <= 24576)
        if operation == "snapshot":
            before = {"original": original, "name": path.name, "uuid": uuid}
            if nm:
                before["settings"] = self.run(self.nm, "-t", "-f", "connection,802-3-ethernet,ipv4,ipv6",
                                              "connection", "show", "uuid", uuid)
                require(before["settings"])
            return {"ok": True, "snapshot": before, "old_servers": old_servers}
        require(saved["name"] == path.name and saved["uuid"] == uuid)
        require(current == original or (restore and current == target))
        wanted = original if restore else target
        if not nm and current != wanted:
            self.run("/sbin/ifdown", "--force", name, timeout=4)
        if current != wanted:
            self.publish(path, current, wanted)
        if nm:
            self.run(self.nm, "connection", "load", str(path))
            self.run(self.nm, "--wait", "9", "connection", "up", "uuid", uuid, "ifname", name, timeout=11)
            require(self.nm_profile(name) == (path, uuid))
        else:
            self.run("/sbin/ifup", "--force", name, timeout=10)
        require(self.read(path) == wanted)
        return {"ok": True, "verified": True}

    def run_connman(self, row, operation):
        require(row["kind"] in ("dhcp", "dns"))
        mac = row["address"]
        require(re.fullmatch(r"1:[a-f0-9]{12}", mac))
        service = "ethernet_" + mac[2:] + "_cable"
        self.check_folder(self.services)
        path = self.services / service / "settings"

        def check_owner():
            status = self.run(self.connman, "services", service)
            names = re.findall(r"\bInterface\s*=\s*([a-zA-Z0-9_.-]+)", status)
            require(names and set(names) == {row["iface"]})
            return status

        def selected(raw):
            doc = parse_ini(raw)
            require(doc.sections() == [service])
            values = doc[service]
            if row["kind"] == "dns":
                return split_dns(values.get("Nameservers", ""))
            method = values["IPv4.method"]
            require(method in ("manual", "dhcp"))
            if method == "dhcp":
                return [method]
            return [method, unicast(values["IPv4.local_address"]),
                    str(ipaddress.IPv4Address(values["IPv4.netmask"])), unicast(values["IPv4.gateway"])]

        check_owner()
        current = self.read(path)
        original = current if operation == "snapshot" else row["native_config"]["original"]
        previous = selected(original)
        if row["kind"] == "dns":
            option, target = "--nameservers", servers(row)
            require(previous and previous != target)
        else:
            require(previous[0] == "manual")
            static_address(previous[1], previous[2], row)
            option, target = "--ipv4", ["dhcp"]
        if operation == "snapshot":
            return {"ok": True, "snapshot": {"original": original, "service": service},
                    "old_servers": previous if row["kind"] == "dns" else []}
        require(row["native_config"]["service"] == service)
        restore = operation == "restore"
        values = selected(current)
        require(values == previous or (restore and values == target))
        wanted = previous if restore else target
        if values != wanted:
            self.run(self.connman, "config", service, option, *wanted, timeout=8)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            status = check_owner()
            if selected(self.read(path)) == wanted:
                if row["kind"] == "dns":
                    matches = re.findall(r"Nameservers\.Configuration\s*=\s*\[([^\]]*)\]", status)
                    verified = len(matches) == 1 and split_dns(matches[0].replace(",", " ")) == wanted
                else:
                    verified = re.search(r"IPv4\.Configuration\s*=\s*\[\s*Method\s*=\s*" + wanted[0] + r"\b", status)
                if verified:
                    return {"ok": True, "verified": True}
            time.sleep(.12)
        raise TimeoutError("ConnMan readback did not converge")

    def process(self, row, operation):
        require(operation in ("snapshot", "apply", "restore"))
        require(row["backend"] in ("NetworkManager", "ifupdown", "ConnMan"))
        require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", row["iface"]) and row["iface"] != "lo")
        if row["kind"] == "member_preview":
            require(operation == "snapshot")
            return self.member_snapshot(row)
        require(re.fullmatch(r"[a-f0-9]{32}", row["id"]))
        require(row["state"] == ("ROLLBACK_STARTED" if operation == "restore" else "INTENT"))
        if row["kind"] == "topology":
            return self.run_topology(row, operation)
        if row["backend"] == "ConnMan":
            return self.run_connman(row, operation)
        return self.run_profile(row, operation)


if __name__ == "__main__":
    require(os.geteuid() == 0 and len(sys.argv) == 2)
    output = Native().process(json.load(sys.stdin), sys.argv[1])
    serialized = json.dumps(output, ensure_ascii=True, separators=(",", ":"))
    require(len(serialized) <= 65536)
    print(serialized, end="")
