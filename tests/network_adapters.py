"""Offline native network adapter tests. Every command and runtime path is a fixture."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "deploy"


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


managed, networkd = load("managed-backend"), load("networkd-backend")
UUID = "12345678-1111-2222-3333-000000000001"
SERVICE = "ethernet_001122334455_cable"
NM = f"""[connection]
uuid={UUID}
interface-name=lan0
type=ethernet
[ethernet]
mtu=1500
[ipv4]
method=manual
address1=192.0.2.2/24
gateway=192.0.2.1
dns=192.0.2.10;
[ipv6]
method=auto
"""
IFUP = """# local machine
auto lo
iface lo inet loopback

auto lan0
iface lan0 inet static
    address 192.0.2.2
    netmask 255.255.255.0
    gateway 192.0.2.1
    mtu 1500
    dns-nameservers 192.0.2.10
"""
CONNMAN = f"""[{SERVICE}]
IPv4.method=manual
IPv4.local_address=192.0.2.2
IPv4.netmask=255.255.255.0
IPv4.gateway=192.0.2.1
Nameservers=192.0.2.10;
"""
NETWORKD = """[Match]
Name=lan0
[Network]
Address=192.0.2.2/24
DNS=192.0.2.10
"""
OPTIONS = {
    "dhcp": {"old_ipv4": "192.0.2.2/24"},
    "dns": {"servers": ["192.0.2.20", "2001:db8::1"], "native_dns": True},
    "mtu": {"old_mtu": 1500, "new_mtu": 1400},
    "address": {"new_present": True, "ip": "2001:db8::2", "prefix": 64},
    "route": {"new_present": True, "destination": "198.51.100.0", "gateway": "192.0.2.1", "prefix": 24, "metric": 10},
    "link_settings": {"new_autoneg": False, "new_speed": 100, "new_full": True},
}


def row(manager, kind):
    return dict(OPTIONS[kind], backend=manager, kind=kind, iface="lan0", id="1" * 32,
                state="INTENT", index=42, address="1:001122334455")


class Fake(managed.Native):
    def __init__(self, root):
        self.owner = os.geteuid()
        self.connections = root / "connections"
        self.interfaces = root / "interfaces"
        self.services = root / "services"
        self.connections.mkdir()
        self.nm_file = self.connections / "wired.nmconnection"
        self.nm_file.write_text(NM)
        self.nm_file.chmod(0o600)
        self.interfaces.write_text(IFUP)
        self.settings = self.services / SERVICE / "settings"
        self.settings.parent.mkdir(parents=True)
        self.settings.write_text(CONNMAN)
        self.calls = []
        self.active = UUID
        self.service_iface = "lan0"

    def run(self, *args, timeout=2):
        self.calls.append(args)
        if args[0] == self.nm:
            if args[3:5] == ("RUNNING", "general"):
                return "running"
            if args[3:4] == ("UUID,DEVICE,FILENAME",):
                return f"{self.active}:lan0:{self.nm_file}"
            if args[3:4] == ("UUID,DEVICE",):
                return f"{self.active}:lan0"
            if args[3:4] == ("connection,802-3-ethernet,ipv4,ipv6",):
                return "connection.id:wired"
            if args[1:3] == ("connection", "load") and Path(args[-1]) == self.nm_file:
                return ""
            if args[1:] == ("--wait", "9", "connection", "up", "uuid", UUID, "ifname", "lan0"):
                return ""
        elif args[:2] in (("/sbin/ifdown", "--force"), ("/sbin/ifup", "--force")) and args[-1] == "lan0":
            return ""
        elif args[0] == self.connman:
            if args[1:] == ("services", SERVICE):
                data = managed.parse_ini(self.settings.read_text())[SERVICE]
                return (f"Ethernet = [ Interface={self.service_iface} ]\n"
                        f"IPv4.Configuration = [ Method={data['IPv4.method']} ]\n"
                        f"Nameservers.Configuration = [ {data['Nameservers']} ]")
            if args[1:3] == ("config", SERVICE):
                key = "IPv4.method" if args[3] == "--ipv4" else "Nameservers"
                value = args[4] if key == "IPv4.method" else ";".join(args[4:]) + ";"
                self.settings.write_text(managed.update_ini(self.settings.read_text(), {SERVICE: {key: value}}))
                return ""
        raise AssertionError("Unexpected fixture command: " + repr(args))


class LabFake(Fake):
    """Model profile load, activation, deletion and sysfs visibility separately."""
    def __init__(self, root):
        super().__init__(root)
        self.sys_net, self.vlan_dir = root / "net", root / "vlans"
        self.sys_net.mkdir()
        self.vlan_dir.mkdir()
        self.nm_file.write_text(NM.split("[ipv4]")[0] + "[ipv4]\nmethod=disabled\n[ipv6]\nmethod=disabled\n")
        self.loaded = None
        self.live = False
        self.extra = ""
        self.silent = False

    def run(self, *args, timeout=2):
        if args[1:] == ("-t", "-e", "no", "-f", "UUID,NAME,TYPE,DEVICE,FILENAME", "connection", "show"):
            lines = f"{UUID}:wired:802-3-ethernet:lan0:{self.nm_file}"
            if self.loaded:
                uid, name, kind, path = self.loaded
                lines += f"\n{uid}:{name}:{kind}:{name if self.live else ''}:{path}"
            return lines + self.extra
        if args[1:3] == ("connection", "load") and Path(args[-1]) != self.nm_file:
            path = Path(args[-1])
            assert path.parent == self.connections
            item = managed.parse_ini(path.read_text())["connection"]
            self.loaded = item["uuid"], item["id"], item["type"], path
            return ""
        if self.loaded and args[1:4] == ("--wait", "6", "connection"):
            uid, name, kind, path = self.loaded
            assert args[5:] == ("uuid", uid)
            dev = self.sys_net / name
            if args[4] == "up":
                if self.silent:
                    return ""
                self.live = True
                dev.mkdir()
                if kind == "bridge":
                    (dev / "bridge").mkdir()
                    (dev / "brif").mkdir()
                elif kind == "bond":
                    (dev / "bonding").mkdir()
                    (dev / "bonding/slaves").write_text("\n")
                    (dev / "bonding/mode").write_text("active-backup 1\n")
                elif kind == "vlan":
                    (dev / "lower_lan0").touch()
                    (self.vlan_dir / name).write_text("ers-lab | VID: 42\nDevice: lan0\n")
                return ""
            if args[4] == "delete":
                if self.live:
                    for item in sorted(dev.rglob("*"), reverse=True):
                        item.rmdir() if item.is_dir() else item.unlink()
                    dev.rmdir()
                    if kind == "vlan":
                        (self.vlan_dir / name).unlink()
                self.live, self.loaded = False, None
                path.unlink()
                return ""
        return super().run(*args, timeout=timeout)


class TestTopology(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.api = LabFake(Path(temp.name))
        origin = patch("subprocess.run", side_effect=AssertionError("External command forbidden"))
        origin.start()
        self.addCleanup(origin.stop)

    def request(self, kind, add=True):
        target = dict(row("NetworkManager", "mtu"), kind="topology", target="ers-lab", link_type=kind,
                      old_present=not add, new_present=add, control_iface="management0")
        if kind == "vlan":
            target["vlan_id"] = 42
        return target

    def plan(self, target):
        target["native_config"] = self.api.process(target, "snapshot")["snapshot"]
        return target

    def restore(self, target):
        target["state"] = "ROLLBACK_STARTED"
        for _ in range(2):
            self.assertTrue(self.api.process(target, "restore")["verified"])

    def lab_inventory(self):
        uuid2 = UUID[:-1] + "2"
        other = self.api.connections / "other.nmconnection"
        other.write_text(self.api.nm_file.read_text().replace("lan0", "lan1").replace(UUID, uuid2))
        other.chmod(0o600)
        self.api.extra = f"\n{uuid2}:other:802-3-ethernet:lan1:{other}"
        ports = []
        for i, uid in enumerate((UUID, uuid2)):
            name = f"lan{i}"
            base = self.api.sys_net / name
            (base / "device").mkdir(parents=True)
            mac = f"02:00:00:00:00:0{i}"
            for file, value in {"ifindex": 12+i, "iflink": 12+i, "mtu": 1500, "address": mac}.items():
                (base / file).write_text(str(value))
            ports.append(dict(iface=name, address="1:" + mac.replace(":", ""), index=12+i,
                              profile=uid, controller="", mtu=1500))
        inventory = dict(backend="NetworkManager", target="ers-lab", link_type="bond",
                         control_iface="mgmt", present=False, ports=ports)
        return dict(iface="lan0", kind="member_preview", target="ers-lab", link_type="bond", backend="NetworkManager",
                    control_iface="mgmt", state="PREVIEW_ONLY", members=["lan0", "lan1"], apply_allowed=False,
                    inventory=inventory)

    def test_member_preflight_never_mutates(self):
        target = self.lab_inventory()
        originals = {p: p.read_bytes() for p in self.api.connections.iterdir()}
        with patch.object(self.api, "run", wraps=self.api.run) as commands:
            for kind in ("bridge", "bond"):
                target["link_type"] = target["inventory"]["link_type"] = kind
                result = self.api.process(target, "snapshot")
                self.assertEqual(result["snapshot"], target["inventory"])
                self.assertNotIn("original", result)
            for action in ("apply", "restore"):
                with self.assertRaises(ValueError):
                    self.api.process(target, action)
            self.assertEqual(len(commands.call_args_list), 4)
            for args, _ in commands.call_args_list:
                self.assertIn(args[-1], ("show", "general"))
        self.assertEqual(originals, {p: p.read_bytes() for p in self.api.connections.iterdir()})

    def test_ambiguous_member_profile_and_drift(self):
        target = self.lab_inventory()
        for update in [dict(apply_allowed=True), dict(control_iface="lan1"), dict(plan_id="1"*64),
                       dict(members=["lan0", "lan0"]), dict(backend="ifupdown")]:
            with self.assertRaises(ValueError):
                self.api.process(dict(target, **update), "snapshot")
        self.api.extra += self.api.extra
        with self.assertRaises(ValueError):
            self.api.process(target, "snapshot")
        self.api.extra = self.api.extra[:len(self.api.extra)//2]
        (self.api.sys_net / "lan1" / "ifindex").write_text("98")
        with self.assertRaises(ValueError):
            self.api.process(target, "snapshot")
        (self.api.sys_net / "lan1" / "ifindex").write_text("13")
        (self.api.sys_net / "lan1" / "master").touch()
        with self.assertRaises(ValueError):
            self.api.process(target, "snapshot")

    def test_add_remove_undo(self):
        for kind in ("vlan", "bridge", "bond"):
            with self.subTest(kind=kind):
                create = self.plan(self.request(kind))
                path, _, content = self.api.topology_profile(create)
                self.assertFalse(path.exists())
                self.assertTrue(self.api.process(create, "apply")["verified"])
                self.assertEqual(path.read_text(), content)
                self.assertTrue(self.api.object_kernel(create))
                remove = self.plan(self.request(kind, False))
                self.assertTrue(self.api.process(remove, "apply")["verified"])
                self.assertFalse(path.exists())
                self.restore(remove)
                self.assertEqual(path.read_text(), content)
                self.restore(create)
                self.assertFalse(path.exists())

    def test_recover_staged_file_and_silent_driver(self):
        create = self.plan(self.request("bridge"))
        path, _, content = self.api.topology_profile(create)
        self.api.create_profile(path, content)
        self.restore(create)
        self.assertFalse(path.exists())
        self.api.silent = True
        create = self.plan(self.request("bridge"))
        with self.assertRaises(ValueError):
            self.api.process(create, "apply")
        self.restore(create)
        self.assertFalse(path.exists())

    def test_foreign_changes_block_removal(self):
        create = self.plan(self.request("bridge"))
        self.api.process(create, "apply")
        remove = self.plan(self.request("bridge", False))
        path, _, content = self.api.topology_profile(create)
        foreign = self.api.sys_net / "ers-lab/brif/other"
        foreign.touch()
        with self.assertRaises(ValueError):
            self.api.process(remove, "apply")
        foreign.unlink()
        path.write_text(content + "# external change\n")
        with self.assertRaises(ValueError):
            self.api.process(remove, "apply")
        self.assertTrue(path.exists() and self.api.live)

    def test_refuse_ambiguous_or_invalid(self):
        target = self.request("vlan")
        for update in (dict(vlan_id=0), dict(vlan_id=4095), dict(vlan_id=True), dict(target="ers-../foo"),
                       dict(control_iface="ers-lab"), dict(control_iface="lan0"), dict(link_type="bond"),
                       dict(backend="ifupdown"), dict(old_present=True)):
            with self.assertRaises(ValueError):
                self.api.process(dict(target, **update), "snapshot")
        self.api.extra = "\nagent:ers-lab:vlan::other"
        with self.assertRaises(ValueError):
            self.api.process(target, "snapshot")
        self.api.extra = ""
        self.api.nm_file.write_text(NM)
        with self.assertRaises(ValueError):
            self.api.process(target, "snapshot")
        with self.assertRaises(ValueError):
            self.api.process(dict(row("NetworkManager", "link_settings"), control_iface="mgmt"), "snapshot")


class TestNative(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.api = Fake(self.root)
        self.origin = patch("subprocess.run", side_effect=AssertionError("External command forbidden"))
        self.origin.start()
        self.addCleanup(self.origin.stop)

    def exercise(self, manager, kind, path):
        target = row(manager, kind)
        before = path.read_bytes()
        mode = path.stat().st_mode
        preview = self.api.process(target, "snapshot")
        self.assertTrue(preview["ok"])
        self.assertEqual(path.read_bytes(), before)
        target["native_config"] = preview["snapshot"]
        self.assertTrue(self.api.process(target, "apply")["verified"])
        self.assertNotEqual(path.read_bytes(), before)
        self.assertEqual(path.stat().st_mode, mode)
        target["state"] = "ROLLBACK_STARTED"
        for _ in range(2):
            self.assertTrue(self.api.process(target, "restore")["verified"])
            self.assertEqual(path.read_bytes(), before)

    def test_nm_roundtrips(self):
        for kind in OPTIONS:
            with self.subTest(kind=kind):
                self.exercise("NetworkManager", kind, self.api.nm_file)

    def test_ifup_roundtrips(self):
        for kind in ("mtu", "dns", "dhcp"):
            with self.subTest(kind=kind):
                self.exercise("ifupdown", kind, self.api.interfaces)

    def test_connman_roundtrips(self):
        for kind in ("dhcp", "dns"):
            with self.subTest(kind=kind):
                self.exercise("ConnMan", kind, self.api.settings)

    def test_refuse_unsupported_and_unowned(self):
        for target in (row("ConnMan", "mtu"), row("ifupdown", "route"),
                       dict(row("NetworkManager", "mtu"), iface="other"),
                       dict(row("NetworkManager", "dns"), servers=["invalid"]),
                       dict(row("NetworkManager", "dhcp"), old_ipv4="192.0.2.5/24")):
            with self.assertRaises(ValueError):
                self.api.process(target, "snapshot")
        self.api.service_iface = "other"
        with self.assertRaises(ValueError):
            self.api.process(row("ConnMan", "dhcp"), "snapshot")

    def test_read_only_when_stale(self):
        target = row("NetworkManager", "mtu")
        target["native_config"] = self.api.process(target, "snapshot")["snapshot"]
        self.api.active = "abcd" + UUID[4:]
        with self.assertRaises(ValueError):
            self.api.process(target, "apply")
        self.api.active = UUID
        self.api.process(target, "apply")
        other = self.api.nm_file.read_text() + "# administrator edit\n"
        self.api.nm_file.write_text(other)
        target["state"] = "ROLLBACK_STARTED"
        with self.assertRaises(ValueError):
            self.api.process(target, "restore")
        self.assertEqual(self.api.nm_file.read_text(), other)

    def test_permissions_and_complex_profiles(self):
        self.api.nm_file.chmod(0o644)
        with self.assertRaises(ValueError):
            self.api.process(row("NetworkManager", "mtu"), "snapshot")
        self.api.interfaces.write_text(IFUP + "source /unused\n")
        with self.assertRaises(ValueError):
            self.api.process(row("ifupdown", "dhcp"), "snapshot")
        self.api.interfaces.unlink()
        self.api.interfaces.symlink_to(self.api.nm_file)
        with self.assertRaises(OSError):
            self.api.process(row("ifupdown", "mtu"), "snapshot")

    def test_networkd_roundtrips(self):
        profile = self.root / "lan0.network"
        profile.write_text(NETWORKD)
        links = self.root / "links"
        links.mkdir()
        (links / "42").write_text(f"NETWORK_FILE={profile}\nADMIN_STATE=configured\n")
        folder = Path(str(profile) + ".d")
        with patch.multiple(networkd, NETWORK=self.root, LINKS=links, OWNER=os.geteuid(),
                            reconfigure=lambda target, restore: None):
            for kind in ("mtu", "dns", "dhcp", "address", "route"):
                with self.subTest(kind=kind):
                    target = row("systemd-networkd", kind)
                    target["native_config"] = networkd.process(target, "snapshot")["snapshot"]
                    self.assertTrue(networkd.process(target, "apply")["verified"])
                    current = list(folder.glob("*.conf"))
                    self.assertEqual(len(current), 1)
                    if kind in ("address", "route"):
                        remove = dict(target, new_present=False)
                        remove["native_config"] = networkd.process(remove, "snapshot")["snapshot"]
                        networkd.process(remove, "apply")
                        self.assertFalse(current[0].exists())
                        networkd.process(remove, "restore")
                        self.assertTrue(current[0].exists())
                    for _ in range(2):
                        self.assertTrue(networkd.process(target, "restore")["verified"])
                        self.assertEqual(list(folder.glob("*.conf")), [])
                        self.assertEqual(profile.read_text(), NETWORKD)


if __name__ == "__main__":
    unittest.main()
