"""Optional Linux comparison with procps, coreutils and iproute2."""
import json
import os
import re
import subprocess
from wire import transact


def compare_link(links, iface, command, check):
    """Compare only the explicitly named local interface. No discovery."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", iface):
        raise ValueError("Provide one explicit Linux interface name")
    rows = [row for row in links if row.get("name") == iface]
    if len(rows) != 1:
        raise AssertionError("Requested link not uniquely reported by Agent")
    sample = json.loads(command("ip", "-j", "-s", "link", "show", "dev", iface))
    if len(sample) != 1 or sample[0].get("ifname") != iface:
        raise AssertionError("iproute2 returned a different link")
    row, stats = rows[0], sample[0]["stats64"]
    for direction in ("rx", "tx"):
        key = direction + "_bytes"
        # An extended counter can include rollover. Compare the current raw
        # kernel value, not the accumulated high-order bits from the Agent.
        actual = row.get(key + "_raw", row[key])
        expected = stats[direction]["bytes"]
        if type(actual) is not int or type(expected) is not int or min(actual, expected) < 0:
            raise AssertionError("Missing interface counters")
        check(iface + ":" + key, actual, expected)


def compare(sock, session, include_network=True):
    env = dict(os.environ, LC_ALL="C")

    def command(*args):
        return subprocess.check_output(args, env=env, text=True)

    def check(name, actual, expected, scale=None):
        delta = abs(actual - expected) / (scale or max(expected, 1))
        print(f"{name} agent={actual} reference={expected} deviation={delta:.4%}", flush=True)
        assert delta < .05, name

    def snapshot():
        return transact(sock, session, 2, "GET_SYSTEM_INFO")[1]["data"]

    # Align the Agent interval with the second top frame. Ignore top's initial
    # frame, which has a different measurement window.
    snapshot()
    output = command("top", "-b", "-n2", "-d3", "-p", str(os.getpid()))
    data = snapshot()
    idle, wait = re.findall(r"([\d.]+) id,\s+([\d.]+) wa", output)[-1]
    check("cpu_percent", data["cpu_percent"], 100-float(idle)-float(wait), 100)
    ram = command("free", "-b").splitlines()[1].split()
    for key, column in (("ram_bytes", 1), ("ram_used_bytes", 2), ("ram_available_bytes", -1)):
        check(key, data[key], int(ram[column]))
    disk = command("df", "-B1", "--output=size,used,avail", "/").splitlines()[-1].split()
    for key, value in zip(("root_total_bytes", "root_used_bytes", "root_available_bytes"), disk):
        check(key, data[key], int(value))
    if not include_network:
        print("Network counters not compared in the local CPU/memory/storage fixture", flush=True)
        return
    links = transact(sock, session, 4, "LIST_INTERFACES")[1]["data"]
    compare_link(links, "lo", command, check)
    explicit = os.environ.get("STUDIO_REFERENCE_IFACE")
    if explicit is not None and explicit != "lo":
        compare_link(links, explicit, command, check)
