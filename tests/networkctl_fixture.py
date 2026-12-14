#!/usr/bin/python3 -I
"""Private network namespace stand-in for systemd-networkd."""
import os
from pathlib import Path
import re
import subprocess
import sys

assert Path("/run/ers-network-test-namespace").read_text().strip()==os.readlink("/proc/self/ns/net")
assert sys.argv[1]=="--no-pager"
if sys.argv[2:] == ["reload"]:
    sys.exit(0)
assert sys.argv[2:]==["reconfigure","lo"]
base=Path("/run/profiles/lo.network")
drop=Path(str(base)+".d/90-device-agent-mtu.conf")
mtu=int(re.search(r"MTUBytes=(\d+)",(drop if drop.exists() else base).read_text()).group(1))
assert mtu in (1600,1700)
subprocess.run(["ip","link","set","lo","mtu",str(mtu)],check=True)
