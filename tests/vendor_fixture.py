#!/usr/bin/python3
"""Network backend fixture restricted to the private test namespace and loopback."""
import json
import os
from pathlib import Path
import subprocess
import sys

if Path("/run/ers-network-test-namespace").read_text().strip()!=os.readlink("/proc/self/ns/net"):
    raise SystemExit(1)
config=Path("native-mtu.json")
row=json.load(sys.stdin)
if row["iface"]!="lo" or row["kind"]!="mtu":
    raise SystemExit(1)
operation=sys.argv[1]
if operation=="snapshot":
    print(json.dumps({"ok":True,"snapshot":json.loads(config.read_text())}))
elif operation in ("apply","restore"):
    native=row["native_config"]
    value=dict(native,mtu=row["new_mtu"]) if operation=="apply" else native
    config.write_text(json.dumps(value))
    if operation=="apply" and Path("fail-vendor").exists():
        raise SystemExit(1)
    subprocess.run(["ip","link","set","lo","mtu",str(value["mtu"])],check=True)
    print(json.dumps({"ok":True,"verified":json.loads(config.read_text())==value}))
else:
    raise SystemExit(1)
