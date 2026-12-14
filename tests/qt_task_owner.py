"""Opt-in, owner-bound GUI restart on private loopback. No installed keyring access."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from config_policy import config_fixture


def exercise(agent, host, openssl, layout, legacy):
    with tempfile.TemporaryDirectory(prefix="ers-task-owner-") as tmp:
        root = Path(tmp)
        cfg = config_fixture(root, openssl)
        with socket.socket() as ctl, socket.socket() as aux:
            ctl.bind(("127.0.0.1", 0))
            aux.bind(("127.0.0.1", 0))
            ports = [s.getsockname()[1] for s in (ctl, aux)]
        cfg["network"].update(mode=layout, control_port=ports[0], data_port=ports[1])
        cfg["agent"] = {"device_id": "owner-test-board"}
        (root / "owner-fixture.bin").write_bytes(b"single read-only receipt\n")
        (root / "agent.json").write_text(json.dumps(cfg))
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", XDG_DATA_HOME=str(root / "data"),
                   XDG_CONFIG_HOME=str(root / "config"))
        server = subprocess.Popen([agent, "agent.json"], cwd=root)
        try:
            for _ in range(80):
                try:
                    with socket.create_connection(("127.0.0.1", ports[0]), timeout=.25):
                        break
                except ConnectionRefusedError:
                    if server.poll() is not None:
                        raise
                    time.sleep(.05)
            else:
                raise RuntimeError("Private Agent did not start")
            cases = ("legacy",) if legacy else ("first-pin", "token", "save")
            for scenario in cases:
                subprocess.run([host, *map(str, ports), "test-task-owner-" + scenario],
                               env=env, cwd=root, check=True, timeout=30)
        finally:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=5)
        print("Task owner Qt fixture passed:", layout, "legacy" if legacy else "restart", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("host", type=Path)
    parser.add_argument("openssl", type=Path)
    parser.add_argument("--legacy", action="store_true", help="Expect a build with no authenticated device ID")
    args = parser.parse_args()
    for mode in ("single", "dual"):
        exercise(args.agent.resolve(), args.host.resolve(), args.openssl.resolve(), mode, args.legacy)
