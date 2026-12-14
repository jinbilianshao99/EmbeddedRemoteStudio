"""Qt application transaction over a disposable loopback-only test server."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from config_policy import config_fixture


def exercise(agent, host, openssl, mode):
    with tempfile.TemporaryDirectory(prefix="ers-file-switch-") as folder:
        root = Path(folder)
        cfg = config_fixture(root, openssl)
        cfg["file_service"]["checkpoint_directory"] = "checkpoints"
        with socket.socket() as c, socket.socket() as d:
            c.bind(("127.0.0.1", 0))
            d.bind(("127.0.0.1", 0))
            control, data = c.getsockname()[1], d.getsockname()[1]
        cfg["network"].update(mode=mode, control_port=control, data_port=data)
        (root / "agent.json").write_text(json.dumps(cfg))
        payload = os.urandom(8 * 1024 * 1024)
        (root / "source").write_bytes(payload)
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", XDG_DATA_HOME=str(root / "host-data"),
                   XDG_CONFIG_HOME=str(root / "host-config"))
        server = subprocess.Popen([agent, "agent.json"], cwd=root)
        try:
            for _ in range(80):
                try:
                    with socket.create_connection(("127.0.0.1", control), timeout=.25):
                        break
                except ConnectionRefusedError:
                    if server.poll() is not None:
                        raise
                    time.sleep(.05)
            else:
                raise RuntimeError("Test listener did not start")
            subprocess.run([host, str(control), str(data), "test-" + mode], cwd=root, env=env,
                           check=True, timeout=40)
            for name in ("uploaded", "downloaded"):
                assert (root / name).read_bytes() == payload
            print("Qt transfer verified", mode, len(payload), hashlib.sha256(payload).hexdigest(), flush=True)
        finally:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=5)


if __name__ == "__main__":
    for layout in ("single", "dual"):
        exercise(*(str(Path(arg).resolve()) for arg in sys.argv[1:]), layout)
