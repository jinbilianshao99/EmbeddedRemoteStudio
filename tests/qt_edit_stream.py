"""Binary editor and confirmed restore over disposable, authenticated loopback TLS."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from config_policy import config_fixture


def exercise(agent, host, openssl, mode, legacy=False, events=False):
    with tempfile.TemporaryDirectory(prefix="ers-qt-editor-") as tmp:
        root = Path(tmp)
        cfg = config_fixture(root, openssl)
        with socket.socket() as c, socket.socket() as d:
            c.bind(("127.0.0.1", 0))
            d.bind(("127.0.0.1", 0))
            control, data = c.getsockname()[1], d.getsockname()[1]
        cfg["network"].update(mode=mode, control_port=control, data_port=data)
        (root / "fixture.txt").write_bytes(b"\xef\xbb\xbfinitial\r\n" + b"bounded sample line\r\n"*4000)
        (root / "fixture.bin").write_bytes(bytes(range(256)) * 315)
        (root / "agent.json").write_text(json.dumps(cfg))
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
                raise RuntimeError("Loopback listener did not start")
            # Only change which features are expected. The build on the other end
            # negotiates the actual protocol; no forced downgrade is allowed.
            expectation = "test-editor-stream-legacy" if legacy else "test-editor-stream"
            if events:
                expectation = "test-editor-stream-events"
            subprocess.run([host, str(control), str(data), expectation], cwd=root, env=env,
                           check=True, timeout=30)
            print("Qt editor fixture passed:", expectation, mode, flush=True)
        finally:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("host", type=Path)
    parser.add_argument("openssl", type=Path)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--events", action="store_true", help="Require current read-only, owner-scoped event receipts")
    selection.add_argument("--legacy", action="store_true",
                        help="Expect a trusted build predating streamed edits; do not change negotiation")
    opt = parser.parse_args()
    for layout in ("single", "dual"):
        exercise(str(opt.agent.resolve()), str(opt.host.resolve()), str(opt.openssl.resolve()), layout, opt.legacy, opt.events)
