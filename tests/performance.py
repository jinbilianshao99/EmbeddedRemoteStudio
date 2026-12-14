"""100 MiB Qt upload and download, including a genuine Agent process interruption."""
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

agent, host, openssl = (str(Path(arg).resolve()) for arg in sys.argv[1:])
file_size = 100 * 1024 * 1024

with tempfile.TemporaryDirectory(prefix="studio-performance-") as directory:
    root = Path(directory)
    with (root / "source").open("wb") as source:
        for _ in range(100):
            source.write(os.urandom(1024*1024))
    (root / "credential").write_text(secrets.token_hex(32))
    subprocess.run([openssl, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", "device.key",
                    "-out", "device.crt"], cwd=root, check=True, stderr=subprocess.DEVNULL)
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        control, data = (item.getsockname()[1] for item in (a, b))
    config = {"network":{"bind_address":"127.0.0.1","control_port":control,"data_port":data},
              "tls":{"certificate":"device.crt","private_key":"device.key"},
              "authentication":{"credential_file":"credential"},
              "file_service":{"checkpoint_directory":"checkpoints"}}
    (root / "agent.json").write_text(json.dumps(config))
    server = subprocess.Popen([agent, "agent.json"], cwd=root)
    env = {**os.environ, "QT_QPA_PLATFORM":"offscreen", "XDG_DATA_HOME":str(root/"host-data")}
    try:
        time.sleep(.12)
        with subprocess.Popen([host, str(control), str(data), "transfer"], cwd=root, env=env) as gui:
            try:
                deadline=time.monotonic()+10
                observed=0
                while not observed and time.monotonic()<deadline and gui.poll() is None:
                    entries=list((root/"checkpoints").glob("upload-*"))
                    for entry in entries:
                        try:
                            size=entry.stat().st_size
                        except FileNotFoundError:
                            continue
                        if 2*1024*1024 <= size < file_size:
                            observed=size
                            break
                    time.sleep(.001)
                assert observed and not (root/"uploaded").exists()
                server.kill()
                server.wait(timeout=5)
                time.sleep(.15)
                server = subprocess.Popen([agent, "agent.json"], cwd=root)
                gui_result=gui.wait(timeout=40)
                digests={}
                for name in ("source","uploaded","uploaded-fast","downloaded"):
                    with (root/name).open("rb") as file:
                        digests[name]=hashlib.file_digest(file,"sha256").hexdigest()
                assert len(set(digests.values()))==1, digests
                print(json.dumps({"bytes_per_file":file_size,"checkpoint_bytes_before_restart":observed,
                                  "sha256":digests["source"]}),flush=True)
                assert gui_result == 0, "Host transfer or throughput gate failed"
            finally:
                if gui.poll() is None:
                    gui.kill()
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=5)
