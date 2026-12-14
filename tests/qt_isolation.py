"""Two throwaway Agent instances. No LAN, batch operations or machine trust changes."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time


def run(agent, host, openssl, root):
    def tls(*args):
        subprocess.run([openssl, *args], cwd=root, check=True, timeout=8,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tls("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Test-only issuer", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "issuer.key",
        "-out", "test-ca.crt")
    (root / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    for serial, leaf in enumerate(("a/device", "b/device", "b/rotation"), 1):
        (root / leaf).parent.mkdir(exist_ok=True)
        tls("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
            "-out", leaf + ".csr", "-keyout", leaf + ".key")
        tls("x509", "-req", "-in", leaf + ".csr", "-CA", "test-ca.crt", "-CAkey", "issuer.key",
            "-days", "1", "-set_serial", str(serial), "-extfile", "leaf.ext", "-out", leaf + ".crt")

    with contextlib.ExitStack() as reservation:
        ports = []
        for _ in range(4):
            sock = reservation.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
    for index, name in enumerate(("a", "b")):
        local = root / name
        token = local / "credential"
        token.write_text(secrets.token_hex(32))
        token.chmod(0o600)
        (local / "payload").write_bytes(os.urandom(262144))
        cfg = {"network": {"bind_address": "127.0.0.1", "control_port": ports[index*2],
                           "data_port": ports[index*2+1], "mode": "single" if index == 0 else "dual"},
               "tls": {"certificate": "device.crt", "private_key": "device.key"},
               "authentication": {"credential_file": "credential"},
               "file_service": {"root_whitelist": [str(local)], "deny_paths": [str(local / "private")]},
               "agent": {"device_id": "fixture-" + name}}
        (local / "agent.json").write_text(json.dumps(cfg))
        if name == "b":
            cfg["tls"] = {"certificate": "rotation.crt", "private_key": "rotation.key"}
            (local / "rotation.json").write_text(json.dumps(cfg))

    def stop(process):
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)

    with contextlib.ExitStack() as children:
        def start(name, port, config):
            proc = subprocess.Popen([agent, config], cwd=root / name)
            children.callback(stop, proc)
            for _ in range(80):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.25):
                        return proc
                except ConnectionRefusedError:
                    if proc.poll() is not None:
                        raise
                    time.sleep(.05)
            raise RuntimeError("temporary listener did not start")
        a = start("a", ports[0], "agent.json")
        b = start("b", ports[2], "agent.json")
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", XDG_DATA_HOME=str(root / "host-data"),
                   XDG_CONFIG_HOME=str(root / "host-config"))
        gui = subprocess.Popen([host, str(ports[0]), str(ports[1]), "isolation", str(ports[2]),
                                str(ports[3])], env=env, cwd=root)
        children.callback(stop, gui)
        deadline = time.monotonic() + 20
        while not (root / "rotate-now").exists():
            assert time.monotonic() < deadline and gui.poll() is None, "isolation incomplete"
            time.sleep(.04)
        assert (root / "from-b").read_bytes() == (root / "b" / "payload").read_bytes()
        assert a.poll() is None and b.poll() is None
        stop(b)
        start("b", ports[2], "rotation.json")
        assert gui.wait(timeout=20) == 0
        print("Two distinct workspace sessions, selective disconnect, peer file, CA-valid pin change rejected")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ers-isolation-") as tmp:
        run(*(str(Path(a).resolve()) for a in sys.argv[1:]), Path(tmp))
