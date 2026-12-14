"""Prove upload reservations and orphan recovery agree across private restarts.

Only the test executable is ever started. Each candidate process has a new TLS
connection and an explicitly localhost-only configuration; no host services,
real disk exhaustion, system mounts or external file trees are involved.
"""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from config_policy import config_fixture
from transfer_contract import check_upload, send_upload_chunk, upload_ack
from wire import read_frame, send_request, transact


BLOCK = 65536
MIB = 16 * BLOCK


def exercise(agent, openssl, root):
    files = root / "files"
    files.mkdir(mode=0o700)
    checkpoints = root / "checkpoints"
    cfg = config_fixture(root, openssl)
    cfg["file_service"].update(root_whitelist=[str(files)], checkpoint_directory=str(checkpoints))
    cfg["network_manager"] = {"enable_transactions": False}
    token = (root / "credential").read_text()
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))

    def connect(port):
        return tls.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=4),
                               server_hostname="localhost")

    @contextmanager
    def start(cap):
        with socket.socket() as ctrl, socket.socket() as data:
            for sock in (ctrl, data):
                sock.bind(("127.0.0.1", 0))
            ports = ctrl.getsockname()[1], data.getsockname()[1]
        cfg["network"].update(control_port=ports[0], data_port=ports[1], mode="dual")
        cfg["resource"] = {"max_staging_bytes": cap}
        (root / "agent.json").write_text(json.dumps(cfg))
        proc = subprocess.Popen([str(agent), "agent.json"], cwd=root)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise AssertionError("Test Agent unexpectedly exited")
                try:
                    control = connect(ports[0])
                    break
                except ConnectionRefusedError:
                    time.sleep(.03)
            else:
                raise AssertionError("Local test Agent is not ready")
            with control, connect(ports[1]) as data:
                sid, login = transact(control, 0, 1, "LOGIN", token=token)
                assert sid and login["status"] == "success"
                assert transact(data, sid, 1, "BIND", ticket=login["ticket"])[1]["status"] == "success"
                yield proc, data, sid
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    assert proc.wait(timeout=5) == 0
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=4)
                    raise

    def interrupt(proc):
        proc.kill()
        assert proc.wait(timeout=4) == -signal.SIGKILL

    def refused(data, sid, size):
        dest = files / "not-admitted"
        send_request(data, sid, 12, "UPLOAD", stream=3, path=str(dest), size=size)
        with data.makefile("rb") as reader:
            h, raw = read_frame(reader)
        assert h[3:6] == (2, 12, 3) and h[7:10] == (sid, 1, 3)
        assert json.loads(raw)["code"] == 0x7003 and not dest.exists()

    key = secrets.token_hex(32)
    piece = bytes(range(256)) * 256
    whole = piece * 14
    path = files / "resume"
    abandoned = files / "unfinished"
    # Similar-looking names without an authenticated record must be untouched.
    unrelated = files / (".ers-upload-" + "a" * 32)
    unrelated.mkdir(mode=0o700)
    marker = unrelated / "payload"
    marker.write_bytes(b"unrelated")

    def begin_resume(data, sid, reader, prefix):
        send_request(data, sid, 12, "UPLOAD_RESUMABLE", stream=3, path=str(path),
                     size=len(whole), upload_token=key)
        h, raw = read_frame(reader)
        assert h[3:6] == (2, 12, 8) and h[7:11] == (sid, 1, 3, 0)
        assert json.loads(raw) == {"offset": len(prefix), "prefix_sha256": sha256(prefix).hexdigest()}

    with start(2 * MIB) as (proc, data, sid), data.makefile("rb") as reader:
        send_request(data, sid, 12, "UPLOAD", stream=3, path=str(abandoned), size=8 * BLOCK)
        upload_ack(reader, sid, 8, 0)
        for seq in range(4):
            send_upload_chunk(data, sid, seq, piece)
            upload_ack(reader, sid, 8, seq + 1)
        interrupt(proc)
    orphan, = [p for p in files.glob(".ers-upload-*") if p != unrelated]
    assert not abandoned.exists() and (orphan / "payload").stat().st_size == 4 * BLOCK

    with start(2 * MIB) as (proc, data, sid):
        assert orphan.exists()  # fresh and still within budget
        refused(data, sid, 2 * MIB)
        with data.makefile("rb") as reader:
            begin_resume(data, sid, reader, b"")
            send_upload_chunk(data, sid, 0, piece)
            upload_ack(reader, sid, 8, 1)
            interrupt(proc)
    assert not path.exists()
    # A 14-block logical checkpoint reservation plus the four abandoned blocks
    # is above the new 16-block budget. Only the verified orphan may be reclaimed.
    with start(MIB) as (_, data, sid):
        assert not orphan.exists() and marker.read_bytes() == b"unrelated"
        refused(data, sid, 2 * BLOCK + 1)
        check_upload(data, sid, files / "exact-headroom", piece * 2)
        with data.makefile("rb") as reader:
            begin_resume(data, sid, reader, piece)
            for seq in range(13):
                send_upload_chunk(data, sid, seq, piece)
                upload_ack(reader, sid, 8, seq + 1)
            send_upload_chunk(data, sid, 13, sha256(whole).digest(), final=True)
            upload_ack(reader, sid, 1, 13)
        assert path.read_bytes() == whole and not abandoned.exists()
        check_upload(data, sid, files / "released", piece * 16)
        assert not list(checkpoints.glob("upload-*")) and marker.read_bytes() == b"unrelated"
    print("Combined admission: two private interruptions, retained prefix, exact byte limit and release OK")


if __name__ == "__main__":
    fixture = Path(sys.argv[1]).resolve()
    if not __debug__ or fixture.name != "studio-loopback-fixture":
        raise ValueError("Use the dedicated loopback fixture with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="ers-budget-") as folder:
        exercise(fixture, sys.argv[2], Path(folder))
