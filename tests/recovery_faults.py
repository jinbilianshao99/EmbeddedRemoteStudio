"""Design §14.3. Private single-use storage errors, never a real volume or device."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
from contextlib import contextmanager

from config_policy import config_fixture
from recovery import reap_children, until
from transfer_contract import check_upload, send_upload_chunk, upload_ack
from wire import packet, read_frame, send_request, transact


def fault_env(root, library):
    return dict(os.environ, LD_PRELOAD=str(library), STUDIO_TEST_FILE_FAULT_ROOT=str(root))


def run(agent, openssl, library, probe, root):
    # Never preload a production executable, use a supplied device configuration,
    # or enable this test by changing regular Agent settings.
    if (agent.name != "studio-loopback-fixture" or probe.name != "studio-journal-fault-probe"
            or library.name != "libstudio-test-file-faults.so"
            or any(c.isspace() or c == ":" for c in str(library))):
        raise ValueError("Expected the three dedicated Linux test artifacts")
    files = root / "file-faults"
    files.mkdir(mode=0o700)
    cfg = config_fixture(root, openssl)
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        control, stream = a.getsockname()[1], b.getsockname()[1]
    cfg["network"].update(control_port=control, data_port=stream, mode="dual")
    cfg["network_manager"] = {"enable_transactions": False}
    cfg["file_service"].update(checkpoint_directory=str(files / "checkpoints"))
    cfg["command"] = {"templates": [{"id": "pause", "label": "bounded",
                                      "executable": "/bin/sleep", "fixed": ["2"]}]}
    (root / "agent.json").write_text(json.dumps(cfg))
    result = subprocess.run([agent, "status", "agent.json"], cwd=root, capture_output=True, timeout=3)
    assert result.returncode == 1 and b"Local IPC is not part" in result.stderr
    for case in "123456":
        folder = root / case / "file-faults"
        folder.mkdir(mode=0o700, parents=True)
        subprocess.run([probe, case], cwd=folder, env=fault_env(folder, library), timeout=4, check=True)
    print("WAL: 6/6 snapshot, intent, action intent, decision, index and rollback outcome", flush=True)

    tls = ssl.create_default_context(cafile=str(root / "device.crt"))
    token = (root / "credential").read_text()

    def connect(port):
        sock = socket.create_connection(("127.0.0.1", port), timeout=4)
        return tls.wrap_socket(sock, server_hostname="localhost")

    @contextmanager
    def session(inject):
        proc = subprocess.Popen([agent, "agent.json"], cwd=root,
                                env=fault_env(files, library) if inject else None)
        def ready():
            if proc.poll() is not None:
                raise AssertionError("Fixture startup failed")
            try:
                return connect(control)
            except ConnectionRefusedError:
                return None
        try:
            with until(ready, bool, "fixture startup") as channel, connect(stream) as data:
                sid, reply = transact(channel, 0, 1, "LOGIN", token=token)
                assert sid and reply["status"] == "success"
                assert transact(data, sid, 1, "BIND", ticket=reply["ticket"])[1]["status"] == "success"
                yield proc, channel, data, sid
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    assert proc.wait(timeout=5) == 0
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                    raise

    marker = files / "inject"

    def arm(case):
        with marker.open("x") as out:
            out.write(case)

    def check_failure(case, failure):
        assert not marker.exists(), "Fault did not match " + case
        expected = 0x3005 if case in "bghenva" else 0x3002
        assert failure["status"] == "error" and failure["code"] == expected, (case, failure)
        assert not list(files.glob(".ers-*")), "Leaked staged payload"

    def rejected(reader, sid, case):
        frame, body = read_frame(reader)
        assert frame[3:6] == (2, 12, 3) and frame[7:10] == (sid, 1, 3)
        check_failure(case, json.loads(body))

    checkpoints = files / "checkpoints"
    prefix, tail = bytes(range(256)) * 256, b"not-acknowledged-yet"
    checkpoint = files / "resume.bin"
    key = secrets.token_hex(32)

    def begin(data, sid, mux=False):
        options = {"window_bytes": 65536} if mux else {}
        send_request(data, sid, 12, "UPLOAD_RESUMABLE", stream=3, path=str(checkpoint),
                     size=len(prefix+tail), upload_token=key, **options)

    def offset(reader, expected):
        frame, body = read_frame(reader)
        assert frame[3:6] == (2, 12, 8) and frame[9:11] == (3, 0)
        assert json.loads(body) == {"offset": len(expected),
                                   "prefix_sha256": hashlib.sha256(expected).hexdigest()}

    with session(True) as (proc, channel, data, sid):
        document = files / "document.txt"
        document.write_bytes(b"original\n")
        _, response = transact(channel, sid, 3, "READ_TEXT", path=str(document))
        fields = dict(path=str(document), text="replacement\n", version=response["data"]["version"])
        for case in "wsrbg":
            arm(case)
            check_failure(case, transact(channel, sid, 3, "SAVE_TEXT", **fields)[1])
            assert document.read_bytes() == b"original\n"
        assert transact(channel, sid, 3, "SAVE_TEXT", **fields)[1]["status"] == "success"
        assert document.read_bytes() == b"replacement\n"

        destination = files / "new.bin"
        for case in "uhfe":
            arm(case)
            send_request(data, sid, 12, "UPLOAD", stream=3, path=str(destination), size=len(tail))
            with data.makefile("rb") as reader:
                upload_ack(reader, sid, 8, 0)
                send_upload_chunk(data, sid, 0, tail)
                if case in "fe":
                    upload_ack(reader, sid, 8, 1)
                    send_upload_chunk(data, sid, 1, hashlib.sha256(tail).digest(), final=True)
                rejected(reader, sid, case)
            assert not destination.exists()
        check_upload(data, sid, destination, tail)
        print("Editor + staged upload: 9/9 injected failures retained originals; clean retry passed", flush=True)

        for case in "oa":
            arm(case)
            begin(data, sid)
            with data.makefile("rb") as reader:
                rejected(reader, sid, case)
            assert not checkpoint.exists() and not list(checkpoints.iterdir())

        # One real ACK precedes the fault. Never advance resume state past it.
        for case in "cndv":
            begin(data, sid, mux=case == "v")
            with data.makefile("rb") as reader:
                offset(reader, b"" if case == "c" else prefix)
                if case == "c":
                    send_upload_chunk(data, sid, 0, prefix)
                    upload_ack(reader, sid, 8, 1)
                if case == "v":
                    _, reply = transact(channel, sid, 5, "RUN_DIAGNOSTIC", command="pause",
                                        idempotency_key="storage-pause")
                    task_id = reply["data"]["task_id"]
                    before = until(lambda: transact(channel, sid, 10, "QUERY_TASK", task_id=task_id)[1]["data"],
                                   lambda row: row["status"] == "RUNNING", "bounded diagnostic")
                arm(case)
                if case == "v":
                    # A whole MUX window is pending. Neither a normal ACK nor
                    # window credit may precede the error on the data channel.
                    data.sendall(packet(4, 12, 8, sid, 1, 3, 0, tail[:7]) +
                                 packet(4, 12, 8 | 0x80000000, sid, 1, 3, 1, tail[7:]))
                else:
                    send_upload_chunk(data, sid, 1 if case == "c" else 0, tail)
                rejected(reader, sid, case)
            saved, = checkpoints.glob("upload-*")
            assert saved.read_bytes() == prefix and not checkpoint.exists(), case
        until(lambda: transact(channel, sid, 10, "GET_RESOURCE_STATS")[1]["data"]["inUse"]["fileTransfers"],
              lambda count: count == 0, "release of transfer quota")
        proc.kill()
        assert proc.wait(timeout=3) == -signal.SIGKILL

    # Restart without the test library, carrying only the real checkpoint/journal.
    with session(False) as (_, channel, data, sid):
        _, replay = transact(channel, sid, 5, "RUN_DIAGNOSTIC", command="pause",
                             idempotency_key="storage-pause")
        resumed = replay["data"]
        assert resumed["task_id"] == task_id and resumed["status"] == "UNKNOWN"
        assert resumed["rev"] > before["rev"] and not resumed["cancelable"]
        begin(data, sid)
        with data.makefile("rb") as reader:
            offset(reader, prefix)
            send_upload_chunk(data, sid, 0, tail)
            upload_ack(reader, sid, 8, 1)
            send_upload_chunk(data, sid, 1, hashlib.sha256(prefix+tail).digest(), final=True)
            upload_ack(reader, sid, 1, 1)
        assert checkpoint.read_bytes() == prefix + tail and not list(checkpoints.iterdir())
        assert document.read_bytes() == b"replacement\n" and destination.read_bytes() == tail
    records = (root / "audit.log").read_text()
    assert token not in records and key not in records
    rows = [json.loads(line) for line in records.splitlines()]
    assert sum(row["operation"] == "LOGIN" for row in rows) == 2
    for name, count in (("SAVE_TEXT", 5), ("UPLOAD", 4), ("UPLOAD_RESUMABLE", 6)):
        assert sum(row["operation"] == name and row["result"] != "success" for row in rows) == count
    print("Checkpoint: 6/6 directory, write and sync faults; SIGKILL, resume, task dedupe, audit passed")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "Cannot adopt isolated child processes")
    with tempfile.TemporaryDirectory(prefix="ers-storage-") as folder:
        try:
            run(Path(sys.argv[1]).resolve(), sys.argv[2], Path(sys.argv[3]).resolve(),
                Path(sys.argv[4]).resolve(), Path(folder))
        finally:
            reap_children()
