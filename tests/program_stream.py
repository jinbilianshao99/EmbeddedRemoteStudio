"""F14 authenticated framed program log stream, synthetic channels only."""
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from config_policy import config_fixture
from wire import read_frame, send_request, transact


def run(agent, openssl, root):
    cfg = config_fixture(root, openssl)
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        first, second = a.getsockname()[1], b.getsockname()[1]
    cfg["network"].update(control_port=first, data_port=second, mode="dual")
    out, err = root / "out", root / "err"
    cfg["process_manager"] = {"profiles": [{
        "id": "fixture", "executable": "/bin/sleep", "arguments": ["8"],
        "stdout_log": str(out), "stderr_log": str(err),
        "log_policy": {"mode": "copytruncate"}}]}
    (root / "agent.json").write_text(json.dumps(cfg))
    token = (root / "credential").read_text()
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))

    def connect():
        sock = socket.create_connection(("127.0.0.1", first), timeout=3)
        return tls.wrap_socket(sock, server_hostname="localhost")

    proc = subprocess.Popen([agent, "agent.json"], cwd=root)
    try:
        for attempt in range(80):
            try:
                channel = connect()
                break
            except ConnectionRefusedError:
                if proc.poll() is not None or attempt == 79:
                    raise
                time.sleep(.03)
        with channel, channel.makefile("rb") as reader:
            sid, login = transact(channel, 0, 1, "LOGIN", token=token)
            assert sid and login["status"] == "success"

            def request(module, operation, **fields):
                send_request(channel, sid, module, operation, **fields)
                h, body = read_frame(reader)
                assert h[3:5] == (2, module) and h[7] == sid, h
                return json.loads(body)

            def subscribe(which="stdout", window=65536, **fields):
                return request(6, "SUBSCRIBE_LOG", profile_id="fixture", which=which,
                               window_bytes=window, **fields)

            def chunk(seq, flags=8):
                h, body = read_frame(reader)
                assert h[3:6] == (4, 6, flags) and h[7:11] == (sid, 0, 6, seq), h
                return body

            assert request(6, "PROCESS_START", id="fixture")["status"] == "success"
            assert subscribe("other")["code"] == 0x1001
            assert subscribe(tail_bytes=24577)["code"] == 0x1001
            info = subscribe(tail_bytes=0)["data"]
            assert info["stream_id"] == 6 and info["offset"] == 0
            assert subscribe("stderr")["code"] == 0x1002
            out.write_bytes(b"alpha")
            err.write_bytes(b"stderr")
            assert chunk(0) == b"alpha"  # no poll / list request
            with out.open("ab") as handle:
                handle.write(b"beta")
            time.sleep(.25)
            rows = request(11, "LIST_STREAMS")["data"]
            assert len(rows) == 1 and rows[0]["in_flight"] == 5
            assert request(11, "ACK", stream_id=6, cumulative_seq=0, credit_bytes=0,
                           nack_bitmap="01" + "00"*31)["status"] == "success"
            assert chunk(0) == b"alpha"
            assert request(11, "WINDOW_UPDATE", stream_id=6, sequence=1, credit_bytes=1)["code"] == 0x7007
            assert request(11, "WINDOW_UPDATE", stream_id=6, sequence=1, credit_bytes=5)["status"] == "success"
            assert chunk(1) == b"beta"
            assert request(11, "CLOSE_STREAM", stream_id=6)["status"] == "success"
            assert subscribe("stderr", epoch=info["epoch"], offset=5)["code"] == 0x7006
            assert subscribe(epoch=info["epoch"], offset=10)["code"] == 0x7006
            assert subscribe("stderr", tail_bytes=3)["data"]["offset"] == 3
            assert chunk(0) == b"err"
            assert request(11, "RESET_STREAM", stream_id=6)["status"] == "success"
        time.sleep(.15)
        with connect() as channel, channel.makefile("rb") as reader:
            sid, login = transact(channel, 0, 1, "LOGIN", token=token)
            assert sid and login["status"] == "success"
            assert request(11, "LIST_STREAMS")["data"] == []
            assert subscribe(epoch=info["epoch"], offset=5)["data"]["offset"] == 5
            assert chunk(0) == b"beta"
            with out.open("ab") as handle:
                handle.write(b"x"*32768)
            time.sleep(.25)
            assert request(11, "WINDOW_UPDATE", stream_id=6, sequence=1, credit_bytes=4)["status"] == "success"
            assert b"expired" in chunk(1, 3)
            assert subscribe(epoch=info["epoch"], offset=9)["code"] == 0x7006
            assert request(11, "LIST_STREAMS")["data"] == []
            assert subscribe("stderr", window=131072, tail_bytes=3)["data"]["offset"] == 3
            assert chunk(0) == b"err"
            with err.open("ab") as handle:
                handle.write(b"two")
            assert chunk(1) == b"two"  # two frames before the first ACK
            assert request(11, "WINDOW_UPDATE", stream_id=6, sequence=2, credit_bytes=6)["status"] == "success"
            err.write_bytes(b"replaced")
            assert b"expired" in chunk(2, 3)
            assert request(6, "PROCESS_STOP", id="fixture")["status"] == "success"
        print("F14: authenticated push, isolation, withheld credit, retransmit, reconnect, gap/reset passed")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ers-stream-") as directory:
        run(Path(sys.argv[1]).resolve(), sys.argv[2], Path(directory))
