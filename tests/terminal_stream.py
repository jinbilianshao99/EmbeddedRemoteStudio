"""Authenticated PTY_CHUNK loopback. Fixed /bin/cat, disposable fixtures, no shell."""
import base64
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from config_policy import config_fixture
from wire import packet, read_frame, send_request, transact


class Client:
    def __init__(self, sock, token, takeover=False):
        self.sock = sock
        self.sid, self.login = transact(sock, 0, 1, "LOGIN", token=token, takeover=takeover)
        assert self.sid and self.login["status"] == "success"
        self.reader = sock.makefile("rb")
        self.sent, self.credits, self.accepted = {}, {}, {}
        self.blocks, self.repeated, self.finished = {}, {}, {}

    def receive(self):
        h, body = read_frame(self.reader)
        assert h[7] == self.sid
        if h[3] == 2:
            return json.loads(body)
        if h[3] == 3:
            assert h[4:6] == (11, 0) and h[8:11] == (0, 0, 0)
            credit = json.loads(body)
            assert credit["operation"] == "WINDOW_UPDATE"
            i = credit["stream_id"]
            assert self.accepted[i] <= credit["sequence"] <= self.sent[i]
            self.accepted[i] = credit["sequence"]
            assert 0 < credit["credit_bytes"] <= 8192 - self.credits[i]
            self.credits[i] += credit["credit_bytes"]
        else:
            assert h[3:5] == (4, 5) and h[8] == 0
            i, seq = h[9:11]
            blocks = self.blocks[i]
            assert seq <= len(blocks)
            if h[5] == 1:
                assert not body and seq == len(blocks)
                self.finished[i] = True
            else:
                assert h[5] == 8 and 0 < len(body) <= 8192
                if seq < len(blocks):
                    assert blocks[seq] == body
                    self.repeated[i] += 1
                else:
                    blocks.append(body)
        return None

    def until(self, predicate):
        deadline = time.monotonic() + 4
        while not predicate():
            assert time.monotonic() < deadline
            assert self.receive() is None

    def request(self, module, op, **fields):
        send_request(self.sock, self.sid, module, op, **fields)
        while True:
            result = self.receive()
            if result is not None:
                return result

    def open(self, source=None, cursor=0):
        if source is None:
            data = self.request(5, "PTY_OPEN", binary=True)["data"]
        else:
            data = self.request(5, "PTY_ATTACH", binary=True, pty_id=source["pty_id"],
                                reattach_token=source["reattach_token"], last_seq=cursor)["data"]
            assert data["pty_id"] == source["pty_id"]
        i = data["stream_id"]
        assert i >= 8 and i % 2 == 0 and i not in self.blocks
        assert data["window_bytes"] == 65536 and data["input_credit"] == 8192 and data["offset"] == cursor
        self.sent[i] = self.accepted[i] = self.repeated[i] = 0
        self.blocks[i], self.credits[i] = [], 8192
        return data

    def keys(self, i, data):
        assert 0 < len(data) <= self.credits[i]
        self.sock.sendall(packet(4, 5, 8, self.sid, 0, i, self.sent[i], data))
        self.credits[i] -= len(data)
        self.sent[i] += 1

    def ack(self, i, first=0):
        assert self.request(11, "WINDOW_UPDATE", stream_id=i, sequence=len(self.blocks[i]),
                            credit_bytes=sum(map(len, self.blocks[i][first:])))["status"] == "success"

    def output(self, i):
        return b"".join(self.blocks[i])

    def usage(self):
        return self.request(10, "GET_RESOURCE_STATS")["data"]["inUse"]


def run(agent, openssl, root):
    cfg = config_fixture(root, openssl)
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        first, second = a.getsockname()[1], b.getsockname()[1]
    cfg["network"].update(control_port=first, data_port=second, mode="dual")
    cfg["resource"] = {"max_streams_per_session": 4}
    cfg["pty"] = {"enabled": True, "default_shell": "/bin/cat", "scrollback_bytes": 4096}
    (root / "agent.json").write_text(json.dumps(cfg))
    token = (root / "credential").read_text()
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))

    def connect():
        connection = socket.create_connection(("127.0.0.1", first), timeout=4)
        return tls.wrap_socket(connection, server_hostname="localhost")

    proc = subprocess.Popen([agent, "agent.json"], cwd=root)
    try:
        for attempt in range(80):
            try:
                old = connect()
                break
            except ConnectionRefusedError:
                if proc.poll() is not None or attempt == 79:
                    raise
                time.sleep(.03)
        with old:
            peer = Client(old, token)
            assert peer.request(1, "CAPABILITIES")["data"]["pty_stream"]
            ids = [peer.open() for _ in range(4)]
            slow, fast, third, last = [item["stream_id"] for item in ids]
            assert peer.request(5, "PTY_OPEN", binary=True)["code"] == 0x7003
            assert peer.usage()["ptySessions"] == peer.usage()["streams"] == 4
            listed = peer.request(11, "LIST_STREAMS")["data"]
            assert [x["stream_id"] for x in listed if x["kind"] == "PTY"] == [slow, fast, third, last]
            assert "reattach_token" not in json.dumps(listed)
            assert peer.request(5, "PTY_RESIZE", pty_id=ids[1]["pty_id"], rows=31, cols=90)["status"] == "success"
            # The first PTY fills its independent buffer. Without ACKs its
            # master pauses while another terminal receives live binary data.
            peer.keys(slow, (b"q"*119 + b"\n")*26)
            peer.until(lambda: len(peer.output(slow)) == 4096 and peer.credits[slow] == 8192)
            peer.keys(fast, b"scope-fixture-\x00\xff\n")
            peer.until(lambda: b"scope-fixture-\x00\xff\r\n" in peer.output(fast) and peer.credits[fast] == 8192)
            inventory = {row["pty_id"]: row for row in peer.request(5, "PTY_LIST")["data"]}
            assert inventory[ids[0]["pty_id"]]["read_paused"]
            assert inventory[ids[1]["pty_id"]]["rows"] == 31
            assert peer.request(11, "ACK", stream_id=slow, cumulative_seq=0, credit_bytes=0,
                                nack_bitmap="01" + "00"*31)["status"] == "success"
            peer.until(lambda: peer.repeated[slow] == 1)
            assert peer.request(11, "WINDOW_UPDATE", stream_id=slow, sequence=len(peer.blocks[slow]),
                                credit_bytes=4095)["code"] == 0x7007
            pending = len(peer.blocks[slow])
            peer.ack(slow)
            peer.until(lambda: len(peer.output(slow)) == 26*121*2)
            peer.ack(slow, pending)
            peer.ack(fast)
            assert peer.request(5, "PTY_CLOSE", pty_id=ids[0]["pty_id"])["status"] == "success"
            assert peer.request(11, "RESET_STREAM", stream_id=third)["status"] == "success"
            rebound = peer.open(ids[2])
            assert rebound["stream_id"] != third
            peer.keys(rebound["stream_id"], b"\x04")  # EOF on an empty canonical line
            peer.until(lambda: rebound["stream_id"] in peer.finished)
            peer.keys(last, b"rendered\n")
            peer.until(lambda: peer.output(last) == b"rendered\r\n"*2 and peer.credits[last] == 8192)
            # Deliberately withhold last output ACK. A new authenticated
            # connection must present the per-terminal token and byte cursor.
            with connect() as fresh:
                successor = Client(fresh, token, takeover=True)
                assert successor.login["inherited"]["terminals"] == 2
                assert all(item["reattach_token"] not in json.dumps(successor.login) for item in ids)
                assert successor.request(5, "PTY_LIST")["data"] == []
                assert successor.request(11, "LIST_STREAMS")["data"] == []
                event, raw = read_frame(peer.reader)
                assert event[3] == 3 and json.loads(raw)["event"] == "SESSION_TAKEOVER"
                assert peer.reader.read(1) == b""
                peer.reader.close()
                resumed = successor.open(ids[3], len(b"rendered\r\n"))
                i = resumed["stream_id"]
                successor.until(lambda: successor.output(i) == b"rendered\r\n")
                successor.ack(i)
                second_link = successor.open(ids[1], len(peer.output(fast)))
                assert second_link["offset"] == len(peer.output(fast))
                successor.keys(i, b"continued\n")
                successor.until(lambda: successor.output(i).endswith(b"continued\r\n"*2))
                for item in (ids[1], ids[3]):
                    assert successor.request(5, "PTY_CLOSE", pty_id=item["pty_id"])["status"] == "success"
                usage = successor.usage()
                assert usage["streams"] == usage["ptySessions"] == 0
                # An older authorized client may omit the binary capability.
                # The same fixed /bin/cat fixture then uses the original cursor
                # API without allocating a binary stream or replaying input.
                legacy = successor.request(5, "PTY_OPEN")["data"]
                assert "stream_id" not in legacy
                marker = b"legacy-cursor"
                seen, cursor = b"", 0
                deadline = time.monotonic() + 3
                payload = marker + b"\n"
                while seen != (marker + b"\r\n") * 2:
                    assert time.monotonic() < deadline, "legacy PTY response timeout"
                    row = successor.request(5, "PTY_POLL", pty_id=legacy["pty_id"], offset=cursor,
                                            input_base64=base64.b64encode(payload).decode())["data"]
                    payload = b""
                    seen += base64.b64decode(row["output_base64"], validate=True)
                    cursor = row["next_offset"]
                    assert cursor == len(seen)
                    time.sleep(.01)
                assert not successor.usage()["streams"]
                assert successor.request(5, "PTY_CLOSE", pty_id=legacy["pty_id"])["status"] == "success"
                successor.reader.close()
        print("F11/F12: TLS raw bytes, 4 PTYs, backpressure, credit, replay, takeover and EOF passed")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=5)
    audit = (root / "audit.log").read_bytes()
    assert b"legacy-cursor" not in audit
    assert b"scope-fixture" not in audit and b"continued" not in audit
    assert all(item["reattach_token"].encode() not in audit for item in ids)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ers-pty-") as directory:
        run(Path(sys.argv[1]).resolve(), sys.argv[2], Path(directory))
