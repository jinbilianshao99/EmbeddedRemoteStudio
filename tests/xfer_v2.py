"""Negotiated, windowed transfers using ephemeral local TLS and private plain files."""
import hashlib
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from config_policy import config_fixture
from wire import packet, read_frame, transact


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Peer:
    def __init__(self, sock, root):
        self.sock = sock
        self.sid, info = transact(sock, 0, 1, "LOGIN", token=(root / "credential").read_text())
        assert self.sid and info["status"] == "success"
        self.reader = sock.makefile("rb")
        self.request = 1

    def begin(self, module, op, stream=0, **fields):
        self.request += 1
        data = json.dumps(dict(operation=op, **fields)).encode()
        self.sock.sendall(packet(1, module, 0, self.sid, self.request, stream, 0, data))

    def receive(self):
        h, body = read_frame(self.reader)
        assert h[7:9] == (self.sid, self.request)
        return h, body

    def reply(self, module, flags, stream, seq=0, code=0):
        h, body = self.receive()
        assert h[3:6] == (2, module, flags) and h[9:11] == (stream, seq), (h, body[:120])
        obj = json.loads(body)
        if code:
            assert obj["status"] == "error" and obj["code"] == code, obj
            return obj
        assert obj["status"] == "success", obj
        return obj["data"]

    def grant(self, path, data, token=None):
        extra = dict(resume_token=token) if token else {}
        self.begin(12, "CREATE_UPLOAD", 3, path=str(path), size=len(data),
                   sha256=sha(data), window_bytes=262144, **extra)
        grant = self.reply(12, 8, 3)
        assert grant["chunk_size"] == 65536 and grant["window_bytes"] == 262144
        assert grant["stream_id"] == 3 and grant["sha256"] == sha(data)
        assert grant["task_id"].startswith("t-") and len(grant["resume_token"]) == 64
        assert grant["prefix_sha256"] == sha(data[:grant["offset"]])
        return grant

    def chunks(self, data):
        # Fill a multi-frame window before asking for a durable ACK.
        blocks = [data[n:n+65536] for n in range(0, len(data), 65536)]
        for seq, block in enumerate(blocks):
            flags = 8 if seq+1 < len(blocks) else 0x80000008
            self.sock.sendall(packet(4, 12, flags, self.sid, self.request, 3, seq, block))
        consumed = cursor = 0
        while cursor < len(blocks):
            h, raw = self.receive()
            ack = json.loads(raw)
            assert h[3:6] == (3, 11, 0) and h[9] == 3
            assert cursor <= h[10] == ack["cumulative_seq"] == ack["window_update"]["sequence"]
            consumed += ack["window_update"]["credit_bytes"]
            cursor = h[10]
        assert consumed == len(data)
        return cursor

    def finish(self, grant, path, data, seq):
        assert not path.exists()  # No publication on CHUNK acknowledgement.
        self.begin(12, "FINALIZE_UPLOAD", 3, stream_id=3, task_id=grant["task_id"])
        report = self.reply(12, 1, 3, seq)
        assert report["task_id"] == grant["task_id"] and report["path"] == str(path)
        assert report["stream_id"] == 3 and report["size"] == len(data)
        assert report["sha256"] == sha(data) and path.read_bytes() == data

    def download(self, source, expected, offset=0, length=None, resume=False):
        params = dict(path=str(source), offset=offset)
        if length is not None:
            params["length"] = length
        if resume:
            params["prefix_sha256"] = sha(expected[:offset])
        self.begin(11, "OPEN_STREAM", kind="FILE_DOWNLOAD", params=params, window_bytes=262144)
        grant = self.reply(11, 8, 0)
        assert grant["stream_id"] == 1 and grant["size"] == len(expected) and grant["offset"] == offset
        parts = []
        credit = 0
        while True:
            h, raw = self.receive()
            assert h[4] == 12 and h[9:11] == (1, len(parts))
            if h[3] == 2:
                assert h[5] == 1
                obj = json.loads(raw)
                assert obj["status"] == "success"
                report = obj["data"]
                break
            assert h[3] == 4 and h[5] in (8, 0x80000008)
            parts.append(raw)
            credit += len(raw)
            if h[5] & 0x80000000:
                ack = dict(operation="ACK", stream_id=1, cumulative_seq=len(parts), nack_bitmap="00"*32,
                           window_update=dict(operation="WINDOW_UPDATE", sequence=len(parts), credit_bytes=credit))
                self.sock.sendall(packet(3, 11, 0, self.sid, self.request, 1, len(parts), json.dumps(ack).encode()))
                credit = 0
        piece = b"".join(parts)
        assert report["task_id"] == grant["task_id"]
        assert len(piece) == grant["length"] == report["length"]
        assert piece == expected[offset:None if length is None else offset+length]
        assert grant["digest_scope"] == report["digest_scope"] == ("file" if resume or piece == expected else "range")
        assert report["sha256"] == sha(expected if resume else piece)


@contextmanager
def session(agent, root, tls, port):
    proc = subprocess.Popen([agent, "agent.json"], cwd=root)
    try:
        for n in range(80):
            try:
                raw = socket.create_connection(("127.0.0.1", port), timeout=5)
                break
            except ConnectionRefusedError:
                if n == 79 or proc.poll() is not None:
                    raise
                time.sleep(.04)
        with tls.wrap_socket(raw, server_hostname="localhost") as sock:
            peer = Peer(sock, root)
            try:
                yield peer
            finally:
                peer.reader.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def run(agent, openssl, root):
    config = config_fixture(root, openssl)
    with socket.socket() as c, socket.socket() as d:
        c.bind(("127.0.0.1", 0))
        d.bind(("127.0.0.1", 0))
        control, data = c.getsockname()[1], d.getsockname()[1]
    config["network"].update(mode="single", control_port=control, data_port=data)
    config["file_service"]["checkpoint_directory"] = "transfers"
    (root / "agent.json").write_text(json.dumps(config))
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))
    target = root / '档案 "a".dat'
    content = bytes(range(256))*768+b"final"
    position = 2*65536
    with session(agent, root, tls, control) as peer:
        peer.begin(1, "CAPABILITIES")
        caps = peer.reply(1, 0, 0)
        assert caps["xfer_finalize"] and caps["file_download_stream"]
        grant = peer.grant(target, content)
        assert grant["offset"] == 0
        peer.chunks(content[:position])
        assert not target.exists()
        record = json.loads(next((root / "transfers").glob("meta-*.json")).read_text())
        assert record["offset"] == position and record["task_id"] == grant["task_id"]
    with session(agent, root, tls, control) as peer:
        resumed = peer.grant(target, content, grant["resume_token"])
        assert resumed["offset"] == position and resumed["task_id"] == grant["task_id"]
        peer.finish(resumed, target, content, peer.chunks(content[position:]))
        peer.download(target, content)
        peer.download(target, content, 3, 81119)
        peer.download(target, content, position, resume=True)
        empty = root / "empty"
        peer.finish(peer.grant(empty, b""), empty, b"", 0)
        peer.download(empty, b"")
        other = root / "changed-local-draft"
        grant = peer.grant(other, b"first")
        peer.chunks(b"other")
        peer.begin(12, "FINALIZE_UPLOAD", 3, stream_id=3)
        peer.reply(12, 3, 3, code=0x3004)
        assert not other.exists()
        peer.begin(10, "GET_RESOURCE_STATS")
        stats = peer.reply(10, 0, 0)["inUse"]
        assert stats["streams"] == stats["fileTransfers"] == 0
        assert not list((root / "transfers").glob("upload-*"))
        assert not list((root / "transfers").glob("meta-*"))
    print("CREATE/FINALIZE, restart + prefix, no early publication, checksum mismatch, empty/full/range download: PASS")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ers-xfer-v2-") as folder:
        run(str(Path(sys.argv[1]).resolve()), sys.argv[2], Path(folder))
