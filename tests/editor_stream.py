"""Authenticated bounded File pages over the isolated loopback-only fixture."""
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from config_policy import config_fixture
from wire import packet, read_frame, transact


class Peer:
    def __init__(self, sock, root):
        self.sock = sock
        self.sid, reply = transact(sock, 0, 1, "LOGIN", token=(root / "credential").read_text())
        assert self.sid and reply["status"] == "success"
        self.reader = sock.makefile("rb")
        self.req = 1

    def begin(self, operation, module=3, **fields):
        self.req += 1
        body = json.dumps(dict(operation=operation, **fields)).encode()
        self.sock.sendall(packet(1, module, 0, self.sid, self.req, 0, 0, body))
        return self.req

    def reply(self, flags=0, module=3, error=0):
        h, raw = read_frame(self.reader)
        assert h[3:6] == (2, module, flags) and h[7:11] == (self.sid, self.req, 0, 0), (h, raw[:80])
        data = json.loads(raw)
        if error:
            assert data["code"] == error and data["status"] == "error"
        else:
            assert data["status"] == "success"
        return data.get("data")

    def call(self, op, module=3, **fields):
        self.begin(op, module, **fields)
        return self.reply(module=module)

    def read(self, op, **fields):
        self.begin(op, content_stream=True, **fields)
        chunks = []
        while True:
            h, raw = read_frame(self.reader)
            assert h[3:5] == (4, 3) and h[7:11] == (self.sid, self.req, 5, len(chunks)), (h, raw[:80])
            assert len(raw) <= 65536 and h[5] in (1, 8)
            chunks.append(raw)
            if h[5] == 1:
                break
        meta = self.reply()
        content = b"".join(chunks)
        assert meta["content_bytes"] == len(content) and "text" not in meta and "hex" not in meta
        assert meta["stream_id"] == 5
        return meta, content

    def grant(self, source, page, body):
        rid = self.begin("SAVE_TEXT", content_stream=True, path=str(source), offset=page["offset"],
                         expected_version=page["version"], page_bytes=page["page_bytes"],
                         content_bytes=len(body))
        grant = self.reply(8)
        assert grant["ready"] and grant["stream_id"] == 5 and len(body) <= grant["window_bytes"] <= 393216
        return rid

    def finish(self, rid, body):
        for i, start in enumerate(range(0, max(1, len(body)), 65536)):
            flags = 1 if start + 65536 >= len(body) else 8
            self.sock.sendall(packet(4, 3, flags, self.sid, rid, 5, i, body[start:start+65536]))


def exercise(peer, root):
    cap = peer.call("CAPABILITIES", 1)
    assert cap["editor_stream"] and cap["editor_history"] and cap["editor_hex_stream"]
    source = root / "文件.txt"
    original = b"\xef\xbb\xbf" + b"abc\r\n" * 17000
    source.write_bytes(original)
    source.chmod(0o640)
    path = str(source)
    page, data = peer.read("OPEN_TEXT", path=path)
    assert data == original and page["size"] == len(data)
    assert peer.call("LIST_TEXT_BACKUPS", path=path, expected_version=page["version"])["backups"] == []
    changed = original + "测试\n".encode()
    peer.grant(source, page, changed)
    streams = peer.call("LIST_STREAMS", 11)
    assert [(r["kind"], r["stream_id"]) for r in streams] == [("EDITOR", 5)]
    peer.call("RESET_STREAM", 11, stream_id=5)
    assert not peer.call("LIST_STREAMS", 11) and source.read_bytes() == original
    rid = peer.grant(source, page, changed)
    peer.finish(rid, changed)
    saved = peer.reply()
    assert source.read_bytes() == changed and saved["version"] != page["version"]
    assert peer.call("GET_RESOURCE_STATS", 10)["inUse"]["streams"] == 0
    key = dict(path=path, expected_version=saved["version"])
    rows = peer.call("LIST_TEXT_BACKUPS", **key)["backups"]
    assert len(rows) == 1 and rows[0]["restorable"] and not rows[0]["region"]
    key.update(backup_id=rows[0]["id"])
    preview, before = peer.read("PREVIEW_TEXT_BACKUP", **key)
    assert before == original and preview["version"] == saved["version"]
    restored = peer.call("RESTORE_TEXT_BACKUP", **key, confirm_token=preview["confirm_token"])
    assert source.read_bytes() == original and (source.stat().st_mode & 0o777) == 0o640
    assert restored["version"] != saved["version"] and Path(restored["backup"]).read_bytes() == changed
    page, data = peer.read("OPEN_TEXT", path=path)
    rid = peer.grant(source, page, changed)
    source.write_text("external edit")
    peer.finish(rid, changed)
    peer.reply(2, error=0x3003)
    assert source.read_text() == "external edit"
    binary = root / "fixture.raw"
    initial = bytes(range(256)) * 256
    binary.write_bytes(initial + b"end")
    meta, data = peer.read("READ_HEX", path=str(binary), offset=0, length=65536)
    assert data == initial and "hex" not in meta and meta["range_io"]
    patch = b"\x00\xff\x80\x00"
    rid = peer.begin("SAVE_HEX", path=str(binary), offset=2048, length=len(patch),
                     content_bytes=len(patch), content_stream=True, version=meta["version"])
    assert peer.reply(8)["ready"]
    peer.finish(rid, patch)
    report = peer.reply()
    assert report["verified"] and report["length"] == len(patch)
    assert binary.read_bytes() == initial[:2048] + patch + initial[2052:] + b"end"
    updated, sample = peer.read("HEX_READ", path=str(binary), offset=2048, length=4,
                                expected_version=report["version"])
    assert sample == patch and updated["size"] == len(initial)+3
    blank = root / "empty.txt"
    blank.write_bytes(b"")
    page, data = peer.read("OPEN_TEXT", path=str(blank))
    assert data == b""
    rid = peer.grant(blank, page, b"")
    peer.finish(rid, b"")
    assert peer.reply()["size"] == 0
    assert peer.call("GET_RESOURCE_STATS", 10)["inUse"]["streams"] == 0


def run(agent, openssl, root, mode):
    cfg = config_fixture(root, openssl)
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        control, data = first.getsockname()[1], second.getsockname()[1]
    cfg["network"].update(control_port=control, data_port=data, mode=mode)
    (root / "agent.json").write_text(json.dumps(cfg))
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))
    proc = subprocess.Popen([agent, "agent.json"], cwd=root)
    try:
        for attempt in range(80):
            try:
                sock = socket.create_connection(("127.0.0.1", control), timeout=5)
                break
            except ConnectionRefusedError:
                if proc.poll() is not None or attempt == 79:
                    raise
                time.sleep(.03)
        with tls.wrap_socket(sock, server_hostname="localhost") as secure:
            exercise(Peer(secure, root), root)
        print(mode, "binary text and HEX File pages, reset, CAS, history and durable restore: PASS")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    for mode in ("single", "dual"):
        with tempfile.TemporaryDirectory(prefix="ers-edit-") as temp:
            run(str(Path(sys.argv[1]).resolve()), sys.argv[2], Path(temp), mode)
