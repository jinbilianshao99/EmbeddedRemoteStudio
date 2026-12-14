"""F17/F18: authenticated, read-only Core transfers over TLS using synthetic files."""
import csv
import io
import json
import socket
import ssl
import sys
import tempfile
from pathlib import Path

from config_policy import config_fixture
from wire import packet
from xfer_v2 import session, sha

FILTER = {"module": "XFER", "operation": "DOWNLOAD_CORE"}
HISTORY = 180


def request(peer, module, op, **fields):
    peer.begin(module, op, **fields)
    return peer.reply(module, 0, 0)


def download(peer, path, expected, offset=0):
    params = {"offset": offset, "prefix_sha256": sha(expected[:offset])} if offset else {}
    peer.begin(12, "DOWNLOAD_CORE", 1, path=str(path), window_bytes=65536, **params)
    received = bytearray(expected[:offset])
    sequence = 0
    while len(received) < len(expected):
        h, block = peer.receive()
        assert h[3:6] == (4, 12, 0x80000008) and h[9:11] == (1, sequence)
        assert 0 < len(block) <= 65536
        received.extend(block)
        sequence += 1
        ack = dict(operation="ACK", stream_id=1, cumulative_seq=sequence, nack_bitmap="00"*32,
                   window_update=dict(operation="WINDOW_UPDATE", sequence=sequence, credit_bytes=len(block)))
        peer.sock.sendall(packet(3, 11, 0, peer.sid, peer.request, 1, sequence, json.dumps(ack).encode()))
    h, raw = peer.receive()
    assert h[3:6] == (2, 12, 1) and h[9:11] == (1, sequence)
    reply = json.loads(raw)
    assert reply["status"] == "success" and reply["size"] == len(expected)
    assert received == expected and reply["sha256"] == sha(received)


def deny(peer, path, **params):
    peer.begin(12, "DOWNLOAD_CORE", 1, path=str(path), window_bytes=65536, **params)
    # The very first frame must be an error, not a prefix of the requested data.
    reply = peer.reply(12, 3, 1, code=0x3002)
    assert "sha256" not in reply and "data" not in reply


def check_leases(peer, streams=0):
    usage = request(peer, 10, "GET_RESOURCE_STATS")["inUse"]
    assert usage["fileTransfers"] == 0 and usage["streams"] == streams


def seed_history(root):
    # Simulate rotated, older audit data containing synthetic, unredacted text.
    history = root / "audit.log.1"
    with history.open("x", encoding="utf-8") as out:
        history.chmod(0o600)
        for index in range(HISTORY):
            row = dict(FILTER, event_id=f"fixture-{index}", ts_ms=index+1, result="success",
                       target='/synthetic/样本,"' + 'a'*400 + '"', detail="token=marker-to-hide",
                       content="omitted-field")
            out.write(json.dumps(row) + "\n")


def snapshot(peer, fmt, count, while_open):
    page = request(peer, 8, "AUDIT_EXPORT_START", format=fmt, params=FILTER)
    assert page["sequence"] == 0 and page["more"]
    check_leases(peer, 1)
    # A new matching audit record must NOT be included in an existing snapshot.
    while_open()
    pages = [page["content"]]
    while page["more"]:
        assert len(pages) < 8
        page = request(peer, 8, "AUDIT_EXPORT_NEXT", sequence=len(pages))
        assert page["sequence"] == len(pages) and not page["skipped_lines"]
        pages.append(page["content"])
    check_leases(peer)
    text = "".join(pages)
    assert "marker-to-hide" not in text and "omitted-field" not in text
    assert "token=***" in text and "fixture-body" not in text
    rows = (list(csv.DictReader(io.StringIO(text))) if fmt == "csv" else
            [json.loads(line) for line in text.splitlines()])
    assert len(rows) == page["total"] == count
    assert [row["event_id"] for row in rows[:HISTORY]] == [f"fixture-{n}" for n in range(HISTORY)]
    assert len({row["event_id"] for row in rows}) == count
    assert all(row["module"] == "XFER" and row["operation"] == "DOWNLOAD_CORE" for row in rows)
    assert all(row["session_id"] == str(peer.sid) for row in rows[HISTORY:])
    assert all(row["detail"] == "sha256_sent" for row in rows[HISTORY:] if row["result"] == "success")
    assert [row["result"] for row in rows[HISTORY:HISTORY+5]] == ["success"]*2 + ["failure"]*3


def run(agent, openssl, root):
    config = config_fixture(root, openssl)
    with socket.socket() as ctrl, socket.socket() as data:
        ctrl.bind(("127.0.0.1", 0))
        data.bind(("127.0.0.1", 0))
        port = ctrl.getsockname()[1]
        config["network"].update(mode="single", control_port=port, data_port=data.getsockname()[1])
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))
    folder = root / "fixtures"
    folder.mkdir()
    sample = folder / "core.synthetic"
    body = bytes(range(256))*768 + b"fixture-body"
    sample.write_bytes(body)
    config["debug"] = dict(enabled=True, core_search_paths=[str(folder)], max_core_download_bytes=len(body))
    config["audit"] = dict(enabled=True, path="audit.log")
    settings = root / "agent.json"
    settings.write_text(json.dumps(config))
    seed_history(root)
    with session(agent, root, tls, port) as peer:
        caps = request(peer, 1, "CAPABILITIES")
        assert caps["debug"] and caps["coredump"] and caps["max_core_download_bytes"] == len(body)
        assert caps["audit_query"] and caps["audit_export_snapshot"]
        listing = request(peer, 7, "CORE_LIST")["cores"]
        assert len(listing) == 1 and listing[0]["mtime_ms"] > 0
        assert listing[0]["name"] == sample.name and listing[0]["size"] == len(body)
        assert listing[0]["path"] == str(sample)
        download(peer, sample, body)
        download(peer, sample, body, offset=65536)
        outside = root / "core.not-listed"
        outside.write_bytes(b"fixture-body")
        big = folder / "core.oversize"
        big.write_bytes(body + b"1")
        deny(peer, outside)
        deny(peer, big)
        deny(peer, sample, offset=65536, prefix_sha256=sha(b"old draft"))
        check_leases(peer)
        result = request(peer, 8, "QUERY_AUDIT", params=dict(FILTER, limit=5))
        assert result["total"] == HISTORY+5
        events = result["events"]
        assert len(events) == 5 and all(row["session_id"] == str(peer.sid) for row in events)
        assert all(row["error_code"] == 0x3002 for row in events[:3])
        assert all(row["target"] == str(sample) and row["detail"] == "sha256_sent" for row in events[3:])
        snapshot(peer, "json", HISTORY+5, lambda: download(peer, sample, body))
        snapshot(peer, "csv", HISTORY+6, lambda: download(peer, sample, body))
        assert request(peer, 8, "AUDIT_EXPORT_START", format="json", params=FILTER)["more"]
        check_leases(peer, 1)
        peer.begin(8, "AUDIT_EXPORT_STOP")
        h, raw = peer.receive()
        assert h[3:6] == (2, 8, 0) and json.loads(raw)["status"] == "success"
        check_leases(peer)
    config["debug"]["enabled"] = False
    settings.write_text(json.dumps(config))
    with session(agent, root, tls, port) as peer:
        caps = request(peer, 1, "CAPABILITIES")
        assert not caps["debug"] and not caps["coredump"] and "max_core_download_bytes" not in caps
        peer.begin(7, "CORE_LIST")
        peer.reply(7, 2, 0, code=0x1002)
        deny(peer, sample)
        check_leases(peer)
    assert sample.read_bytes() == body
    print("Core TLS full/resume SHA-256, policy rejection, query, JSONL/CSV snapshots and lease release: PASS")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ers-core-audit-") as folder:
        run(str(Path(sys.argv[1]).resolve()), sys.argv[2], Path(folder))
