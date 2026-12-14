"""Common Xfer assertions over authenticated, disposable local test connections."""
import hashlib
import json
from wire import packet, read_frame, send_request


def check_download(sock, sid, path, expected, offset=0, operation="DOWNLOAD"):
    fields = {} if not offset else {"offset": offset,
                                    "prefix_sha256": hashlib.sha256(expected[:offset]).hexdigest()}
    send_request(sock, sid, 12, operation, stream=1, path=str(path), **fields)
    chunks = []
    with sock.makefile("rb") as reader:
        while True:
            frame, payload = read_frame(reader)
            assert frame[4] == 12 and frame[7:10] == (sid, 1, 1)
            assert frame[10] == len(chunks)
            if frame[3] == 2:
                assert frame[5] == 1
                assert json.loads(payload) == {
                    "status": "success",
                    "size": len(expected),
                    "sha256": hashlib.sha256(expected).hexdigest(),
                }
                break
            assert frame[3] == 4 and frame[5] == 8 and 0 < len(payload) <= 65536
            chunks.append(payload)
    assert b"".join(chunks) == expected[offset:]


def send_upload_chunk(sock, sid, sequence, payload, final=False):
    sock.sendall(packet(4, 12, 1 if final else 8, sid, 1, 3, sequence, payload))


def upload_ack(reader, sid, flags, sequence):
    frame, payload = read_frame(reader)
    assert frame[3:6] == (2, 12, flags)
    assert frame[7:11] == (sid, 1, 3, sequence)
    if flags == 3:
        assert json.loads(payload)["status"] == "error"
    else:
        assert not payload


def check_upload(sock, sid, path, binary, failure=None):
    send_request(sock, sid, 12, "UPLOAD", stream=3, path=str(path), size=len(binary))
    with sock.makefile("rb") as reader:
        if failure == "exists":
            upload_ack(reader, sid, 3, 0)
            return
        upload_ack(reader, sid, 8, 0)
        sequence = 0
        for offset in range(0, len(binary), 65536):
            send_upload_chunk(sock, sid, sequence, binary[offset:offset + 65536])
            sequence += 1
            upload_ack(reader, sid, 8, sequence)
        assert not path.exists()
        if failure == "race":
            path.write_bytes(b"keep")
        digest = b"\0" * 32 if failure == "hash" else hashlib.sha256(binary).digest()
        send_upload_chunk(sock, sid, sequence, digest, final=True)
        upload_ack(reader, sid, 3 if failure else 1, 0 if failure else sequence)
    if failure == "hash":
        assert not path.exists()
    else:
        assert path.read_bytes() == (b"keep" if failure == "race" else binary)
