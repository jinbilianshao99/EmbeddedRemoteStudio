import json
import struct

header = struct.Struct("!IHHHHIIQQIII")


def make_crc_table():
    table = []
    for index in range(256):
        for _ in range(8):
            index = (index >> 1) ^ (0x82f63b78 if index & 1 else 0)
        table.append(index)
    return table


crc_table = make_crc_table()


def crc32c(data):
    crc = 0xffffffff
    for byte in data:
        crc = crc_table[(crc ^ byte) & 255] ^ (crc >> 8)
    return crc ^ 0xffffffff


def packet(typ, module, flags, session, request, stream, sequence, body):
    raw = header.pack(0x45525333, 3, 48, typ, module, flags, len(body),
                      session, request, stream, sequence, 0)
    return raw[:44] + struct.pack("!I", crc32c(raw[:44] + body)) + body


def transact(sock, session, module, operation, **fields):
    send_request(sock, session, module, operation, **fields)
    with sock.makefile("rb") as reader:
        response, payload = read_frame(reader)
        assert response[3] == 2
        return response[7], json.loads(payload)


def send_request(sock, session, module, operation, stream=0, **fields):
    body = json.dumps(dict(operation=operation, **fields)).encode()
    sock.sendall(packet(1, module, 0, session, 1, stream, 0, body))


def read_frame(reader):
    raw = reader.read(header.size)
    if not raw:
        raise EOFError
    response = header.unpack(raw)
    payload = reader.read(response[6])
    assert len(payload) == response[6]
    assert response[-1] == crc32c(raw[:44] + payload)
    return response, payload


