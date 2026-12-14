"""Read one system snapshot from Device Agent over an attached POSIX serial port."""
import argparse
import hmac
import json
import os
import select
import termios
import time
import tty
from pathlib import Path

from wire import packet, read_frame


class SerialReader:
    def __init__(self, fd):
        self.fd=fd

    def read(self, size):
        data=bytearray()
        deadline=time.monotonic()+10
        while len(data)<size:
            left=deadline-time.monotonic()
            if left<=0 or not select.select([self.fd],[],[],left)[0]:
                raise TimeoutError("UART response deadline")
            block=os.read(self.fd,size-len(data))
            if not block:
                raise EOFError("UART disconnected")
            data.extend(block)
        return bytes(data)


def configure(fd):
    tty.setraw(fd)
    attrs=termios.tcgetattr(fd)
    attrs[4]=termios.B115200
    attrs[5]=termios.B115200
    attrs[2]|=termios.CLOCAL | termios.CREAD
    termios.tcsetattr(fd,termios.TCSANOW,attrs)


def query(fd, token, noise=b""):
    reader=SerialReader(fd)

    def request(module, operation, identifier, prefix=b"", **fields):
        body=json.dumps(dict(operation=operation,**fields)).encode()
        os.write(fd,prefix+packet(1,module,0,0,identifier,0,0,body))
        response, payload=read_frame(reader)
        assert response[3]==2 and response[8]==identifier
        result=json.loads(payload)
        if result["status"]!="success":
            raise PermissionError(result.get("error","UART request rejected"))
        return result

    reply=request(1,"SERIAL_CHALLENGE",1,prefix=noise)
    nonce=bytes.fromhex(reply["nonce"])
    assert len(nonce)==32
    request(1,"SERIAL_PROVE",2,proof=hmac.digest(token,nonce,"sha256").hex())
    return request(2,"GET_SYSTEM_INFO",3)["data"]


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("device")
    parser.add_argument("credential",type=Path)
    arguments=parser.parse_args()
    fd=os.open(arguments.device,os.O_RDWR|os.O_NOCTTY|os.O_CLOEXEC)
    try:
        configure(fd)
        token=arguments.credential.read_bytes().rstrip(b"\r\n")
        print(json.dumps(query(fd,token),indent=2))
    finally:
        os.close(fd)
