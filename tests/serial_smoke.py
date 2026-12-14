import json
import os
import pty
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from serial_query import configure, query

agent, openssl = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix="studio-uart-") as directory:
    root=Path(directory)
    subprocess.run([openssl,"req","-new","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=localhost","-keyout","device.key","-out","device.crt"],
                   cwd=root,stderr=subprocess.DEVNULL,check=True)
    token=secrets.token_hex(32).encode()
    (root/"credential").write_bytes(token)
    settings={"network":{"bind_address":"127.0.0.1"},"authentication":{"credential_file":"credential"},
              "tls":{"certificate":"device.crt","private_key":"device.key"}}
    (root/"agent.json").write_text(json.dumps(settings))
    master, slave=pty.openpty()
    try:
        configure(slave)
        for supplied in (b"x"*64,token):
            child=subprocess.Popen([agent,"serial-info","agent.json",os.ttyname(slave)],cwd=root)
            try:
                time.sleep(.05)
                if supplied==token:
                    data=query(master,supplied,noise=b"boot message ERX\r\n")
                    assert data["hostname"]
                    assert child.wait(timeout=4)==0
                else:
                    try:
                        query(master,supplied)
                    except PermissionError:
                        assert child.wait(timeout=4)==1
                    else:
                        raise AssertionError("Wrong serial credential accepted")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=3)
    finally:
        os.close(master)
        os.close(slave)
