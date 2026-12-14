"""Local control and lifecycle checks using a private config and loopback listener."""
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
import time
from wire import read_frame, transact


def run(agent, openssl, root):
    subprocess.run([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=localhost","-keyout","key","-out","cert"],cwd=root,
                   check=True,stderr=subprocess.DEVNULL)
    token=secrets.token_hex(32)
    (root/"token").write_text(token)
    (root/"token").chmod(0o600)
    tls=ssl.create_default_context(cafile=str(root/"cert"))
    with socket.socket() as a, socket.socket() as b:
        for s in (a,b):
            s.bind(("127.0.0.1",0))
        first,second=a.getsockname()[1],b.getsockname()[1]
    path=root/"agent.json"

    def configure(port,workers):
        path.write_text(json.dumps({
            "network":{"bind_address":"127.0.0.1","mode":"single","control_port":port},
            "tls":{"certificate":"cert","private_key":"key"},
            "authentication":{"credential_file":"token"},
            "file_service":{"enabled":port==second,"stream_window_bytes":65536},
            "command":{"allow_shell":port==second,"default_timeout_ms":1250,
                       "max_output_size":4096,"shell_path":"/bin/sh"},
            "resource":{"blocking_io_threads":workers}
        }))

    def cli(action,expected=0):
        result=subprocess.run([agent,action],cwd=root,capture_output=True,timeout=4)
        assert result.returncode==expected,(action,result)
        return result.stdout

    def login(port,workers):
        for _ in range(80):
            try:
                sock=tls.wrap_socket(socket.create_connection(("127.0.0.1",port),timeout=4),
                                     server_hostname="localhost")
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise AssertionError("No listener")
        sid,reply=transact(sock,0,1,"LOGIN",token=token)
        assert reply["status"]=="success",reply
        assert len(os.listdir(f"/proc/{proc.pid}/task"))==2+workers
        assert str(proc.pid).encode() in cli("status")
        return sock,sid

    def shutdown(sock):
        with sock.makefile("rb") as reader:
            header,body=read_frame(reader)
            assert header[3]==3 and json.loads(body)["event"]=="SERVER_SHUTDOWN"

    configure(first,1)
    cli("status",3)
    with subprocess.Popen([agent,"start","agent.json"],cwd=root) as proc:
        try:
            sock,sid=login(first,1)
            with sock:
                _,caps=transact(sock,sid,1,"CAPABILITIES")
                assert caps["data"]["allow_shell"] is False
                for flag in ("file_service","file_operations","text_editor","hex_editor",
                             "editor_stream","upload_resume","download_resume","file_download_stream"):
                    assert caps["data"][flag] is False,flag
                target=str(root/"blocked")
                for module,op,params in ((3,"LIST_DIRECTORY",{"path":str(root)}),
                                         (3,"CREATE_FILE",{"path":target}),
                                         (12,"CREATE_UPLOAD",{"path":target,"size":1}),
                                         (11,"OPEN_STREAM",{"kind":"FILE_DOWNLOAD","params":{"path":target}})):
                    _,denied=transact(sock,sid,module,op,**params)
                    assert denied["code"]==0x1004,denied
                assert not Path(target).exists()
                for module,op in ((5,"EXECUTE"),(10,"CREATE_TASK")):
                    _,denied=transact(sock,sid,module,op,command="touch shell-disabled")
                    assert denied["code"]==0x1004,denied
                _,diagnostic=transact(sock,sid,5,"RUN_DIAGNOSTIC",command="uname")
                assert diagnostic["status"]=="success",diagnostic
                assert not (root/"shell-disabled").exists()
                path.write_text("{}")
                proc.send_signal(signal.SIGHUP)
                time.sleep(.25)
                assert transact(sock,sid,1,"PING")[1]["status"]=="success"
                configure(second,2)
                proc.send_signal(signal.SIGHUP)
                shutdown(sock)
            sock,sid=login(second,2)
            with sock:
                _,caps=transact(sock,sid,1,"CAPABILITIES")
                assert caps["data"]["file_service"] and caps["data"]["mux_window_bytes"]==65536
                assert caps["data"]["upload_window"]==1
                for credit,reason in (({"window_bytes":65537},"Invalid stream window"),
                                      ({"window":2},"Invalid upload window")):
                    _,reply=transact(sock,sid,12,"UPLOAD",stream=3,path=target,size=1,**credit)
                    assert reply["status"]=="error" and reason in str(reply),reply
                    assert not Path(target).exists()
                assert transact(sock,sid,3,"LIST_DIRECTORY",path=str(root))[1]["status"]=="success"
                assert caps["data"]["allow_shell"] and caps["data"]["default_timeout_ms"]==1250
                for module,op in ((5,"EXECUTE"),(10,"CREATE_TASK")):
                    for invalid in (None,False,"1500",999,3600001):
                        _,reply=transact(sock,sid,module,op,command="true",timeout_ms=invalid)
                        assert reply["code"]==0x1001,reply
                    _,reply=transact(sock,sid,module,op,command="head -c 8192 /dev/zero")
                    task_id=reply["data"]["task_id"]
                    for _ in range(100):
                        _,report=transact(sock,sid,10,"QUERY_TASK",task_id=task_id)
                        task=report["data"]
                        if task["status"]=="SUCCEEDED": break
                        time.sleep(.02)
                    assert task["status"]=="SUCCEEDED"
                    assert task["deadline_ms"]-task["create_ms"]==1250
                    assert task["truncated"] and task["output_size"]==4096
                started=time.monotonic()
                _,job=transact(sock,sid,5,"EXECUTE",command="trap '' TERM; exec /bin/sleep 30",timeout_ms=1000)
                task_id=job["data"]["task_id"]
                while time.monotonic()-started<7:
                    _,reply=transact(sock,sid,10,"QUERY_TASK",task_id=task_id)
                    task=reply["data"]
                    if task["status"]=="FAILED":
                        break
                    time.sleep(.08)
                assert task["status"]=="FAILED" and task["error_code"]==0x5002,task
                assert 4<=time.monotonic()-started<7
                cli("stop")
                shutdown(sock)
            assert proc.wait(timeout=5)==0
            cli("status",3)
        finally:
            if proc.poll() is None:
                proc.kill()


with tempfile.TemporaryDirectory() as folder:
    run(sys.argv[1],sys.argv[2],Path(folder))
