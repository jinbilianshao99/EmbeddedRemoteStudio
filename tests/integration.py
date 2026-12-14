import base64
import hashlib
import json
import os
import secrets
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from transfer_contract import check_download, check_upload, send_upload_chunk, upload_ack
from wire import crc32c, packet, read_frame, send_request, transact

agent, openssl, *host = sys.argv[1:]
assert crc32c(b"123456789") == 0xe3069283
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    subprocess.run([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=Studio Integration CA","-addext","basicConstraints=critical,CA:TRUE",
                    "-addext","keyUsage=critical,keyCertSign,cRLSign","-addext","subjectKeyIdentifier=hash",
                    "-keyout","test-ca.key",
                    "-out","test-ca.crt"],cwd=root,stderr=subprocess.DEVNULL,check=True)
    (root / "server.ext").write_text("basicConstraints=critical,CA:FALSE\n"
                                    "keyUsage=digitalSignature,keyEncipherment\n"
                                    "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
                                    "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")

    def generate_leaf(stem,serial):
        subprocess.run([openssl,"req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=localhost",
                        "-keyout",stem+".key","-out",stem+".csr"],
                       cwd=root,stderr=subprocess.DEVNULL,check=True)
        subprocess.run([openssl,"x509","-req","-in",stem+".csr","-CA","test-ca.crt","-CAkey","test-ca.key",
                        "-days","1","-set_serial",str(serial),"-extfile","server.ext","-out",stem+".crt"],
                       cwd=root,stderr=subprocess.DEVNULL,check=True)

    generate_leaf("device",1)
    token = secrets.token_hex(32)
    (root / "credential").write_text(token)
    with socket.socket() as a, socket.socket() as b:
        for s in (a, b):
            s.bind(("127.0.0.1", 0))
        control, data = (s.getsockname()[1] for s in (a, b))
    config = json.loads((Path(__file__).resolve().parents[1] / "deploy/agent.json").read_text())
    config["network"].update(control_port=control, data_port=data)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as discovery_port:
        discovery_port.bind(("127.0.0.1",0))
        discover = discovery_port.getsockname()[1]
    config["discovery"] = {"enabled":True,"port":discover}
    config["agent"] = {"device_id":"integration-fixture"}
    config["extensions"] = {"gpio":[{"pin":65535,"label":"test probe"}]}
    config["pty"] = {"enabled": True}
    config["resource"] = {"max_file_transfers":1,"max_workers":2,"max_tasks":2,"max_staging_bytes":1048576}
    core_directory = root / "crash-dumps"
    core_directory.mkdir()
    core_file = core_directory / "core.fixture"
    core_bytes = b"\xff" * (1024 * 1024) + b"core end"
    core_file.write_bytes(core_bytes)
    (core_directory / "core.symlink").symlink_to(core_file.name)
    (core_directory / "ordinary.txt").touch()
    config["debug"] = {"core_search_paths": [str(core_directory)+"/", str(root / "missing-core")],
                       "core_list_limit": 1, "max_core_download_bytes": len(core_bytes)}
    log_file=root/"system-test.log"
    log_file.write_text("<7>demo verbose\n<2>demo alert token=concealed\n<1>other\n")
    log_link=root/"system-linked.log"
    log_link.symlink_to(core_file)
    alias=root/"log-alias"
    alias.symlink_to(root, target_is_directory=True)
    config["debug"]["log_paths"]=[str(root/"system-*.log"),str(alias/"system-*.log")]
    config["command"] = {"templates":[{"id":"literal","label":"Literal fixture","executable":"/usr/bin/printf",
        "fixed":["%s"],"parameters":[{"name":"value","type":"string"}]}]}
    config["process_manager"] = {"profiles": [
        {"id":"sleep","executable":"/bin/sleep","arguments":["35"]},
        {"id":"failure","executable":"/bin/false","restart_policy":{"mode":"on_failure","max_retries":2,
            "initial_delay_ms":250,"max_delay_ms":350}},
        *[{"id":name,"executable":"/bin/sh","working_directory":str(root),
           "arguments":["-c", 'if test -f "$0"; then exec /bin/sleep 15; fi; touch "$0"; exit 1', name+".marker"],
           "restart_policy":{"mode":"on_failure","max_retries":1,"initial_delay_ms":100,
                             "stable_uptime_ms":stable,"window_ms":window}}
          for name,stable,window in (("stable",700,60000),("window",60000,1000))],
        {"id":"echo","executable":"/bin/echo","arguments":["hello from process"]},
    ]}
    for mode,script in [
            ("agent_pipe","head -c 2097152 /dev/zero; printf end; printf errors >&2"),
            ("copytruncate","head -c 8192 /dev/zero; sleep .45; printf end"),
            ("reopen_signal","trap 'exec >> reopened; printf reopened; exit 0' USR1; "
                             "head -c 8192 /dev/zero; for i in 1 2 3 4 5; do sleep .2; done")]:
        config["process_manager"]["profiles"].append({
            "id":mode,"executable":"/bin/sh","arguments":["-c",script],"working_directory":str(root),
            "stdout_log":str(root/("reopened" if mode=="reopen_signal" else mode+".out")),
            "stderr_log":str(root/(mode+".err")),
            "log_policy":{"mode":mode,"max_file_bytes":1048576 if mode=="agent_pipe" else 4096,"rotate_keep":2}})
    network_test = os.environ.get("STUDIO_NETWORK_TXN_TEST") == "1"
    if network_test:
        marker = Path("/run/ers-network-test-namespace")
        if not marker.is_file() or marker.read_text().strip() != os.readlink("/proc/self/ns/net"):
            raise RuntimeError("Network tests must run through tests/network_namespace.sh")
        resolver = root / "isolated-resolver"
        resolver.write_text("nameserver 127.0.0.1\noptions rotate\n")
        config["network_manager"] = {"enable_transactions": True, "resolver_path": str(resolver)}
    (root / "agent.json").write_text(json.dumps(config))
    checked = subprocess.run([agent, "config-check", "agent.json"], cwd=root, capture_output=True)
    assert checked.returncode == 0
    invalid_config = json.loads(json.dumps(config))
    invalid_config["network"]["bind_address"] = "0.0.0.0"
    (root / "invalid-agent.json").write_text(json.dumps(invalid_config))
    invalid = subprocess.run([agent, "config-check", "invalid-agent.json"], cwd=root, capture_output=True)
    assert invalid.returncode == 2 and b"bind_address" in invalid.stderr
    invalid_config = json.loads(json.dumps(config))
    invalid_config["network"].pop("bind_address", None)
    invalid_config["network"]["bind_interface"] = "ersnever0"
    (root / "invalid-agent.json").write_text(json.dumps(invalid_config))
    invalid = subprocess.run([agent, "config-check", "invalid-agent.json"], cwd=root, capture_output=True)
    assert invalid.returncode == 2 and b"bind_interface" in invalid.stderr
    context = ssl.create_default_context(cafile=str(root / "test-ca.crt"))

    def connect(port):
        return context.wrap_socket(socket.create_connection(("127.0.0.1", port), 2),
                                   server_hostname="localhost")

    initial_env = dict(os.environ)
    fault_library = os.environ.get("STUDIO_FILE_FAULTS_LIBRARY")
    fault_root = root / "file-faults"
    if fault_library:
        fault_root.mkdir(mode=0o700)
        initial_env["LD_PRELOAD"] = fault_library
        initial_env["STUDIO_TEST_FILE_FAULT_ROOT"] = str(fault_root)
    proc = subprocess.Popen([agent, "agent.json"], cwd=root, env=initial_env)
    peer = None
    try:
        for attempt in range(50):
            try:
                channel = connect(control)
                break
            except ConnectionRefusedError:
                if attempt == 49 or proc.poll() is not None:
                    raise
                time.sleep(.05)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            request=json.dumps({"studio_discover":1,"nonce":"deadbeef1234","proto_min":3,"proto_max":3}).encode()
            udp.sendto(request,("127.0.0.1",discover))
            announcement=json.loads(udp.recv(1401))
            assert announcement["device_id"]=="integration-fixture" and announcement["nonce"]=="deadbeef1234"
            assert announcement["control_port"]==control and announcement["data_port"]==data
            assert announcement["addresses"] == [{"iface":"lo","family":"ipv4","addr":"127.0.0.1"}]
            assert isinstance(announcement["uptime_s"],int) and announcement["uptime_s"] >= 0
            assert all(isinstance(announcement["capabilities"][name],bool) for name in ("network_manager","process_manager"))
            key=subprocess.check_output([openssl,"x509","-in",str(root/"device.crt"),"-noout","-pubkey"])
            der=subprocess.check_output([openssl,"pkey","-pubin","-outform","DER"],input=key)
            assert announcement["tls_fingerprint_sha256"]==hashlib.sha256(der).hexdigest()
        with channel:
            sid, reply = transact(channel, 0, 1, "LOGIN", token=token)
            threads = set(os.listdir(f"/proc/{proc.pid}/task"))
            assert len(threads)<=4
            with socket.create_connection(("127.0.0.1",control),2) as handshake, connect(control) as partial:
                partial.sendall(packet(1,1,0,0,1,0,0,b"{}")[:17])
                channel.sendall(b"".join(packet(5,1,0,sid,n,0,0,b"check") for n in range(1,22)))
                with channel.makefile("rb") as reader:
                    for n in range(1,22):
                        frame, body = read_frame(reader)
                        assert frame[3]==6 and frame[8]==n and body==b"check"
                assert set(os.listdir(f"/proc/{proc.pid}/task"))==threads
            if fault_library:
                target = fault_root / "document.txt"
                target.write_bytes(b"original\n")
                _, snapshot = transact(channel,sid,3,"READ_TEXT",path=str(target))
                version = snapshot["data"]["version"]
                for operation in "wsr":
                    marker = fault_root / "inject"
                    marker.write_text(operation)
                    _, rejected = transact(channel,sid,3,"SAVE_TEXT",path=str(target),
                                           text="replacement\n",version=version)
                    assert rejected["status"] == "error" and rejected["code"] == 0x3002
                    assert not marker.exists() and target.read_bytes() == b"original\n"
                    assert not list(fault_root.glob(".ers-*"))
                _, saved = transact(channel,sid,3,"SAVE_TEXT",path=str(target),
                                    text="replacement\n",version=version)
                assert saved["status"] == "success" and target.read_bytes() == b"replacement\n"
            with connect(data) as stream:
                transact(stream, sid, 1, "BIND", ticket=reply["ticket"])
                for operation in ("UPLOAD","UPLOAD_RESUMABLE"):
                    send_request(stream,sid,12,operation,stream=3,path=str(root/"overquota"),size=1048577,
                                 upload_token=secrets.token_hex(32))
                    with stream.makefile("rb") as reader:
                        frame, payload = read_frame(reader)
                        assert frame[5]==3 and json.loads(payload)["code"]==0x7003
                    assert not (root/"overquota").exists()
                binary = os.urandom(2 * 65536 + 9)
                (root / "binary").write_bytes(binary)
                (root / "empty").touch()
                (root / "binary-link").symlink_to("binary")
                os.mkfifo(root / "fifo")
                if network_test:
                    disk = Path("/run/ers-storage")
                    disk.mkdir()
                    full_target = disk / "document.bin"
                    send_request(stream,sid,12,"UPLOAD",stream=3,path=str(full_target),size=65536)
                    with stream.makefile("rb") as reader:
                        upload_ack(reader,sid,8,0)
                        free = os.statvfs(disk)
                        with (disk / "fill").open("wb") as filler:
                            os.posix_fallocate(filler.fileno(),0,free.f_frsize*free.f_bavail)
                            send_upload_chunk(stream,sid,0,b"x"*65536)
                            frame, failure = read_frame(reader)
                            assert frame[3:6] == (2,12,3) and json.loads(failure)["code"] == 0x3005
                        (disk / "fill").unlink()
                    assert not list(disk.iterdir())
                held = root / "held-upload"
                send_request(stream, sid, 12, "UPLOAD", stream=3, path=str(held), size=1)
                with stream.makefile("rb") as reader:
                    upload_ack(reader, sid, 8, 0)
                    _, usage = transact(channel, sid, 10, "GET_RESOURCE_STATS")
                    assert usage["data"]["inUse"]["fileTransfers"] == 1
                    send_request(channel, sid, 12, "DOWNLOAD", stream=1, path=str(root / "binary"))
                    with channel.makefile("rb") as control_reader:
                        rejected, data_bytes = read_frame(control_reader)
                        assert rejected[3:6] == (2, 12, 3) and json.loads(data_bytes)["code"] == 0x7003
                    send_upload_chunk(stream, sid, 0, b"x")
                    upload_ack(reader, sid, 8, 1)
                    send_upload_chunk(stream, sid, 1, hashlib.sha256(b"x").digest(), final=True)
                    upload_ack(reader, sid, 1, 1)
                assert held.read_bytes() == b"x"
                # A partial following frame must not suppress the 100 ms credit update.
                stalled = root / "stalled"
                send_request(stream,sid,12,"UPLOAD",stream=3,path=str(stalled),size=6,window_bytes=65536)
                with stream.makefile("rb") as reader:
                    upload_ack(reader,sid,8,0)
                    second=packet(4,12,8,sid,1,3,1,b"def")
                    started=time.monotonic()
                    stream.sendall(packet(4,12,8,sid,1,3,0,b"abc")+second[:17])
                    for seq in (1,2):
                        frame,payload=read_frame(reader)
                        ack=json.loads(payload)
                        assert frame[3:6]==(3,11,0) and ack["cumulative_seq"]==seq
                        assert ack["window_update"]["credit_bytes"]==3
                        assert 0.075<=time.monotonic()-started<1.5
                        if seq==1:
                            started=time.monotonic()
                            stream.sendall(second[17:])
                    send_upload_chunk(stream,sid,2,hashlib.sha256(b"abcdef").digest(),final=True)
                    upload_ack(reader,sid,1,2)
                assert stalled.read_bytes()==b"abcdef"
                # Withhold the first half of a MUX upload and require a selective NACK.
                ordered = root / "reordered"
                send_request(stream,sid,12,"UPLOAD",stream=3,path=str(ordered),size=6,window_bytes=65536)
                with stream.makefile("rb") as reader:
                    upload_ack(reader,sid,8,0)
                    stream.sendall(packet(4,12,8|0x80000000,sid,1,3,1,b"def"))
                    frame,payload=read_frame(reader)
                    ack=json.loads(payload)
                    assert frame[3:6]==(3,11,0) and ack["nack_bitmap"]=="01"+"00"*31
                    assert ack["cumulative_seq"]==0 and not ack["window_update"]["credit_bytes"]
                    stream.sendall(packet(4,12,8|0x80000000,sid,1,3,0,b"abc"))
                    frame,payload=read_frame(reader)
                    ack=json.loads(payload)
                    assert ack["cumulative_seq"]==2 and ack["window_update"]["credit_bytes"]==6
                    send_upload_chunk(stream,sid,2,hashlib.sha256(b"abcdef").digest(),final=True)
                    upload_ack(reader,sid,1,2)
                assert ordered.read_bytes()==b"abcdef"
                send_request(stream,sid,12,"DOWNLOAD",stream=1,path=str(ordered),window_bytes=65536)
                with stream.makefile("rb") as reader:
                    for seq,credit,bitmap in ((0,0,"01"),(1,6,"00")):
                        frame,part=read_frame(reader)
                        assert frame[10]==0 and frame[5]&0x80000000 and part==b"abcdef"
                        ack={"operation":"ACK","stream_id":1,"cumulative_seq":seq,
                             "nack_bitmap":bitmap+"00"*31,"window_update":{
                             "operation":"WINDOW_UPDATE","sequence":seq,"credit_bytes":credit}}
                        stream.sendall(packet(3,11,0,sid,1,1,seq,json.dumps(ack).encode()))
                    frame,reply_body=read_frame(reader)
                    assert frame[5]==1 and json.loads(reply_body)["sha256"]==hashlib.sha256(b"abcdef").hexdigest()
                check_download(stream, sid, root / "binary", binary)
                check_download(stream, sid, root / "binary", binary, offset=65536)
                check_download(stream, sid, root / "binary", binary, offset=len(binary))
                send_request(stream, sid, 12, "DOWNLOAD", stream=1, path=str(root / "binary"),
                             offset=65536, prefix_sha256="0"*64)
                with stream.makefile("rb") as reader:
                    frame, payload = read_frame(reader)
                    assert frame[3] == 2 and frame[5] == 3
                    assert "checkpoint" in json.loads(payload)["error"]
                check_download(stream, sid, root / "empty", b"")
                check_download(stream, sid, core_file, core_bytes, offset=65536, operation="DOWNLOAD_CORE")
                large = core_directory / "core.large"
                with large.open("wb") as sparse:
                    sparse.truncate(len(core_bytes)+1)
                outside = root / "core.outside"
                outside.touch()
                (core_directory / "redirect").symlink_to(root)
                for path in (large, outside, core_directory / "core.symlink", core_directory / "ordinary.txt",
                             core_directory / ".." / outside.name, core_directory / "redirect" / outside.name):
                    send_request(stream, sid, 12, "DOWNLOAD_CORE", stream=1, path=str(path))
                    with stream.makefile("rb") as reader:
                        frame, payload = read_frame(reader)
                        assert frame[3] == 2 and frame[5] == 3, path
                large.unlink()
                for path in (root / "binary-link", root / "fifo", Path("/proc/version")):
                    send_request(stream, sid, 12, "DOWNLOAD", stream=1, path=str(path))
                    with stream.makefile("rb") as reader:
                        frame, payload = read_frame(reader)
                        assert frame[3] == 2 and frame[5] == 3
                        assert json.loads(payload)["status"] == "error"
                check_upload(stream, sid, root / "uploaded", binary)
                check_upload(stream, sid, root / "uploaded-empty", b"")
                check_upload(stream, sid, root / "uploaded", b"other", failure="exists")
                assert (root / "uploaded").read_bytes() == binary
                check_upload(stream, sid, root / "bad-hash", binary, failure="hash")
                check_upload(stream, sid, root / "raced", b"other", failure="race")
                assert not list(root.glob(".ers-upload-*"))
                transact(stream, sid, 1, "PING")
                send_request(stream, sid, 12, "UPLOAD", stream=3, path=str(root / "partial"), size=9)
                with stream.makefile("rb") as reader:
                    upload_ack(reader, sid, 8, 0)
                    send_upload_chunk(stream, sid, 0, b"part")
                    upload_ack(reader, sid, 8, 1)
            for attempt in range(50):
                if not list(root.glob(".ers-upload-*")):
                    break
                time.sleep(.02)
            assert not list(root.glob(".ers-upload-*")) and not (root / "partial").exists()
            with connect(data) as invalid:
                invalid_sid, failure = transact(invalid, sid, 1, "BIND", ticket=reply["ticket"])
                assert invalid_sid == 0 and failure["code"] == 0x200a
            _, capabilities = transact(channel, sid, 1, "CAPABILITIES")
            assert capabilities["data"]["protocol_version"] == 3
            malformed = b'{"operation":"PING"}junk'
            channel.sendall(packet(1, 1, 0, sid, 1, 0, 0, malformed))
            with channel.makefile("rb") as reader:
                frame, payload = read_frame(reader)
                assert frame[5] == 2 and json.loads(payload)["code"] == 0x1001
            channel.sendall(packet(5, 1, 0, sid, 3, 0, 0, b"ping"))
            with channel.makefile("rb") as reader:
                pong, payload = read_frame(reader)
                assert pong[3] == 6 and pong[8] == 3 and payload == b"ping"
            channel.sendall(packet(1, 1, 4, sid, 4, 0, 0, b"{}"))
            with channel.makefile("rb") as reader:
                invalid, payload = read_frame(reader)
                assert invalid[3] == 7 and json.loads(payload)["code"] == 0x1006
            _, unsupported = transact(channel, sid, 2, "MISSING")
            assert unsupported["status"] == "error" and unsupported["code"] == 0x1003
            _, info = transact(channel, sid, 2, "GET_SYSTEM_INFO")
            stats = info["data"]
            assert stats["hostname"] and stats["ram_bytes"] > 0
            assert stats["ram_used_bytes"] + stats["ram_available_bytes"] == stats["ram_bytes"]
            assert stats["swap_bytes"] >= stats["swap_used_bytes"] >= 0
            assert stats["root_total_bytes"] >= stats["root_used_bytes"] >= 0
            assert stats["root_total_bytes"] >= stats["root_available_bytes"] >= 0
            assert all(stats[key] >= 0 for key in ("load_1m", "load_5m", "load_15m"))
            assert stats["cpu_percent"] is None and stats["cpu_cores"]
            time.sleep(.15)
            _, second = transact(channel, sid, 2, "GET_SYSTEM_INFO")
            assert 0 <= second["data"]["cpu_percent"] <= 100
            assert all(core["percent"] is None or 0 <= core["percent"] <= 100
                       for core in second["data"]["cpu_cores"])
            if os.getenv("STUDIO_COMPARE_MONITOR")=="1":
                from monitor_reference import compare
                compare(channel,sid)
            send_request(channel,sid,2,"SUBSCRIBE",interval_ms=1000)
            with channel.makefile("rb") as reader:
                response,payload=read_frame(reader)
                assert response[3]==2 and json.loads(payload)["data"]["format"]=="sample_v1"
                for index in range(2):
                    sample, bits = read_frame(reader)
                    assert sample[3:6] == (4, 2, 8) and sample[9:11] == (2,index)
                    assert bits[0] == 1 and (bits[1] & 1) == (1 if not index else 0)
                    core_count=struct.unpack_from("<H",bits,2)[0]
                    assert core_count>0 and len(bits)>=78+2*core_count+6
                send_request(channel,sid,2,"UNSUBSCRIBE")
                response,payload=read_frame(reader)
                assert response[3]==2 and json.loads(payload)["status"]=="success"
            _, rejected = transact(channel, sid, 5, "RUN_DIAGNOSTIC", command="uname; id")
            assert rejected["status"] == "error" and rejected["code"] == 0x5001
            _, submitted = transact(channel, sid, 5, "RUN_DIAGNOSTIC", command="uname", idempotency_key="test-key")
            job = submitted["data"]["task_id"]
            transact(channel, sid, 1, "PING")
            for attempt in range(50):
                _, listing = transact(channel, sid, 10, "LIST_TASKS")
                task = next(row for row in listing["data"] if row["task_id"] == job)
                if task["status"] not in ("RUNNING", "QUEUED"):
                    break
                time.sleep(.02)
            assert task["status"] == "SUCCEEDED" and task["exit_code"] == 0 and task["rev"]>=2
            _, reused = transact(channel, sid, 5, "RUN_DIAGNOSTIC", command="uname", idempotency_key="test-key")
            assert reused["data"]["task_id"] == job
            _, conflict = transact(channel, sid, 5, "RUN_DIAGNOSTIC", command="df", idempotency_key="test-key")
            assert conflict["code"] == 0x1007
            assert os.uname().release.encode() in base64.b64decode(task["output_base64"])
            _, invalid_arg = transact(channel,sid,5,"RUN_DIAGNOSTIC",command="literal",arguments={"value":42})
            assert invalid_arg["status"] == "error"
            literal = "semicolon; remains an argument"
            _, submitted_literal = transact(channel,sid,5,"RUN_DIAGNOSTIC",command="literal",arguments={"value":literal})
            for _ in range(50):
                _, report = transact(channel,sid,10,"LIST_TASKS")
                literal_task = next(item for item in report["data"] if item["task_id"] == submitted_literal["data"]["task_id"])
                if literal_task["status"] not in ("RUNNING", "QUEUED"):
                    break
                time.sleep(.02)
            assert base64.b64decode(literal_task["output_base64"]).decode() == literal
            _, delta = transact(channel, sid, 10, "RESUME_SESSION", last_seen_rev=task["rev"],
                                known_task_ids=[job, "missing-fixture"])
            assert [row["task_id"] for row in delta["data"]["tasks"]] == [literal_task["task_id"]]
            assert delta["data"]["missing_ids"] == ["missing-fixture"]
            _, too_late = transact(channel, sid, 10, "CANCEL_TASK", task_id=job)
            assert too_late["status"] == "error"
            def thread_ids():
                return set(os.listdir(f"/proc/{proc.pid}/task"))
            before = thread_ids()
            assert len(before)<=4, before
            _, slow = transact(channel,sid,5,"EXECUTE",command="exec /bin/sleep 20")
            _, parallel = transact(channel,sid,5,"EXECUTE",command="sleep 0.6; printf parallel")
            slow_id = slow["data"]["task_id"]
            parallel_id = parallel["data"]["task_id"]
            _, busy = transact(channel,sid,5,"RUN_DIAGNOSTIC",command="uname")
            assert busy["code"]==0x7003, busy
            _, counters = transact(channel,sid,10,"GET_RESOURCE_STATS")
            assert counters["data"]["inUse"]["workers"]==counters["data"]["inUse"]["tasks"]==2
            assert thread_ids()==before
            transact(channel,sid,10,"CANCEL_TASK",task_id=slow_id)
            for _ in range(120):
                _, status = transact(channel,sid,10,"LIST_TASKS")
                jobs = {row["task_id"]:row for row in status["data"]}
                if jobs[slow_id]["status"]=="CANCELLED" and jobs[parallel_id]["status"]=="SUCCEEDED":
                    break
                time.sleep(.02)
            assert jobs[slow_id]["status"]=="CANCELLED" and jobs[parallel_id]["status"]=="SUCCEEDED"
            assert base64.b64decode(jobs[parallel_id]["output_base64"])==b"parallel"
            _, counters = transact(channel,sid,10,"GET_RESOURCE_STATS")
            assert counters["data"]["inUse"]["workers"]==counters["data"]["inUse"]["tasks"]==0
            _, network = transact(channel, sid, 4, "LIST_INTERFACES")
            rows = {row["name"]: row for row in network["data"]}
            assert set(rows) == {name for _, name in socket.if_nameindex()}
            assert "127.0.0.1" in rows["lo"]["addresses"]
            assert isinstance(rows["lo"]["up"], bool)
            assert rows["lo"]["rx_bytes"] >= 0
            _, net_details = transact(channel, sid, 4, "GET_NETWORK_DETAILS")
            details = net_details["data"]
            assert details["control_interface"] == "lo" and details["control_address"] == "127.0.0.1"
            assert {row["name"] for row in details["interfaces"]} == set(rows)
            assert not any(k in details for k in ("routes_error","rule_error","address_error","neighbor_error"))
            assert any(r["iface"]=="lo" and r["address"]=="127.0.0.1" and r["prefix"]==8
                       for r in details["address_details"])
            assert any(r["family"]==4 and r["table"]==254 for r in details["rules"])
            if network_test:
                policies=json.loads(subprocess.check_output(["ip","-j","-4","rule"]))
                assert sorted(r["priority"] for r in policies)==sorted(
                    r["priority"] for r in details["rules"] if r["family"]==4)
            routes = Path("/proc/net/route").read_text().splitlines()[1:]
            if any(row.split()[1] == "00000000" for row in routes):
                assert any(route["destination"] == "0.0.0.0/0" for route in details["routes"])
            assert isinstance(details["nameservers"], list)
            browse = root / "browse"
            browse.mkdir()
            for index in range(130):
                (browse / str(index)).touch()
            (browse / "link").symlink_to("0")
            os.mkfifo(browse / "pipe")
            _, page = transact(channel, sid, 3, "LIST_DIRECTORY", path=str(browse))
            entries = page["data"]["entries"]
            assert len(entries) == 128 and page["data"]["more"]
            _, page = transact(channel, sid, 3, "NEXT_DIRECTORY_PAGE", path=str(browse))
            entries += page["data"]["entries"]
            assert not page["data"]["more"]
            kinds = {row["name"]: row["type"] for row in entries}
            assert len(entries) == len(kinds) == 132
            assert kinds["link"] == "symlink" and kinds["pipe"] == "fifo"
            directory = root / "new-directory"
            _, created = transact(channel, sid, 3, "CREATE_DIRECTORY", path=str(directory))
            assert created["status"] == "success" and directory.is_dir()
            target = directory / "new"
            transact(channel, sid, 3, "CREATE_FILE", path=str(target))
            assert target.is_file() and target.stat().st_size == 0
            _, refused = transact(channel, sid, 3, "REMOVE_ENTRY", path=str(directory))
            assert refused["status"] == "error" and target.exists()
            renamed = directory / "renamed"
            transact(channel, sid, 3, "RENAME_ENTRY", path=str(target), destination=str(renamed))
            assert renamed.is_file() and not target.exists()
            transact(channel, sid, 3, "CHMOD", path=str(renamed), mode=0o640)
            assert (renamed.stat().st_mode & 0o777) == 0o640
            copied = directory / "copy"
            _, copied_reply = transact(channel,sid,3,"COPY_FILE",path=str(renamed),destination=str(copied))
            assert copied_reply["status"]=="success" and (copied.stat().st_mode & 0o777)==0o640
            transact(channel,sid,3,"CHOWN",path=str(copied),uid=os.geteuid(),gid=os.getegid())
            transact(channel,sid,3,"REMOVE_ENTRY",path=str(copied))
            transact(channel, sid, 3, "REMOVE_ENTRY", path=str(renamed))
            transact(channel, sid, 3, "REMOVE_ENTRY", path=str(directory))
            assert not directory.exists()
            editable = root / "editable.txt"
            first_text = "\ufefffirst\r\n"
            editable.write_bytes(first_text.encode())
            editable.chmod(0o640)
            text_link = root / "editable-link"
            text_link.symlink_to(editable.name)
            _, linked = transact(channel,sid,3,"READ_TEXT",path=str(text_link))
            assert linked["data"]["resolved_path"]==str(editable)
            os.link(editable,root/"editor-hardlink")
            _, opened = transact(channel, sid, 3, "READ_TEXT", path=str(editable))
            assert opened["data"]["text"] == first_text
            assert len(opened["data"]["version"]) == 32
            assert opened["data"]["encoding"] == "UTF-8 BOM" and opened["data"]["eol"] == "CRLF"
            new_text = "\ufeff已保存\r\n"
            _, saved = transact(channel, sid, 3, "SAVE_TEXT", path=str(editable),
                                version=opened["data"]["version"], text=new_text)
            assert editable.read_bytes() == new_text.encode() and (editable.stat().st_mode & 0o777) == 0o640
            assert (root / saved["data"]["backup"]).read_bytes() == first_text.encode()
            assert (root / "editor-hardlink").read_bytes() == first_text.encode() and saved["data"]["warning"]
            editable.write_bytes(b"other")
            _, conflict = transact(channel, sid, 3, "SAVE_TEXT", path=str(editable),
                                   version=saved["data"]["version"], text="attempt")
            assert conflict["code"] == 0x3003 and editable.read_bytes() == b"other"
            assert len(conflict["version_token"]) == 32 and conflict["version_token"] != saved["data"]["version"]
            hexfile = root / "pages.bin"
            original = os.urandom(2 * 4096 + 17)
            hexfile.write_bytes(original)
            _, first_page = transact(channel, sid, 3, "READ_HEX", path=str(hexfile), offset=0)
            _, second_page = transact(channel, sid, 3, "READ_HEX", path=str(hexfile), offset=4096)
            assert bytes.fromhex(first_page["data"]["hex"]) == original[:4096]
            assert bytes.fromhex(second_page["data"]["hex"]) == original[4096:8192]
            assert second_page["data"]["size"] == len(original)
            replacement = b"\x00\xfe" + original[4098:8192]
            _, invalid = transact(channel, sid, 3, "SAVE_HEX", path=str(hexfile),
                                  offset=4096, version=second_page["data"]["version"], hex="f_")
            assert invalid["status"] == "error" and hexfile.read_bytes() == original
            _, saved_hex = transact(channel, sid, 3, "SAVE_HEX", path=str(hexfile),
                                    offset=4096, version=second_page["data"]["version"], hex=replacement.hex())
            after_write = original[:4096] + replacement + original[8192:]
            assert hexfile.read_bytes() == after_write
            assert (root / saved_hex["data"]["backup"]).read_bytes() == original
            _, stale = transact(channel, sid, 3, "SAVE_HEX", path=str(hexfile),
                                offset=4096, version=second_page["data"]["version"], hex="")
            assert stale["code"] == 0x3003 and hexfile.read_bytes() == after_write
            _, removed = transact(channel, sid, 3, "SAVE_HEX", path=str(hexfile),
                                  offset=4096, version=saved_hex["data"]["version"], hex="")
            assert removed["status"] == "error" and hexfile.read_bytes() == after_write
            search_file = root / "search.bin"
            search_file.write_bytes(bytes(65534) + b"XyZa" + bytes(777) + b"XyZa")
            _, matched = transact(channel, sid, 3, "FIND_HEX", path=str(search_file),
                                  offset=0, pattern=b"XyZa".hex())
            assert matched["data"]["matches"] == [65534,65534+4+777]
            _, binary_open = transact(channel, sid, 3, "READ_TEXT", path=str(root / "binary-link"))
            assert binary_open["status"] == "error"
            (root / "nontext").write_bytes(b"\x00\xff")
            _, binary_open = transact(channel, sid, 3, "READ_TEXT", path=str(root / "nontext"))
            assert binary_open["status"] == "error"
            _, failure = transact(channel, sid, 3, "LIST_DIRECTORY", path=str(browse / "absent"))
            assert failure["status"] == "error"
            transact(channel, sid, 1, "PING")
            def wait_process(identifier, state):
                for _ in range(120):
                    _, report = transact(channel, sid, 6, "PROCESS_LIST")
                    process = next(row for row in report["data"] if row["id"] == identifier)
                    if process["status"] == state:
                        return process
                    time.sleep(.03)
                raise AssertionError(f"Process {identifier} did not reach {state}: {process}")

            for mode in ("copytruncate","reopen_signal","agent_pipe"):
                _,reply=transact(channel,sid,6,"PROCESS_START",id=mode)
                assert reply["status"]=="success",reply
                finished=wait_process(mode,"STOPPED")
                assert finished["log_mode"]==mode and finished["exit_code"]==0,(mode,finished["note"])
                path=root/("reopened" if mode=="reopen_signal" else mode+".out")
                assert path.stat().st_mode & 0o077==0
                if mode=="agent_pipe":
                    assert (root/"agent_pipe.err").read_bytes()==b"errors"
                    output=path.read_bytes()
                    assert finished["dropped_bytes"]>0 and b"bytes dropped >>>" in output and output.endswith(b"end")
                    assert output.count(b"\0")+finished["dropped_bytes"]==2097152
                else:
                    assert Path(str(path)+".1").read_bytes()==bytes(8192)
                    assert path.read_bytes()==(b"end" if mode=="copytruncate" else b"reopened")
            transact(channel, sid, 6, "PROCESS_START", id="echo")
            echoed = wait_process("echo", "STOPPED")
            assert base64.b64decode(echoed["stdout_base64"]) == b"hello from process\n"
            transact(channel, sid, 6, "PROCESS_START", id="sleep")
            sleeping = wait_process("sleep", "RUNNING")
            assert sleeping["pid"] > 1
            transact(channel, sid, 6, "PROCESS_RESTART", id="sleep")
            for _ in range(100):
                restarted = wait_process("sleep", "RUNNING")
                if restarted["pid"] != sleeping["pid"]:
                    break
                time.sleep(.03)
            assert restarted["pid"] != sleeping["pid"]
            transact(channel, sid, 6, "PROCESS_STOP", id="sleep")
            wait_process("sleep", "STOPPED")
            transact(channel, sid, 6, "PROCESS_START", id="failure")
            waiting = wait_process("failure", "RESTART_WAIT")
            assert 200 <= waiting["restart_delay_ms"] <= 300 and waiting["restart_count"] == 1
            for _ in range(60):
                second = wait_process("failure", "RESTART_WAIT")
                if second["restart_count"] == 2:
                    break
                time.sleep(.025)
            assert second["restart_count"] == 2 and 280 <= second["restart_delay_ms"] <= 420
            assert wait_process("failure","FAILED_PERMANENT")["restart_count"] == 2
            assert any(json.loads(line)["operation"]=="PROCESS_FAILED_PERMANENT" and json.loads(line)["program_id"]=="failure"
                       for line in (root / "audit.log").read_text().splitlines())
            for name in ("stable","window"):
                transact(channel,sid,6,"PROCESS_START",id=name)
                live = wait_process(name,"RUNNING")
                assert live["restart_count"] == 1
                time.sleep(.85)
                assert wait_process(name,"RUNNING")["restart_count"] == 0
                _, challenge = transact(channel,sid,6,"PROCESS_KILL",id=name)
                assert challenge["code"] == 0x3007
                _, rejected = transact(channel,sid,6,"PROCESS_KILL",id=name,confirm_token="wrong")
                assert rejected["status"]=="error"
                _, rejected = transact(channel,sid,6,"PROCESS_KILL",id=name,confirm_token=challenge["token"])
                assert rejected["status"]=="error"
                assert wait_process(name,"RUNNING")["pid"] == live["pid"]
                _, challenge = transact(channel,sid,6,"PROCESS_KILL",id=name)
                _, killed = transact(channel,sid,6,"PROCESS_KILL",id=name,confirm_token=challenge["token"])
                assert killed["status"]=="success"
                wait_process(name,"STOPPED")
            _, live_elf = transact(channel, sid, 7, "ELF_ANALYZE", path=str(Path(agent).absolute()))
            assert live_elf["data"]["bits"] in (32,64) and live_elf["data"]["program_headers"] > 0
            assert live_elf["data"]["needed"]
            for bits, endian in ((32,"<"),(32,">"),(64,"<"),(64,">")):
                ident = b"\x7fELF" + bytes([1 if bits==32 else 2, 1 if endian=="<" else 2, 1]) + bytes(9)
                fmt = endian + ("HHIIIIIHHHHHH" if bits==32 else "HHIQQQIHHHHHH")
                synthetic = root / f"elf-{bits}-{'le' if endian=='<' else 'be'}"
                synthetic.write_bytes(ident + struct.pack(fmt, 4, 8, 1, 0, 0, 0, 0,
                                                          52 if bits==32 else 64, 0, 0, 0, 0, 0))
                _, parsed = transact(channel, sid, 7, "ELF_ANALYZE", path=str(synthetic))
                assert parsed["data"]["bits"] == bits and parsed["data"]["type"] == 4
                assert parsed["data"]["byte_order"] == ("little" if endian=="<" else "big")
                word = "I" if bits==32 else "Q"
                mappings = struct.pack(endian+8*word,2,4096,1,2,0,3,4,0)+b"/opt/app\0/opt/app\0"
                note = struct.pack(endian+"III",5,len(mappings),0x46494c45)+b"CORE\0\0\0\0"+mappings
                eh, ph = (52,32) if bits==32 else (64,56)
                header = ident+struct.pack(fmt,4,8,1,0,eh,0,0,eh,ph,1,0,0,0)
                segment = (struct.pack(endian+"8I",4,eh+ph,0,0,len(note),0,0,4) if bits==32 else
                           struct.pack(endian+"II6Q",4,0,eh+ph,0,0,len(note),0,4))
                synthetic.write_bytes(header+segment+note)
                _, mapped = transact(channel,sid,7,"ELF_ANALYZE",path=str(synthetic))
                assert mapped["data"]["mapped_files"] == ["/opt/app"], mapped
                synthetic.write_bytes(header+segment+note[:-1]+b"x")
                _, invalid = transact(channel,sid,7,"ELF_ANALYZE",path=str(synthetic))
                assert invalid["code"] == 0x8001
            _, broken_elf = transact(channel, sid, 7, "ELF_ANALYZE", path=str(root / "editable.txt"))
            assert broken_elf["code"] == 0x8001
            gpio_plugin = capabilities["data"]["extensions"]["gpio"]
            assert gpio_plugin["abi_version"]==1 and gpio_plugin["read_only"] and gpio_plugin["operations"]==["GPIO_READ"]
            _, missing = transact(channel,sid,9,"UNKNOWN_EXTENSION")
            assert missing["code"]==0x1003
            _, invalid = transact(channel,sid,9,"GPIO_READ",params=[])
            assert invalid["code"]==0x1001
            _, gpio = transact(channel,sid,9,"GPIO_READ")
            assert gpio["data"] == [{"pin":65535,"label":"test probe","available":False}]
            _, debug_info = transact(channel, sid, 7, "DEBUG_INFO")
            assert isinstance(debug_info["data"]["kernel_log"],bool)
            sources=capabilities["data"]["log_sources"]
            assert str(log_file) in sources and str(log_link) not in sources
            if Path("/proc/sys/kernel/dmesg_restrict").read_text().strip()=="1":
                assert not debug_info["data"]["kernel_log"]
                _, denied=transact(channel,sid,7,"KERNEL_LOG")
                assert denied["code"]==0x1004 and "dmesg_restrict" in denied["error"]
            for params,code in (({"source":str(core_file)},0x300a),({"source":str(log_link)},0x1004),
                                ({"source":str(log_file),"level":8},0x1001),
                                ({"source":str(log_file),"tail_bytes":65537},0x1001)):
                _, denied=transact(channel,sid,7,"LOG_STREAM",params=params)
                assert denied["code"]==code,denied
            if network_test and os.getenv("STUDIO_JOURNAL_FIXTURE")=="1":
                assert "journal" in sources
                send_request(channel,sid,7,"LOG_STREAM",params={"source":"journal","level":3},follow=True)
                with channel.makefile("rb") as reader:
                    assert json.loads(read_frame(reader)[1])["status"]=="success"
                    assert read_frame(reader)[1]==b"fixture token=***\n"
                    send_request(channel,sid,7,"LOG_STOP")
                    assert json.loads(read_frame(reader)[1])["status"]=="success"
            assert str(alias/log_file.name) not in sources
            _, denied=transact(channel,sid,7,"LOG_STREAM",params={"source":str(alias/log_file.name)})
            assert denied["code"]==0x1004
            for limit in (len("cealed\n<1>other\n"),len("<1>other\n")):
                send_request(channel,sid,7,"LOG_STREAM",params={"source":str(log_file),"tail_bytes":limit})
                with channel.makefile("rb") as reader:
                    assert json.loads(read_frame(reader)[1])["status"]=="success"
                    assert read_frame(reader)[1]==b"<1>other\n"
            with channel.makefile("rb") as stream_reader:
                def mux(operation, **fields):
                    send_request(channel,sid,11,operation,**fields)
                    h,body=read_frame(stream_reader)
                    assert h[3]==2 and h[4]==11,h
                    return json.loads(body)
                def chunk(stream,seq):
                    h,body=read_frame(stream_reader)
                    assert h[3]==4 and h[9:11]==(stream,seq),h
                    return body
                assert mux("OPEN_STREAM",kind="MONITOR",params={"interval_ms":1000},window_bytes=12)["code"]==0x1001
                assert mux("OPEN_STREAM",kind="MONITOR",params={"interval_ms":1000},window_bytes=65536)["data"]["stream_id"]==2
                first=chunk(2,0)
                assert mux("OPEN_STREAM",kind="LOG_STREAM",params={"source":str(log_file)},
                           window_bytes=65536)["data"]["stream_id"]==4
                log_data=chunk(4,0)
                assert b"token=***" in log_data and b"concealed" not in log_data
                assert mux("ACK",stream_id=4,cumulative_seq=0,credit_bytes=0,
                           nack_bitmap="01"+"00"*31)["status"]=="success"
                assert chunk(4,0)==log_data
                time.sleep(1.1)
                rows=mux("LIST_STREAMS")["data"]
                assert [(x["stream_id"],x["in_flight"]) for x in rows]==[(2,len(first)),(4,len(log_data))]
                assert mux("WINDOW_UPDATE",stream_id=2,sequence=1,credit_bytes=1)["code"]==0x7007
                assert mux("WINDOW_UPDATE",stream_id=2,sequence=1,credit_bytes=len(first))["status"]=="success"
                assert chunk(2,1)[0]==1
                assert mux("RESET_STREAM",stream_id=4,code=0x7006)["status"]=="success"
                assert mux("CLOSE_STREAM",stream_id=2,reason="done")["status"]=="success"
                assert mux("CLOSE_STREAM",stream_id=2,reason="done")["code"]==0x7005
                assert mux("LIST_STREAMS")["data"]==[]
            opts={"source":str(log_file),"keyword":"demo","level":3,"tail_bytes":4096}
            send_request(channel,sid,7,"LOG_STREAM",params=opts,follow=True)
            with channel.makefile("rb") as reader:
                head,body=read_frame(reader)
                assert head[3]==2 and json.loads(body)["data"]["stream_id"]==4
                for i,wanted in enumerate((b"<2>demo alert token=***\n",b"<3>demo next\n",b"<1>demo rotated\n")):
                    if i==1:
                        with log_file.open("a") as log:
                            log.write("<3>demo next\n")
                    if i==2:
                        log_file.rename(root/"rotated")
                        log_file.write_bytes(wanted)
                    head,body=read_frame(reader)
                    assert head[3:6]==(4,7,8) and head[9:11]==(4,i) and body==wanted,(head,body)
                send_request(channel,sid,7,"LOG_STOP")
                assert json.loads(read_frame(reader)[1])["status"]=="success"
            log_file.write_text("<2>demo alert token=concealed\n")
            _, listed = transact(channel, sid, 7, "CORE_LIST")
            core_data = listed["data"]
            assert [(row["path"], row["size"]) for row in core_data["cores"]] == [
                (str(core_file), len(core_bytes))]
            for filters in ({"max_bytes":len(core_bytes)-1}, {"min_bytes":len(core_bytes)+1}):
                _, filtered = transact(channel, sid, 7, "CORE_LIST", params=filters)
                assert filtered["data"]["cores"] == []
            for filters in ({"paths":[str(root)]}, {"limit":2}, {"max_bytes":1,"min_bytes":2}):
                _, filtered = transact(channel, sid, 7, "CORE_LIST", params=filters)
                assert filtered["status"] == "error"
            pattern = Path("/proc/sys/kernel/core_pattern").read_text().strip()
            assert core_data["core_pattern"] == pattern
            if pattern.startswith("|"):
                assert core_data["core_mode"] == "pipe"
                assert core_data["pipe_owner"] == Path(pattern[1:].split()[0]).name
            else:
                assert core_data["core_mode"] == ("file" if pattern else "unknown")
            _, dump = transact(channel, sid, 7, "CORE_READ",
                               params={"path": str(core_file), "limit": 1024 * 1024})
            payload = dump["data"]
            assert payload["truncated"] and 0 < payload["length"] < 1024 * 1024
            assert base64.b64decode(payload["base64"]) == core_bytes[:payload["length"]]
            _, rejected = transact(channel, sid, 7, "CORE_READ",
                                   params={"path": str(core_file) + "\0tail"})
            assert rejected["status"] == "error"
            disposable = core_directory / "core.disposable"
            disposable.write_bytes(b"first")
            def delete_core(**options):
                return transact(channel,sid,7,"CORE_DELETE",path=str(disposable),**options)[1]
            challenge = delete_core()
            assert challenge["code"] == 0x3007 and disposable.exists()
            disposable.rename(root / "original.dump")
            disposable.write_bytes(b"replacement")
            assert delete_core(confirm_token=challenge["token"])["status"] == "error"
            assert disposable.read_bytes() == b"replacement"
            fresh = delete_core()["token"]
            assert delete_core(confirm_token=fresh)["status"] == "success"
            assert not disposable.exists()
            disposable.write_bytes(b"new")
            assert delete_core(confirm_token=fresh)["status"] == "error" and disposable.exists()
            disposable.unlink()
            _, audited = transact(channel, sid, 8, "AUDIT_RECENT")
            actions = {row["operation"] for row in audited["data"]}
            # AUDIT_RECENT is bounded. Verify LOGIN separately via the filtered query below.
            assert 0 < len(audited["data"]) <= 100
            assert {"SAVE_TEXT", "UPLOAD", "RUN_DIAGNOSTIC", "RUN_DIAGNOSTIC_FINISHED"} <= actions
            _, query = transact(channel, sid, 8, "QUERY_AUDIT",
                                params={"module":"AUTH","result":"success","keyword":"LOGIN","limit":1})
            events = query["data"]["events"]
            assert len(events) == 1 and events[0]["operation"] == "LOGIN"
            assert events[0]["device_id"] == "integration-fixture"
            assert events[0]["session_id"] == str(sid) and events[0]["event_id"] and events[0]["ts_ms"]>0
            audit_body = (root / "audit.log").read_text()
            assert token not in audit_body and "test-key" not in audit_body and new_text not in audit_body
            if not host:
                def rss_kib(pid):
                    return next(int(line.split()[1]) for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                                if line.startswith("VmRSS:"))

                baseline = peak = rss_kib(proc.pid)
                _, submitted = transact(channel, sid, 5, "EXECUTE", command="exec /usr/bin/yes", timeout_ms=10000)
                flood_id = submitted["data"]["task_id"]
                stop_at = time.monotonic() + 13
                while time.monotonic() < stop_at:
                    peak = max(peak, rss_kib(proc.pid))
                    _, result = transact(channel, sid, 10, "QUERY_TASK", task_id=flood_id)
                    flood = result["data"]
                    if flood["status"] not in ("RUNNING", "QUEUED"):
                        break
                    time.sleep(.08)
                assert flood["status"] == "FAILED" and flood["error_code"] == 0x5002, flood
                assert flood["truncated"] and flood["output_size"] == 1024 * 1024
                assert peak - baseline < 2048, (baseline, peak)
                print(f"10-second command flood: Agent RSS {baseline} KiB baseline, {peak} KiB peak")
                for offset in range(0, flood["output_size"], 65536):
                    _, part = transact(channel, sid, 10, "READ_TASK_OUTPUT", task_id=flood_id, offset=offset)
                    assert part["data"]["offset"] == offset and part["data"]["truncated"]
                    assert base64.b64decode(part["data"]["base64"]) == b"y\n" * 32768
                _, empty_tail = transact(channel, sid, 10, "READ_TASK_OUTPUT",
                                         task_id=flood_id, offset=flood["output_size"])
                assert empty_tail["status"] == "success" and not empty_tail["data"]["base64"]
        with connect(control) as first, connect(data) as first_data:
            first_id, initial = transact(first, 0, 1, "LOGIN", token=token)
            transact(first_data, first_id, 1, "BIND", ticket=initial["ticket"])
            terminals = [transact(first, first_id, 5, "PTY_OPEN", cols=80, rows=24)[1]["data"]
                         for _ in range(4)]
            _, limit = transact(first, first_id, 5, "PTY_OPEN")
            assert limit["status"] == "error" and limit["code"] == 0x7003
            _, usage = transact(first, first_id, 10, "GET_RESOURCE_STATS")
            assert usage["data"]["inUse"]["ptySessions"] == 4
            assert len(os.listdir(f"/proc/{proc.pid}/task"))<=4
            pty = terminals[0]
            # Exceed one PTY's 256 KiB backlog without polling it. Other sessions must still progress.
            def poll_terminal(item, cursor, text=b""):
                _, response=transact(first,first_id,5,"PTY_POLL",pty_id=item["pty_id"],offset=cursor,
                                     input_base64=base64.b64encode(text).decode())
                return response["data"]["next_offset"],base64.b64decode(response["data"]["output_base64"])
            pending, initial_data=poll_terminal(terminals[1],0,b"head -c 393216 /dev/zero; printf 'done-%s' signal\n")
            poll_terminal(terminals[3],0,b"exec cat /dev/urandom\n")
            time.sleep(.15)
            other, display=poll_terminal(terminals[2],0,b"printf 'ready-%s' signal\n")
            for _ in range(60):
                other, piece=poll_terminal(terminals[2],other)
                display+=piece
                if b"ready-signal" in display:
                    break
                time.sleep(.015)
            assert b"ready-signal" in display
            for _ in range(160):
                pending, piece=poll_terminal(terminals[1],pending)
                initial_data+=piece
                if b"done-signal" in initial_data:
                    break
                if not piece:
                    time.sleep(.01)
            assert initial_data.count(b"\0")==393216 and b"done-signal" in initial_data
            for item in terminals[1:]:
                transact(first, first_id, 5, "PTY_CLOSE", pty_id=item["pty_id"])
            _, usage = transact(first, first_id, 10, "GET_RESOURCE_STATS")
            assert usage["data"]["inUse"]["ptySessions"] == 1
            _, resized = transact(first, first_id, 5, "PTY_RESIZE", pty_id=pty["pty_id"], cols=100, rows=32)
            assert resized["status"] == "success"
            with connect(control) as refused:
                _, busy = transact(refused, 0, 1, "LOGIN", token=token)
                assert busy["code"] == 0x1002
            with connect(control) as second:
                next_id, takeover_reply = transact(second, 0, 1, "LOGIN", token=token, takeover=True)
                assert takeover_reply["status"] == "success" and next_id != first_id
                assert takeover_reply["previous_peer"] == "127.0.0.1"
                inherited = takeover_reply["inherited"]
                assert set(inherited) == {"available", "active_tasks", "terminals", "network_transactions"}
                assert inherited["available"] is True and inherited["terminals"] == 1
                assert all(type(inherited[key]) is int and inherited[key] >= 0
                           for key in ("active_tasks", "network_transactions"))
                with first.makefile("rb") as reader:
                    event, body = read_frame(reader)
                    assert event[3] == 3 and json.loads(body)["event"] == "SESSION_TAKEOVER"
                    assert json.loads(body)["new_peer"] == "127.0.0.1"
                assert first_data.recv(1) == b""
                _, attached = transact(second, next_id, 5, "PTY_ATTACH", pty_id=pty["pty_id"],
                                       reattach_token=pty["reattach_token"])
                assert attached["status"] == "success"
                cursor, collected = 0, b""
                for attempt in range(100):
                    encoded = base64.b64encode(b"printf 'studio-%s\\n' 'pty-ok'\n").decode() if not attempt else ""
                    _, result = transact(second, next_id, 5, "PTY_POLL", pty_id=pty["pty_id"], offset=cursor,
                                         input_base64=encoded)
                    cursor = result["data"]["next_offset"]
                    collected += base64.b64decode(result["data"]["output_base64"])
                    if b"studio-pty-ok" in collected:
                        break
                    time.sleep(.02)
                assert b"studio-pty-ok" in collected
                transact(second, next_id, 5, "PTY_CLOSE", pty_id=pty["pty_id"])
                assert "studio-pty-ok" not in (root / "audit.log").read_text()
                _, renewed = transact(second, next_id, 1, "NEW_TICKET")
                with connect(data) as obsolete:
                    _, failure = transact(obsolete, next_id, 1, "BIND", ticket=takeover_reply["ticket"])
                    assert failure["code"] == 0x200a
                with connect(data) as valid:
                    _, recovered = transact(valid, next_id, 1, "BIND", ticket=renewed["ticket"])
                    assert recovered["status"] == "success"
        if network_test:
            def start_network():
                for attempt in range(50):
                    try:
                        return connect(control)
                    except ConnectionRefusedError:
                        if attempt == 49 or proc.poll() is not None:
                            raise
                        time.sleep(.05)

            def wait_network(sock, sid, expected):
                for _ in range(60):
                    _, report = transact(sock, sid, 4, "NETWORK_TXN_STATUS")
                    if report["data"].get("state") == expected:
                        return report["data"]
                    time.sleep(.05)
                raise AssertionError(f"Expected {expected}, got {report}")

            def verify_markers(row, *phases):
                folder=root/".network-journal.json.d"/row["id"]
                assert folder.stat().st_mode & 0o077 == 0
                assert not {"network_snapshot","vendor_script","native_config","old_dns","new_dns","resolver"}.intersection(row)
                snapshot=json.loads((folder/"snapshot.json").read_text())["network_snapshot"]
                assert snapshot["rules"] and snapshot["address_details"] and "neighbors" in snapshot
                assert "flags" in snapshot and "ipv4_rp_filter" in snapshot
                for marker in ("snapshot", "intent", *phases):
                    file=folder/(marker+".json")
                    assert file.stat().st_mode & 0o077 == 0
                    assert json.loads(file.read_text())["id"]==row["id"]

            with start_network() as lost:
                sid,_=transact(lost,0,1,"LOGIN",token=token,takeover=True)
                transact(lost,sid,4,"SET_MTU",iface="lo",mtu=1550)
                wait_network(lost,sid,"AWAIT_CONFIRM")
                lost.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
            deadline=time.monotonic()+3
            while time.monotonic()<deadline:
                row=json.loads((root/".network-journal.json").read_text())
                if row["state"]=="ROLLED_BACK": break
                time.sleep(.05)
            assert row["state"]=="ROLLED_BACK",row
            print("TCP reset rollback passed",flush=True)
            time.sleep(.25)
            # The independent guard must restore a real file after Agent SIGKILL.
            original_resolver=resolver.read_bytes()
            with start_network() as config_link:
                sid,_=transact(config_link,0,1,"LOGIN",token=token)
                _,request=transact(config_link,sid,4,"SET_DNS",iface="lo",servers=["10.0.0.53"])
                assert request["status"]=="success",request
                row=wait_network(config_link,sid,"AWAIT_CONFIRM")
                verify_markers(row,"applied")
                assert resolver.read_bytes()!=original_resolver
                proc.kill()
                proc.wait(timeout=3)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                state=json.loads((root/".network-journal.json").read_text())
                if state["state"]=="ROLLED_BACK": break
                time.sleep(.025)
            assert state["state"]=="ROLLED_BACK" and resolver.read_bytes()==original_resolver
            verify_markers(row,"applied","rollback_intent","rollback_started","rollback_done")
            proc=subprocess.Popen([agent,"agent.json"],cwd=root)
            baseline = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "lo"]))[0]["mtu"]
            with start_network() as config_link:
                sid, _ = transact(config_link, 0, 1, "LOGIN", token=token)
                _, request = transact(config_link, sid, 4, "SET_MTU", iface="lo", mtu=1500, timeout_seconds=30)
                assert request["data"]["state"] == "INTENT"
                await_confirm = wait_network(config_link, sid, "AWAIT_CONFIRM")
                assert await_confirm["new_mtu"] == 1500
                assert json.loads(subprocess.check_output(["ip", "-j", "link", "show", "lo"]))[0]["mtu"] == 1500
                proc.kill()
                proc.wait(timeout=3)
            deadline=time.monotonic()+5
            while True:
                journal = json.loads((root / ".network-journal.json").read_text())
                if journal["state"]=="ROLLED_BACK" or time.monotonic()>=deadline:
                    break
                time.sleep(.05)
            assert journal["state"]=="ROLLED_BACK", journal
            assert json.loads(subprocess.check_output(["ip", "-j", "link", "show", "lo"]))[0]["mtu"] == baseline
            proc = subprocess.Popen([agent, "agent.json"], cwd=root)
            with start_network() as config_link:
                sid, _ = transact(config_link, 0, 1, "LOGIN", token=token)
                transact(config_link, sid, 4, "SET_MTU", iface="lo", mtu=1600, timeout_seconds=30)
                row = wait_network(config_link, sid, "AWAIT_CONFIRM")
                # Wait for the real minimum lease. Confirm after the durable intent,
                # before any reverse action. Keep the authenticated session alive.
                deadline=time.monotonic()+34
                while time.monotonic()<deadline:
                    _,status=transact(config_link,sid,4,"NETWORK_TXN_STATUS")
                    if status["data"]["state"]=="ROLLBACK_INTENT": break
                    time.sleep(.02 if deadline-time.monotonic()<5 else .5)
                assert status["data"]["state"]=="ROLLBACK_INTENT",status
                _, confirmed = transact(config_link, sid, 4, "NETWORK_TXN_CONFIRM", txn_id=row["id"])
                assert confirmed["data"]["state"] == "COMMITTED"
                verify_markers(row,"applied","rollback_intent","committed")
                assert not (root/".network-journal.json.d"/row["id"]/"rollback_started.json").exists()
                time.sleep(.3)
                assert json.loads(subprocess.check_output(["ip", "-j", "link", "show", "lo"]))[0]["mtu"] == 1600
                # Kill only the verified guard belonging to this isolated fixture.
                _,dns=transact(config_link,sid,4,"SET_DNS",iface="lo",servers=["10.0.0.54"])
                assert dns["status"]=="success",dns
                row=wait_network(config_link,sid,"AWAIT_CONFIRM")
                _,busy=transact(config_link,sid,4,"SET_MTU",iface="lo",mtu=1700)
                assert busy["code"]==0x7004,busy
                children=set()
                for path in Path(f"/proc/{proc.pid}/task").glob("*/children"):
                    children.update(path.read_text().split())
                guards=[]
                for child in children:
                    try:
                        argv=Path(f"/proc/{child}/cmdline").read_bytes().split(b"\0")
                        if argv[1:3]==[b"network-guard",b".network-journal.json"]:
                            guards.append(int(child))
                    except FileNotFoundError:
                        pass
                guard,=guards
                os.kill(guard,9)
                recovered=wait_network(config_link,sid,"ROLLED_BACK")
                assert recovered["id"]==row["id"] and resolver.read_bytes()==original_resolver
                assert proc.poll() is None
                time.sleep(.3)
                for ip, prefix in (("127.0.0.2",8),("fd00::22",64)):
                    _, request=transact(config_link,sid,4,"CHANGE_ADDRESS",iface="lo",address=ip,
                                        prefix=prefix,action="add",timeout_seconds=30)
                    assert request["status"]=="success", request
                    row=wait_network(config_link,sid,"AWAIT_CONFIRM")
                    assert ip in subprocess.check_output(["ip","addr","show","lo"],text=True)
                    transact(config_link,sid,4,"NETWORK_TXN_CANCEL",txn_id=row["id"])
                    wait_network(config_link,sid,"ROLLED_BACK")
                    assert ip not in subprocess.check_output(["ip","addr","show","lo"],text=True)
                    time.sleep(.25)
                _, refused_link = transact(config_link,sid,4,"SET_LINK_SETTINGS",iface="lo",
                    autoneg=True,full_duplex=True,speed=0)
                assert refused_link["status"] == "error"
                _, dns = transact(config_link,sid,4,"SET_DNS",iface="lo",servers=["10.0.0.53","fd00::53"])
                assert dns["status"]=="success",dns
                row=wait_network(config_link,sid,"AWAIT_CONFIRM")
                assert resolver.read_text()=="nameserver 10.0.0.53\nnameserver fd00::53\noptions rotate\n"
                transact(config_link,sid,4,"NETWORK_TXN_CANCEL",txn_id=row["id"])
                wait_network(config_link,sid,"ROLLED_BACK")
                assert resolver.read_text()=="nameserver 127.0.0.1\noptions rotate\n"
                time.sleep(.25)
                subprocess.run(["ip","link","add","ers-test0","type","veth","peer","name","ers-test1"],check=True)
                subprocess.run(["ip","link","set","ers-test0","up"],check=True)
                subprocess.run(["ip","link","set","ers-test1","up"],check=True)
                subprocess.run(["ip","addr","add","198.18.0.1/24","dev","ers-test0"],check=True)
                for trigger,args in (("Default route",["route","add","default","via","198.18.0.2","dev","ers-test0"]),
                                     ("Host neighbor",["neigh","add","127.0.0.1","lladdr","02:00:00:00:00:01",
                                                       "nud","permanent","dev","ers-test0"])):
                    subprocess.run(["ip",*args],check=True)
                    _,reply=transact(config_link,sid,4,"SET_MTU",iface="ers-test0",mtu=1420)
                    assert reply["status"]=="success",reply
                    row=wait_network(config_link,sid,"AWAIT_CONFIRM")
                    assert row.get("old_default" if trigger=="Default route" else "neighbor"),row
                    subprocess.run(["ip",args[0],"del",*args[2:]],check=True)
                    reverted=wait_network(config_link,sid,"ROLLED_BACK")
                    assert trigger in reverted["error"],reverted
                    print(trigger,"rollback passed",flush=True)
                    time.sleep(.25)
                _, route = transact(config_link,sid,4,"CHANGE_ROUTE",iface="ers-test0",destination="203.0.113.0",
                    prefix=24,gateway="198.18.0.2",metric=23,action="add",timeout_seconds=30)
                assert route["status"]=="success",route
                row=wait_network(config_link,sid,"AWAIT_CONFIRM")
                assert "203.0.113.0/24 via 198.18.0.2" in subprocess.check_output(["ip","route","show"],text=True)
                transact(config_link,sid,4,"NETWORK_TXN_CANCEL",txn_id=row["id"])
                wait_network(config_link,sid,"ROLLED_BACK")
                assert "203.0.113.0/24" not in subprocess.check_output(["ip","route","show"],text=True)
                time.sleep(.25)
                _, mtuchange = transact(config_link,sid,4,"SET_MTU",iface="ers-test0",mtu=1400,timeout_seconds=30)
                assert mtuchange["status"] == "success" and not mtuchange["data"]["persist"],mtuchange
                wait_network(config_link,sid,"AWAIT_CONFIRM")
                def test_mtu():
                    return json.loads(subprocess.check_output(["ip","-j","link","show","ers-test0"]))[0]["mtu"]

                assert test_mtu() == 1400
                subprocess.run(["ip","link","set","ers-test1","down"],check=True)
                rolled_back = wait_network(config_link,sid,"ROLLED_BACK")
                assert "carrier" in rolled_back["error"]
                assert test_mtu() == 1500
                time.sleep(.25)
                # /run is a private tmpfs prepared by network_namespace.sh.
                manifests = [Path("/run/NetworkManager/NetworkManager.pid"),Path("/run/systemd/netif/state")]
                created = []
                try:
                    for manifest in manifests:
                        manifest.parent.mkdir(parents=True,exist_ok=True)
                        manifest.touch(exist_ok=False)
                        created.append(manifest)
                    _, conflict = transact(config_link,sid,4,"SET_MTU",iface="ers-test0",mtu=1400,timeout_seconds=30)
                    assert conflict["code"] == 0x4005
                    assert "NetworkManager" in conflict["error"] and "systemd-networkd" in conflict["error"]
                finally:
                    for manifest in created:
                        manifest.unlink()
            # Exercise the installed networkd adapter with a private profile and manager fixture.
            proc.terminate()
            proc.wait(timeout=3)
            links=Path("/run/systemd/netif/links")
            links.mkdir(parents=True,exist_ok=True)
            profiles=Path("/run/profiles")
            profiles.mkdir()
            profile=profiles/"lo.network"
            profile.write_text("[Match]\nName=lo\n[Link]\nMTUBytes=1600\n")
            state=links/str(socket.if_nametoindex("lo"))
            state.write_text(f"NETWORK_FILE={profile}\nADMIN_STATE=configured\n")
            script=root/"networkd-backend"
            adapter=(Path(__file__).resolve().parents[1]/"deploy/networkd-backend.py").read_text()
            script.write_text(adapter.replace("/etc/systemd/network",str(profiles)).replace(
                "/usr/bin/networkctl",str(Path(__file__).resolve().with_name("networkctl_fixture.py"))))
            script.chmod(0o700)
            config["network"].update(vendor_backend_script=str(script),managed_backend="systemd-networkd")
            (root/"agent.json").write_text(json.dumps(config))
            proc=subprocess.Popen([agent,"agent.json"],cwd=root)
            with start_network() as managed:
                sid,_=transact(managed,0,1,"LOGIN",token=token)
                _,reply=transact(managed,sid,4,"SET_MTU",iface="lo",mtu=1700)
                assert reply["status"]=="success",reply
                row=wait_network(managed,sid,"AWAIT_CONFIRM")
                assert row["backend"]=="systemd-networkd" and row["persist"]
                drop=profiles/"lo.network.d"/"90-device-agent-mtu.conf"
                assert drop.read_text()=="[Link]\nMTUBytes=1700\n"
                transact(managed,sid,4,"NETWORK_TXN_CANCEL",txn_id=row["id"])
                wait_network(managed,sid,"ROLLED_BACK")
                assert not drop.exists()
                time.sleep(.3)
                profile.write_text("[Match]\nName=*\n")
                _,reply=transact(managed,sid,4,"SET_MTU",iface="lo",mtu=1700)
                assert reply["status"]=="error" and not drop.exists()
                print("networkd dedicated profile and rollback passed",flush=True)
            state.unlink()
            del config["network"]["managed_backend"]
            # Switch to a configured board backend and verify both native and runtime state.
            proc.terminate()
            proc.wait(timeout=3)
            script=root/"vendor-backend"
            shutil.copyfile(Path(__file__).with_name("vendor_fixture.py"),script)
            script.chmod(0o700)
            native=root/"native-mtu.json"
            native.write_text(json.dumps({"mtu":1600,"private":"fixture-only"}))
            config["network"]["vendor_backend_script"]=str(script)
            (root/"agent.json").write_text(json.dumps(config))
            proc=subprocess.Popen([agent,"agent.json"],cwd=root)
            with start_network() as config_link:
                sid,_=transact(config_link,0,1,"LOGIN",token=token)
                for outcome in ("fail","cancel","commit"):
                    fail=root/"fail-vendor"
                    if outcome=="fail": fail.touch()
                    _,reply=transact(config_link,sid,4,"SET_MTU",iface="lo",mtu=1700)
                    assert reply["status"]=="success" and reply["data"]["persist"],reply
                    assert "native_config" not in reply["data"] and "vendor_script" not in reply["data"]
                    if outcome=="fail":
                        wait_network(config_link,sid,"ROLLED_BACK")
                        fail.unlink()
                    else:
                        row=wait_network(config_link,sid,"AWAIT_CONFIRM")
                        assert row["backend"]=="vendor" and "native_config" not in row
                        assert json.loads(native.read_text())["mtu"]==1700
                        operation="NETWORK_TXN_CONFIRM" if outcome=="commit" else "NETWORK_TXN_CANCEL"
                        _,decision=transact(config_link,sid,4,operation,txn_id=row["id"])
                        assert "native_config" not in decision["data"]
                        wait_network(config_link,sid,"COMMITTED" if outcome=="commit" else "ROLLED_BACK")
                    wanted=1700 if outcome=="commit" else 1600
                    assert json.loads(native.read_text())=={"mtu":wanted,"private":"fixture-only"}
                    assert json.loads(subprocess.check_output(["ip","-j","link","show","lo"]))[0]["mtu"]==wanted
                    time.sleep(.3)
        chunk = os.urandom(65536)
        suffix = os.urandom(123)
        destination = root / "resumed"
        upload_token = secrets.token_hex(32)
        def resumable(sock, session):
            send_request(sock, session, 12, "UPLOAD_RESUMABLE", stream=3, path=str(destination),
                         size=len(chunk)+len(suffix), upload_token=upload_token)
        with connect(control) as resumed_control, connect(data) as resumed_data:
            sid, reply = transact(resumed_control, 0, 1, "LOGIN", token=token)
            transact(resumed_data, sid, 1, "BIND", ticket=reply["ticket"])
            resumable(resumed_data, sid)
            with resumed_data.makefile("rb") as reader:
                frame, payload = read_frame(reader)
                assert frame[5] == 8 and json.loads(payload)["offset"] == 0
                send_upload_chunk(resumed_data, sid, 0, chunk)
                upload_ack(reader, sid, 8, 1)
            _, active_task = transact(resumed_control, sid, 5, "EXECUTE", command="exec /bin/sleep 3")
            active_id = active_task["data"]["task_id"]
            for attempt in range(50):
                _, active_state = transact(resumed_control, sid, 10, "QUERY_TASK", task_id=active_id)
                if active_state["data"]["status"] != "QUEUED":
                    break
                time.sleep(.02)
            assert active_state["data"]["status"] == "RUNNING"
            proc.kill()
            proc.wait(timeout=3)
        assert not destination.exists()
        proc = subprocess.Popen([agent, "agent.json"], cwd=root)
        for attempt in range(50):
            try:
                restarted = connect(control)
                break
            except ConnectionRefusedError:
                if attempt == 49 or proc.poll() is not None:
                    raise
                time.sleep(.05)
        with restarted, connect(data) as resumed_data:
            sid, reply = transact(restarted, 0, 1, "LOGIN", token=token)
            transact(resumed_data, sid, 1, "BIND", ticket=reply["ticket"])
            _, reused = transact(restarted, sid, 5, "RUN_DIAGNOSTIC", command="uname", idempotency_key="test-key")
            assert reused["data"]["task_id"] == job
            _, delta = transact(restarted, sid, 10, "RESUME_SESSION",
                                last_seen_rev=active_state["data"]["rev"], known_task_ids=[job, active_id])
            recovered, = delta["data"]["tasks"]
            assert recovered["task_id"] == active_id and recovered["status"] == "UNKNOWN"
            assert recovered["rev"] > active_state["data"]["rev"] and not recovered["cancelable"]
            if not host:
                _, tail = transact(restarted, sid, 10, "READ_TASK_OUTPUT", task_id=flood_id,
                                   offset=1024 * 1024 - 16)
                assert base64.b64decode(tail["data"]["base64"]) == b"y\n" * 8
            for operation in ("UPLOAD","UPLOAD_RESUMABLE"):
                send_request(resumed_data,sid,12,operation,stream=3,path=str(root/"second"),size=1048576,
                             upload_token=secrets.token_hex(32))
                with resumed_data.makefile("rb") as reader:
                    frame, payload = read_frame(reader)
                    assert frame[5]==3 and json.loads(payload)["code"]==0x7003
            resumable(resumed_data, sid)
            with resumed_data.makefile("rb") as reader:
                frame, payload = read_frame(reader)
                assert frame[5] == 8 and frame[10] == 0
                assert json.loads(payload) == {"offset": len(chunk), "prefix_sha256": hashlib.sha256(chunk).hexdigest()}
                send_upload_chunk(resumed_data, sid, 0, suffix)
                upload_ack(reader, sid, 8, 1)
                send_upload_chunk(resumed_data, sid, 1, hashlib.sha256(chunk+suffix).digest(), final=True)
                upload_ack(reader, sid, 1, 1)
        assert destination.read_bytes() == chunk+suffix
        assert not list((root / ".upload-checkpoints").glob("upload-*"))
        if host:
            (root / "qt-upload-source").write_bytes(chunk+suffix)
            folder = root / "browse-editor"
            folder.mkdir()
            (folder / "qt.bin").write_bytes(b"\x00\xff\x42")
            (folder / "qt.txt").write_bytes(b"\xef\xbb\xbfhello\r\n")
            generate_leaf("replacement",2)
            peer_root = root / "peer"
            peer_root.mkdir()
            for filename in ("credential", "device.crt", "device.key"):
                shutil.copy2(root / filename, peer_root)
            (peer_root / "core.peer").write_bytes(b"second device")
            with socket.socket() as a, socket.socket() as b:
                for s in (a, b):
                    s.bind(("127.0.0.1", 0))
                peer_control, peer_data = (s.getsockname()[1] for s in (a,b))
            peer_config = json.loads(json.dumps(config))
            peer_config["network"].update(control_port=peer_control, data_port=peer_data, mode="dual")
            peer_config["agent"] = {"device_id":"integration-peer"}
            peer_config["discovery"] = {"enabled":False}
            peer_config["debug"] = {"core_directory":str(peer_root)}
            (peer_root / "agent.json").write_text(json.dumps(peer_config))
            peer = subprocess.Popen([agent,"agent.json"],cwd=peer_root)
            for attempt in range(50):
                try:
                    with connect(peer_control):
                        break
                except ConnectionRefusedError:
                    if attempt==49 or peer.poll() is not None:
                        raise
                    time.sleep(.05)
            runner=shlex.split(os.environ.get("STUDIO_HOST_RUNNER",""))
            with subprocess.Popen([*runner, host[0], str(control), str(data),
                                   "workspace", str(peer_control), str(peer_data)], cwd=root,
                                  env={**os.environ, "QT_QPA_PLATFORM": "offscreen",
                                       "XDG_DATA_HOME": str(root / "qt-data"), "STUDIO_TEST_REMOTE_ROOT": str(root)}) as gui:
                try:
                    deadline = time.monotonic() + 45
                    while not (root / "ready-to-restart").exists():
                        if gui.poll() is not None or time.monotonic() >= deadline:
                            raise AssertionError("Host did not reach the reconnect test")
                        time.sleep(.02)
                    proc.terminate()
                    proc.wait(timeout=3)
                    deadline = time.monotonic() + 4
                    while not (root / "observed-disconnect").exists():
                        if gui.poll() is not None or time.monotonic() >= deadline:
                            raise AssertionError("Host did not enter reconnect state")
                        time.sleep(.02)
                    config["network"]["mode"] = "single"
                    (root / "agent.json").write_text(json.dumps(config))
                    proc = subprocess.Popen([agent, "agent.json"], cwd=root)
                    deadline = time.monotonic() + 25
                    while not (root / "ready-for-pin-change").exists():
                        if gui.poll() is not None or time.monotonic() >= deadline:
                            raise AssertionError("Host did not reach the public-key pin test")
                        time.sleep(.02)
                    proc.terminate()
                    proc.wait(timeout=3)
                    audit_log = root / "audit.log"
                    logins = sum(json.loads(line)["operation"]=="LOGIN" for line in audit_log.read_text().splitlines())
                    config["tls"].update(certificate="replacement.crt", private_key="replacement.key")
                    (root / "agent.json").write_text(json.dumps(config))
                    proc = subprocess.Popen([agent, "agent.json"], cwd=root)
                    assert gui.wait(timeout=20) == 0
                    assert sum(json.loads(line)["operation"]=="LOGIN" for line in audit_log.read_text().splitlines()) == logins
                finally:
                    if gui.poll() is None:
                        gui.kill()
            assert (root / "qt-upload-target").read_bytes() == chunk+suffix
            assert (root / "qt-upload-single").read_bytes() == chunk+suffix
            for device_root in (root,peer_root):
                assert (device_root / "qt-batch").read_bytes()==chunk+suffix
            assert (folder / "qt.txt").read_bytes() == b"\xef\xbb\xbfhello!\r\n"
            assert (folder / "qt.bin").read_bytes() == b"\xac\x01\x42"
            assert not list(folder.glob("ers-backup-*"))
            backups = set()
            for filename in ("qt.bin", "qt.txt"):
                backup_root = root / "backup"
                if filename.endswith(".bin"):
                    backup_root /= "hex"
                key = hashlib.sha1(os.fsencode(str(folder / filename))).hexdigest()
                copies = list((backup_root / key).glob("*.bak"))
                assert len(copies) == 1
                backups.add(copies[0].read_bytes())
            assert backups == {b"\xef\xbb\xbfhello\r\n", b"\x00\xff\x42"}
        else:
            if os.getenv("STUDIO_PID_FIXTURE")=="1":
                from reuse_pid import exercise
                proc=exercise(proc,root,agent,connect,control,token)
            for _ in range(5):
                with connect(control) as bad:
                    _, rejected = transact(bad, 0, 1, "LOGIN", token="x"*64)
                    assert rejected["code"] == 0x2006
            proc.kill()
            proc.wait(timeout=3)
            proc = subprocess.Popen([agent, "agent.json"], cwd=root)
            for attempt in range(40):
                try:
                    with connect(control) as blocked:
                        _, rejected = transact(blocked, 0, 1, "LOGIN", token=token)
                        assert rejected["code"] == 0x2006
                    break
                except ConnectionRefusedError:
                    if attempt == 39 or proc.poll() is not None:
                        raise
                    time.sleep(.05)
    finally:
        if peer is not None:
            peer.terminate()
            peer.wait(timeout=3)
        proc.terminate()
        proc.wait(timeout=3)
