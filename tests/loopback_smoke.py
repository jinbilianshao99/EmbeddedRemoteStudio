"""Focused TLS test. Does not exercise AF_UNIX, discovery, netlink or a target board."""
import argparse
import json
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from config_policy import config_fixture
from stability import measure_idle, measure_latency, wait_for_task
from transfer_contract import check_download, check_upload
from wire import read_frame, send_request, transact


def run(agent, openssl, idle=0, single=False, compare_local=False):
    with tempfile.TemporaryDirectory(prefix="ers-local-") as tmp:
        root = Path(tmp)
        cfg = config_fixture(root, openssl)
        if not single:
            cfg["agent"] = {"device_id": "实验室-α-01"}
        with socket.socket() as control, socket.socket() as data:
            control.bind(("127.0.0.1", 0))
            data.bind(("127.0.0.1", 0))
            first, second = control.getsockname()[1], data.getsockname()[1]
        cfg["network"].update(control_port=first, data_port=second, mode="single" if single else "dual")
        (root / "agent.json").write_text(json.dumps(cfg))
        token = (root / "credential").read_text()
        tls = ssl.create_default_context(cafile=str(root / "device.crt"))

        def connect(port):
            return tls.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5),
                                   server_hostname="localhost")

        proc = subprocess.Popen([agent, "agent.json"], cwd=root)
        try:
            for i in range(80):
                try:
                    connection = connect(first)
                    break
                except ConnectionRefusedError:
                    if i == 79 or proc.poll() is not None:
                        raise
                    time.sleep(.05)
            if single:
                with connection as control:
                    sid, login = transact(control, 0, 1, "LOGIN", token=token)
                    assert sid and login["status"] == "success" and login["single_channel"] is True
                    assert transact(control, sid, 1, "CAPABILITIES")[1]["data"]["device_id"] == "device-agent"
                    with control.makefile("rb") as reader:
                        measure_latency(control, reader, sid, "control")
                    target = root / "single.bin"
                    payload = bytes(range(256)) * 520 + b"tail"
                    check_upload(control, sid, target, payload)
                    check_download(control, sid, target, payload)
                    check_download(control, sid, target, payload, offset=65536)
                    assert transact(control, sid, 2, "GET_SYSTEM_INFO")[1]["data"]["hostname"]
                print("Single TLS control channel: ping, upload, download, resume and query passed")
                return
            with connection as control, connect(second) as data:
                sid, login = transact(control, 0, 1, "LOGIN", token=token)
                assert sid and login["status"] == "success" and login["single_channel"] is False
                assert transact(control, sid, 1, "CAPABILITIES")[1]["data"]["device_id"] == cfg["agent"]["device_id"]
                assert transact(data, sid, 1, "BIND", ticket=login["ticket"])[1]["status"] == "success"
                with control.makefile("rb") as control_reader:
                    measure_latency(control, control_reader, sid, "control")
                with data.makefile("rb") as reader:
                    measure_latency(data, reader, sid, "data")
                    if idle:
                        with control.makefile("rb") as messages:
                            measure_idle(proc.pid, control, messages, data, reader, sid, idle)
                stats = transact(control, sid, 2, "GET_SYSTEM_INFO")[1]["data"]
                assert stats["hostname"] and stats["mounts"][0]["path"] == "/"
                assert stats["mounts"][0]["total_bytes"] == stats["root_total_bytes"]
                assert stats["max_processes"] == 500 and stats["min_interval_ms"] == 1000
                assert isinstance(stats["interfaces"], list)
                for sensor in stats.get("temperatures", []):
                    assert sensor["type"] and -273.15 <= sensor["celsius"] <= 350
                invalid = transact(control, sid, 2, "SUBSCRIBE", params={"interval_ms": 1000, "top_processes": 501})
                assert invalid[1]["code"] == 0x1001
                send_request(control, sid, 2, "SUBSCRIBE", params={
                    "interval_ms": 1000, "top_processes": 1, "metrics": ["cpu", "mem", "net", "disk", "load"]})
                with control.makefile("rb") as reader:
                    response, raw = read_frame(reader)
                    info = json.loads(raw)["data"]
                    assert response[3] == 2 and info["format"] == "sample_v1"
                    assert info["top_processes"] == 1 and info["mounts"][0]["index"] == 0
                    frame, raw = read_frame(reader)
                    assert frame[3:6] == (4, 2, 8) and frame[9:11] == (2, 0)
                    assert raw[0] == 1 and raw[1] & 1
                    offset = 78 + 2 * struct.unpack_from("<H", raw, 2)[0]
                    for stride, maximum in ((36, 256), (18, 128), (10, 1)):
                        count = struct.unpack_from("<H", raw, offset)[0]
                        assert count <= maximum
                        offset += 2 + count * stride
                    assert offset == len(raw)
                    send_request(control, sid, 2, "UNSUBSCRIBE")
                    response, raw = read_frame(reader)
                    assert response[3] == 2 and json.loads(raw)["status"] == "success"
                if compare_local:
                    from monitor_reference import compare
                    compare(control, sid, include_network=False)
                text = root / "测试.txt"
                text.write_bytes(b"\xef\xbb\xbfhello\r\n")
                (root / "private").write_text("fixture")
                listed = transact(control, sid, 3, "LIST_DIRECTORY", path=str(root))[1]["data"]["entries"]
                assert "private" not in [item["name"] for item in listed]
                link = root / "fixture-link"
                link.symlink_to(text.name)
                target = transact(control, sid, 3, "READLINK", path=str(link))[1]["data"]
                assert target["target"] == text.name
                files = transact(control, sid, 3, "STAT", paths=[str(text), str(link)])[1]["data"]["entries"]
                assert [it["path"] for it in files] == [str(text), str(link)]
                matches = transact(control, sid, 3, "SEARCH_NAME", root=str(root), pattern="*.txt",
                                   max_depth=0, limit=5)[1]["data"]["matches"]
                assert [it["path"] for it in matches] == [str(text)]
                stamp = 1700000000000
                assert transact(control, sid, 3, "UTIME", path=str(text), mtime_ms=stamp)[1]["status"] == "success"
                assert text.stat().st_mtime_ns // 1000000 == stamp
                denied = transact(control, sid, 3, "READ_TEXT", path=str(root / "private"))[1]
                assert denied["code"] == 0x300a
                info = transact(control, sid, 3, "READ_TEXT", path=str(text))[1]["data"]
                assert info["encoding"] == "UTF-8 BOM" and info["eol"] == "CRLF"
                updated = transact(control, sid, 3, "SAVE_TEXT", path=str(text),
                                   text="你好\n", version=info["version"])[1]["data"]
                assert text.read_bytes() == "你好\n".encode()
                old = transact(control, sid, 3, "SAVE_TEXT", path=str(text),
                               text="not written", version=info["version"])[1]
                assert old["code"] == 0x3003 and old["version_token"] == updated["version"]
                assert text.read_bytes() == "你好\n".encode()
                fields = {"command": "uname", "idempotency_key": "local-test-1"}
                task = transact(control, sid, 5, "RUN_DIAGNOSTIC", **fields)[1]["data"]["task_id"]
                wait_for_task(control, sid, task)
                assert transact(control, sid, 5, "RUN_DIAGNOSTIC", **fields)[1]["data"]["task_id"] == task
                ready = transact(control, sid, 10, "LIST_TASKS", status=["SUCCEEDED"], limit=1)[1]["data"]
                assert len(ready) == 1 and ready[0]["task_id"] == task
                assert not transact(control, sid, 10, "LIST_TASKS", since_rev=ready[0]["rev"])[1]["data"]
                with connect(first) as replacement:
                    new_sid, reply = transact(replacement, 0, 1, "LOGIN", token=token, takeover=True)
                    assert new_sid != sid and reply["previous_peer"] == "127.0.0.1"
                    inherited = reply["inherited"]
                    assert set(inherited) == {"available", "active_tasks", "terminals", "network_transactions"}
                    assert inherited["available"] is True and inherited["terminals"] == 0
                    assert inherited["network_transactions"] == 0 and inherited["active_tasks"] == 0
                    with control.makefile("rb") as reader:
                        event, raw = read_frame(reader)
                        notice = json.loads(raw)
                        assert event[3] == 3 and notice["event"] == "SESSION_TAKEOVER"
                        assert notice["new_peer"] == "127.0.0.1"
                    assert data.recv(1) == b""
                    result = transact(replacement, new_sid, 10, "QUERY_TASK", task_id=task)[1]
                    assert result["data"]["status"] == "SUCCEEDED"
                print("TLS loopback: data bind, monitor, file scope, version conflict, task filters and takeover passed")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("agent", type=lambda p: str(Path(p).resolve()))
    parser.add_argument("openssl")
    parser.add_argument("--idle-seconds", type=int, default=0)
    parser.add_argument("--single", action="store_true")
    parser.add_argument("--compare-local", action="store_true")
    options = parser.parse_args()
    if options.single and (options.idle_seconds or options.compare_local):
        parser.error("idle and local comparison require both control and data connections")
    if options.idle_seconds and options.idle_seconds < 60:
        parser.error("idle-seconds must be zero or at least 60")
    run(options.agent, options.openssl, options.idle_seconds, options.single, options.compare_local)
