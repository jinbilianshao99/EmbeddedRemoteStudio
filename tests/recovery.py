"""F19: isolated Linux Agent restart. Never substitutes for native IPC or board power loss."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import tempfile
import time
from contextlib import contextmanager

from config_policy import config_fixture
from transfer_contract import check_download, send_upload_chunk, upload_ack
from wire import read_frame, send_request, transact


def until(sample, ready, label, seconds=5):
    deadline = time.monotonic() + seconds
    while True:
        value = sample()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out: " + label)
        time.sleep(.025)


def reap_children():
    # We are a dedicated test process and a Linux child subreaper. Wait only
    # for this test's orphaned children, never signal a PID read from a journal.
    def empty():
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
            return False
        except ChildProcessError:
            return True
    until(empty, bool, "reaping isolated children", 13)


def run(agent, openssl, root, native):
    config = config_fixture(root, openssl)
    with socket.socket() as a, socket.socket() as b, socket.socket() as c:
        for sock in (a, b, c):
            sock.bind(("127.0.0.1", 0))
        first, data_port, second = (s.getsockname()[1] for s in (a, b, c))
    config["network"].update(control_port=first, data_port=data_port, mode="dual")
    config["network_manager"] = {"enable_transactions": False}
    config["file_service"]["checkpoint_directory"] = ".checkpoints"
    config["pty"] = {"enabled": True, "default_shell": "/bin/cat"}
    config["command"] = {"templates": [{"id": "pause", "label": "fixed pause",
                                         "executable": "/bin/sleep", "fixed": ["4"]}]}
    config["process_manager"] = {"profiles": [{
        "id": "managed", "executable": "/bin/sleep", "arguments": ["12"],
        "working_directory": str(root), "restart_policy": {"mode": "never"}}, {
        "id": "retry", "executable": "/bin/false", "working_directory": str(root),
        "restart_policy": {"mode": "on_failure", "initial_delay_ms": 2500, "max_delay_ms": 2500,
                           "window_ms": 30000, "max_retries": 1}}]}
    path = root / "agent.json"
    path.write_text(json.dumps(config))
    token = (root / "credential").read_text()
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))
    audit, journal, errors = root / "audit.log", root / ".tasks.json", root / "stderr"

    def cli(action, expected):
        result = subprocess.run([agent, action, path], cwd=root, capture_output=True, timeout=4)
        assert result.returncode == expected, (action, result.returncode, result.stderr)
        return result

    def connect(port):
        sock = socket.create_connection(("127.0.0.1", port), timeout=4)
        return tls.wrap_socket(sock, server_hostname="localhost")

    @contextmanager
    def start():
        with errors.open("ab") as log:
            proc = subprocess.Popen([agent, "start", path], cwd=root, stderr=log)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                    raise

    @contextmanager
    def session(proc, port):
        def attempt():
            if proc.poll() is not None:
                raise AssertionError("Agent exited: " + errors.read_text()[-400:])
            try:
                return connect(port)
            except ConnectionRefusedError:
                return None
        with until(attempt, bool, "listening") as ctrl, connect(data_port) as data:
            sid, login = transact(ctrl, 0, 1, "LOGIN", token=token)
            assert sid and login["status"] == "success" and not login["single_channel"]
            assert transact(data, sid, 1, "BIND", ticket=login["ticket"])[1]["status"] == "success"
            if native:
                assert str(proc.pid).encode() in cli("status", 0).stdout

            def request(module, operation, **params):
                _, reply = transact(ctrl, sid, module, operation, **params)
                assert reply["status"] == "success", (operation, reply.get("code"))
                return reply.get("data")
            yield ctrl, data, sid, request

    def notice(ctrl, sid):
        with ctrl.makefile("rb") as reader:
            frame, body = read_frame(reader)
            assert frame[3] == 3 and frame[7] == sid and json.loads(body)["event"] == "SERVER_SHUTDOWN"

    def pause(request, key):
        job = request(5, "RUN_DIAGNOSTIC", command="pause", idempotency_key=key)
        return until(lambda: request(10, "QUERY_TASK", task_id=job["task_id"]),
                     lambda row: row["status"] == "RUNNING", "diagnostic running")

    def programs(request):
        return {row["id"]: row for row in request(6, "PROCESS_LIST")}

    prefix, tail = bytes(range(256)) * 256, b"final\x00bytes"
    target = root / "resumed.bin"
    identity = secrets.token_hex(32)

    def upload(data, sid, previous):
        send_request(data, sid, 12, "UPLOAD_RESUMABLE", stream=3, path=str(target),
                     size=len(prefix)+len(tail), upload_token=identity)
        with data.makefile("rb") as reader:
            frame, body = read_frame(reader)
            assert frame[3:6] == (2, 12, 8) and frame[7:11] == (sid, 1, 3, 0)
            ack = json.loads(body)
            assert ack["offset"] == len(previous)
            if previous:
                assert ack["prefix_sha256"] == hashlib.sha256(previous).hexdigest()
            send_upload_chunk(data, sid, 0, tail if previous else prefix)
            upload_ack(reader, sid, 8, 1)
            assert not target.exists()
            if previous:
                send_upload_chunk(data, sid, 1, hashlib.sha256(prefix+tail).digest(), final=True)
                upload_ack(reader, sid, 1, 1)

    if native:
        cli("status", 3)
    else:
        # A wrong binary must not silently turn a fixture PASS into a native PASS.
        assert b"Local IPC is not part" in cli("status", 1).stderr
    with start() as proc, session(proc, first) as (ctrl, data, sid, request):
        caps = request(1, "CAPABILITIES")
        assert caps["upload_resume"] and not caps["network_transactions"]
        request(6, "PROCESS_START", id="managed")
        program = until(lambda: programs(request)["managed"],
                        lambda row: row["status"] == "RUNNING", "managed process running")
        pty = request(5, "PTY_OPEN")
        assert request(10, "GET_RESOURCE_STATS")["inUse"]["ptySessions"] == 1
        upload(data, sid, b"")
        request(6, "PROCESS_START", id="retry")
        until(lambda: programs(request)["retry"],
              lambda row: row["status"] == "RESTART_WAIT", "confirmed failure in backoff")
        interrupted = pause(request, "crash")
        old_audit = audit.read_bytes()
        assert old_audit and token.encode() not in old_audit
        proc.kill()
        assert proc.wait(timeout=3) == -signal.SIGKILL
    assert not target.exists()
    assert len(list((root / ".checkpoints").glob("upload-*"))) == 1
    # A snapshot interrupted before rename must not replace the committed one.
    partial = root / ".tasks.json.abcdef"
    partial.write_bytes(b'{"tasks":[')
    partial.chmod(0o600)
    job = interrupted["task_id"]
    with start() as proc:
        with session(proc, first) as (ctrl, data, sid, request):
            delta = request(10, "RESUME_SESSION", last_seen_rev=interrupted["rev"], known_task_ids=[job])
            assert not delta["missing_ids"]
            recovered, = delta["tasks"]
            assert recovered["task_id"] == job and recovered["rev"] > interrupted["rev"]
            assert recovered["status"] == "UNKNOWN" and not recovered["cancelable"]
            assert recovered["recovery_observation"] == "LEADER_ALIVE", recovered
            replay = request(5, "RUN_DIAGNOSTIC", command="pause", idempotency_key="crash")
            assert replay["task_id"] == job and replay["status"] == "UNKNOWN"
            snapshot = programs(request)
            row = snapshot["managed"]
            assert snapshot["retry"]["restart_count"] == 1
            assert snapshot["retry"]["status"] == "RESTART_WAIT"
            assert row["pid"] == program["pid"] > 1 and row["status"] == "RUNNING"
            assert row["identity"] in ("pidfd", "starttime")
            request(6, "PROCESS_STOP", id="managed")
            until(lambda: programs(request)["managed"],
                  lambda row: row["status"] == "STOPPED", "recovered process stopped")
            failed = until(lambda: programs(request)["retry"],
                           lambda row: row["status"] == "FAILED_PERMANENT", "one remaining retry")
            assert failed["restart_count"] == 1 and failed["exit_code"] == 1
            assert request(5, "PTY_LIST") == []
            assert request(10, "GET_RESOURCE_STATS")["inUse"]["ptySessions"] == 0
            _, stale = transact(ctrl, sid, 5, "PTY_ATTACH", pty_id=pty["pty_id"],
                                reattach_token=pty["reattach_token"], last_seq=0)
            assert stale["status"] == "error" and stale["code"] == 0x5005
            upload(data, sid, prefix)
            assert target.read_bytes() == prefix + tail and not list((root / ".checkpoints").glob("upload-*"))
            check_download(data, sid, target, prefix+tail, offset=len(prefix))
            assert request(1, "CAPABILITIES")["probed_at_ms"] > caps["probed_at_ms"]
            ended = until(lambda: request(10, "QUERY_TASK", task_id=job),
                          lambda row: row["recovery_observation"] == "LEADER_UNCONFIRMED",
                          "detached command exited", 7)
            assert ended["status"] == "UNKNOWN" and ended["rev"] > recovered["rev"]
            # Invalid reload leaves this session intact. Valid reload must
            # re-exec on the new port, retaining the durable recovery verdict.
            path.write_text("{}")
            proc.send_signal(signal.SIGHUP)
            until(errors.read_text, lambda text: "Configuration reload rejected:" in text, "rejected reload")
            request(1, "PING")
            config["network"]["control_port"] = second
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            notice(ctrl, sid)
        with session(proc, second) as (ctrl, data, sid, request):
            assert request(10, "QUERY_TASK", task_id=job)["rev"] == ended["rev"]
            stopping = pause(request, "shutdown")
            if native:
                cli("stop", 0)
            else:
                proc.terminate()
            notice(ctrl, sid)
            assert proc.wait(timeout=5) == 0
    if native:
        cli("status", 3)
    saved = {row["task_id"]: row for row in json.loads(journal.read_text())["tasks"]}
    assert saved[job]["status"] == "UNKNOWN"
    assert saved[stopping["task_id"]]["status"] == "CANCELLED"
    records = audit.read_bytes()
    assert records.startswith(old_audit) and token.encode() not in records and identity.encode() not in records
    assert sum(json.loads(line)["operation"] == "LOGIN" for line in records.splitlines()) == 3
    # A damaged authoritative journal must fail startup, never reset history.
    journal.write_bytes(b'{"tasks":[')
    result = subprocess.run([agent, "start", path], cwd=root, capture_output=True, timeout=4)
    assert result.returncode == 1 and b"State file is invalid" in result.stderr, result.stderr
    assert journal.read_bytes() == b'{"tasks":['
    print("F19 partial:", "native AF_UNIX" if native else "loopback fixture (NO AF_UNIX)",
          "SIGKILL, observed command, managed identity + retry, PTY, transfer, audit, reload, graceful drain")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("openssl")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fixture", action="store_true")
    mode.add_argument("--native", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Assertions must be enabled for the recovery gate")
    # PR_SET_CHILD_SUBREAPER: adopt the disposable children across our SIGKILL.
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "Cannot adopt isolated children")
    with tempfile.TemporaryDirectory(prefix="ers-recovery-") as directory:
        try:
            run(args.agent.resolve(), args.openssl, Path(directory), args.native)
        finally:
            reap_children()
