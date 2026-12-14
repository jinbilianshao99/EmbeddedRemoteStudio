"""Isolated local test of a normal TLS handoff with a single I/O worker."""
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from config_policy import config_fixture
from wire import read_frame, transact


def run(agent, openssl, root):
    cfg = config_fixture(root, openssl)
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        first, second = a.getsockname()[1], b.getsockname()[1]
    cfg["network"].update(control_port=first, data_port=second, mode="dual")
    cfg["resource"] = {"blocking_io_threads": 1}
    cfg["command"] = {"templates": [{"id": "pause", "label": "short pause",
                                     "executable": "/bin/sleep", "fixed": ["2"]}]}
    (root / "agent.json").write_text(json.dumps(cfg))
    token = (root / "credential").read_text()
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))

    def connect(port):
        sock = socket.create_connection(("127.0.0.1", port), timeout=4)
        return tls.wrap_socket(sock, server_hostname="localhost")

    proc = subprocess.Popen([agent, "agent.json"], cwd=root)
    try:
        for attempt in range(80):
            try:
                old = connect(first)
                break
            except ConnectionRefusedError:
                if proc.poll() is not None or attempt == 79:
                    raise
                time.sleep(.03)
        with old, connect(second) as bound:
            sid, login = transact(old, 0, 1, "LOGIN", token=token)
            assert sid and login["status"] == "success" and login["single_channel"] is False
            assert "inherited" not in login
            assert transact(bound, sid, 1, "BIND", ticket=login["ticket"])[1]["status"] == "success"
            # Predeclared, fixed diagnostic: no shell or input controlled argv.
            _, queued = transact(old, sid, 5, "RUN_DIAGNOSTIC", command="pause")
            task_id = queued["data"]["task_id"]
            def task_status():
                state = json.loads((root / ".tasks.json").read_text())
                return next(entry["status"] for entry in state["tasks"] if entry["task_id"] == task_id)
            deadline = time.monotonic() + 4
            while task_status() != "RUNNING":
                assert time.monotonic() < deadline, "fixed diagnostic did not start"
                time.sleep(.025)
            with connect(first) as fresh:
                start = time.monotonic()
                next_sid, reply = transact(fresh, 0, 1, "LOGIN", token=token, takeover=True)
                elapsed = time.monotonic() - start
                assert next_sid and next_sid != sid and reply["previous_peer"] == "127.0.0.1"
                assert reply["inherited"] == dict(available=True, terminals=0, active_tasks=1,
                                                  network_transactions=0)
                with old.makefile("rb") as reader:
                    event, raw = read_frame(reader)
                    notice = json.loads(raw)
                    assert event[3] == 3 and notice == dict(event="SESSION_TAKEOVER", new_peer="127.0.0.1")
                assert bound.recv(1) == b""
                assert transact(fresh, next_sid, 1, "PING")[1]["status"] == "success"
                # Observe only the local test journal. Never transfer a prior
                # owner's task IDs, outputs, or credentials to the new client.
                assert not {"tasks","task_id","task_ids","reattach_token","output"}.intersection(reply)
                deadline = time.monotonic() + 5
                while task_status() == "RUNNING":
                    assert time.monotonic() < deadline, "fixed diagnostic did not finish"
                    time.sleep(.025)
                assert task_status() == "SUCCEEDED"
                # The shutdown path must not wait for the minute-long idle
                # poll after reaping the last diagnostic. Keep the fixture
                # active on purpose, then exercise normal SIGTERM cleanup.
                _, queued = transact(fresh, next_sid, 5, "RUN_DIAGNOSTIC", command="pause")
                first_task = task_id
                task_id = queued["data"]["task_id"]
                assert first_task != task_id
                deadline = time.monotonic() + 4
                while task_status() != "RUNNING":
                    assert time.monotonic() < deadline, "second fixed diagnostic did not start"
                    time.sleep(.025)
                records = (root / "audit.log").read_text()
                assert token not in records and "/bin/sleep" not in records
                completed = [e for e in map(json.loads, records.splitlines())
                             if e["operation"] == "RUN_DIAGNOSTIC_FINISHED" and e["task_id"] == first_task]
                assert len(completed) == 1
                event = completed[0]
                assert event["session_id"] == str(sid) and event["exit_code"] == 0
                assert event["result"] == "success" and not event["truncated"]
                assert event["retained_bytes"] == event["output_bytes"] == 0
                print(f"Single-worker TLS handoff, counts, old control event, old data EOF and new "
                      f"owner PING and uninterrupted task passed; handoff {elapsed:.3f}s")
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            assert proc.wait(timeout=5) == 0, "unclean fixture exit"
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            raise


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ers-handover-") as directory:
        run(Path(sys.argv[1]).resolve(), sys.argv[2], Path(directory))
