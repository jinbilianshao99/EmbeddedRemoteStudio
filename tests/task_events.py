"""§6.6/F19: actual event frames, loopback TLS, fixed fixtures, no device operations."""
import json
from contextlib import contextmanager
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from config_policy import config_fixture
from transfer_contract import check_upload
from wire import read_frame, send_request, transact

STREAM = 0x7ffffffe
PRIVATE_FIELDS = {"owner_key", "key", "key_digest", "event_owner", "command", "path",
                  "id", "evidence", "output_base64", "owner_session", "error_message"}


class Feed:
    def __init__(self, sock, reader, session):
        self.sock = sock
        self.reader = reader
        self.sid = session
        self.sequence = self.credit = self.rev = 0
        self.rows = []
        self.resets = 0

    def receive(self):
        header, body = read_frame(self.reader)
        assert header[7] == self.sid
        row = json.loads(body)
        if header[3] == 2:
            assert header[8:11] == (1, 0, 0)
            return header[4], row
        assert header[3:5] == (3, 10) and header[8:11] == (0, STREAM, self.sequence)
        if header[5] == 3:
            assert row == {"event": "TASK_RESET", "code": 0x7006}
            self.resets += 1
            return None
        assert header[5] == 0 and row["event"] == "TASK_UPDATED" and len(body) <= 1024
        assert row["rev"] > self.rev and not PRIVATE_FIELDS.intersection(row)
        assert not any(value in body for value in (b"secret-name", b"/bin/", b"fixture-"))
        assert 0 <= row["progress"] <= 1000 or row["progress"] == 65535
        self.rev = row["rev"]
        self.credit += len(body)
        self.sequence += 1
        self.rows.append(row)
        return None

    def request(self, module, op, expected=0, **fields):
        send_request(self.sock, self.sid, module, op, **fields)
        while True:
            reply = self.receive()
            if reply:
                mod, obj = reply
                assert mod == module and obj.get("code", 0) == expected, (module, op, obj.get("code"))
                assert obj["status"] == ("error" if expected else "success")
                return obj.get("data")

    def subscribe(self, key=None, **fields):
        if key:
            fields["owner_key"] = key
        info = self.request(10, "SUBSCRIBE_TASKS", **fields)
        assert info["stream_id"] == STREAM and info["sequence"] == 0
        assert info["window_bytes"] == fields.get("window_bytes", 65536)
        assert all(not PRIVATE_FIELDS.intersection(row) for row in info["tasks"])
        revs = [row["rev"] for row in info["tasks"]]
        assert sorted(set(revs)) == revs and (not revs or revs[-1] <= info["rev"])
        self.sequence = self.credit = self.resets = 0
        self.rev = info["rev"]
        self.rows.clear()
        return info

    def ack(self):
        credit = self.credit
        self.request(11, "WINDOW_UPDATE", stream_id=STREAM, sequence=self.sequence, credit_bytes=credit)
        self.credit -= credit

    def wait(self, operation, status):
        while True:
            for row in self.rows:
                if (row["operation"], row["status"]) == (operation, status):
                    return row
            assert self.receive() is None and not self.resets


def run(agent, openssl, root, single):
    config = config_fixture(root, openssl)
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        control_port, data_port = a.getsockname()[1], b.getsockname()[1]
    config["network"].update(control_port=control_port, data_port=data_port, mode="single" if single else "dual")
    config["network_manager"] = {"enable_transactions": False}
    config["command"] = {"templates": [{"id": "fixture-pause", "label": "fixed pause",
                                         "executable": "/bin/sleep", "fixed": ["1"]}]}
    config["process_manager"] = {"profiles": [{"id": "fixture-managed", "executable": "/bin/sleep",
                                             "arguments": ["10"], "working_directory": str(root)}]}
    (root / "agent.json").write_text(json.dumps(config))
    token = (root / "credential").read_text()
    tls = ssl.create_default_context(cafile=str(root / "device.crt"))
    key, other = secrets.token_hex(32), secrets.token_hex(32)

    def connect(port):
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        return tls.wrap_socket(sock, server_hostname="localhost")

    @contextmanager
    def start():
        with (root / "stderr").open("ab") as log:
            proc = subprocess.Popen([agent, "agent.json"], cwd=root, stderr=log)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=6)

    @contextmanager
    def client(proc, takeover=False):
        for _ in range(100):
            assert proc.poll() is None, (root / "stderr").read_text()[-500:]
            try:
                sock = connect(control_port)
            except ConnectionRefusedError:
                time.sleep(.02)
                continue
            sid, login = transact(sock, 0, 1, "LOGIN", token=token, takeover=takeover)
            if login["status"] == "success":
                break
            assert login["code"] == 0x1002
            sock.close()
            time.sleep(.02)
        else:
            raise AssertionError("Fixture did not accept control session")
        assert sid and login["single_channel"] == single
        with sock, sock.makefile("rb") as reader:
            feed = Feed(sock, reader, sid)
            feed.ticket = login["ticket"]
            yield feed

    with start() as proc:
        with client(proc) as owner:
            assert owner.request(1, "CAPABILITIES")["task_events_v1"]
            for invalid in (dict(window_bytes=1), dict(known_task_ids=[""]), dict(owner_key=None),
                            dict(known_task_ids=["1", "1"]), dict(last_seen_rev=1), dict(last_seen_rev=-1)):
                owner.request(10, "SUBSCRIBE_TASKS", 0x1001, **invalid)
            assert owner.request(11, "LIST_STREAMS") == []
            assert not owner.subscribe(key, last_seen_rev=0)["tasks"]
            owner.request(10, "SUBSCRIBE_TASKS", 0x1002)
            job = owner.request(5, "RUN_DIAGNOSTIC", command="fixture-pause", idempotency_key="fixture-diagnostic")
            task = owner.wait("RUN_DIAGNOSTIC", "RUNNING")
            assert task["task_id"] == job["task_id"] and task["cancelable"]
            end = owner.wait("RUN_DIAGNOSTIC", "SUCCEEDED")
            assert end["task_id"] == task["task_id"] and end["rev"] > task["rev"] and not end["cancelable"]
            before = owner.request(11, "LIST_STREAMS")
            assert len(before) == 1 and before[0]["kind"] == "TASK_UPDATED" and before[0]["in_flight"] == owner.credit
            owner.request(11, "WINDOW_UPDATE", 0x7007, stream_id=STREAM,
                          sequence=owner.sequence, credit_bytes=owner.credit + 1)
            owner.ack()
            assert owner.request(11, "LIST_STREAMS")[0]["in_flight"] == 0
            owner.request(3, "CREATE_FILE", path=str(root / "secret-name"))
            receipt = owner.wait("CREATE_FILE", "SUCCEEDED")
            assert receipt["receipt"] and receipt["task_id"].startswith("t-") and not receipt["cancelable"]
            assert owner.request(10, "QUERY_TASK", task_id=receipt["task_id"])["rev"] == receipt["rev"]
            owner.request(6, "PROCESS_START", id="fixture-managed")
            assert owner.wait("PROCESS_START", "SUCCEEDED")["module"] == "Process"
            owner.request(6, "PROCESS_STOP", id="fixture-managed")
            owner.wait("PROCESS_STOP", "SUCCEEDED")
            owner.ack()
            if not single:
                with connect(data_port) as data:
                    assert transact(data, owner.sid, 1, "BIND", ticket=owner.ticket)[1]["status"] == "success"
                    assert transact(data, owner.sid, 10, "SUBSCRIBE_TASKS")[1]["status"] == "error"
                    check_upload(data, owner.sid, root / "secret-name-transfer", b"private payload")
                    assert owner.wait("UPLOAD", "SUCCEEDED")["module"] == "Xfer"
                    owner.ack()
            owner.request(11, "CLOSE_STREAM", stream_id=STREAM)
            assert owner.request(11, "LIST_STREAMS") == []
            owner.request(10, "SUBSCRIBE_TASKS", 0x1001, owner_key=other)
            info = owner.subscribe(key, last_seen_rev=end["rev"], known_task_ids=[task["task_id"], "99"])
            assert info["missing_ids"] == ["99"] and len(info["tasks"]) >= 3
            assert all(row["rev"] > end["rev"] for row in info["tasks"])
            assert not any(row["module"] == "Command" for row in info["tasks"])
            with client(proc, True) as stranger:
                # Distinct authenticated sessions, no task names or IDs in the notice.
                h, body = read_frame(owner.reader)
                assert h[3:5] == (3, 1) and json.loads(body)["event"] == "SESSION_TAKEOVER"
                assert stranger.request(10, "LIST_TASKS") == []
                assert stranger.subscribe(other)["tasks"] == []
                for identity in (task["task_id"], receipt["task_id"]):
                    stranger.request(10, "QUERY_TASK", 0x7001, task_id=identity)
                stranger.request(10, "READ_TASK_OUTPUT", 0x7001, task_id=task["task_id"])
                assert stranger.request(10, "RESUME_SESSION", known_task_ids=[task["task_id"]]) == {
                    "tasks": [], "missing_ids": [task["task_id"]]}
                stranger.request(5, "RUN_DIAGNOSTIC", 0x1007, command="fixture-pause", idempotency_key="fixture-diagnostic")
                assert stranger.request(10, "CLEAR_TASK_HISTORY", before_ms=2**62)["removed_count"] == 0

        with client(proc) as owner:
            snapshot = owner.subscribe(key, window_bytes=1024, known_task_ids=[task["task_id"], receipt["task_id"]])
            assert not snapshot["missing_ids"] and len(snapshot["tasks"]) >= 4
            assert owner.request(10, "LIST_TASKS")[0]["task_id"] == task["task_id"]
            owner.request(3, "CREATE_DIRECTORY", path=str(root / "secret-name-dir"))
            owner.wait("CREATE_DIRECTORY", "SUCCEEDED")
            owner.request(3, "CREATE_FILE", path=str(root / "secret-name-credit"))
            time.sleep(.25)
            # Credit exhausted: 100 ms timer cannot push until the window is replenished.
            assert owner.request(11, "LIST_STREAMS")[0]["sequence"] == 1
            owner.ack()
            recovered_id = owner.wait("CREATE_FILE", "SUCCEEDED")["task_id"]
            assert owner.sequence == 2
            if not single:
                # Leave credit withheld across a bounded history rollover.
                for i in range(65):
                    owner.request(3, "CREATE_FILE", path=str(root / ("secret-name-%s" % i)))
                owner.ack()
                while not owner.resets:
                    owner.receive()
                assert owner.request(11, "LIST_STREAMS") == []
                new = owner.subscribe(key, known_task_ids=[receipt["task_id"]])
                assert new["missing_ids"] == [receipt["task_id"]] and len(new["tasks"]) == 65
                recovered_id = new["tasks"][-1]["task_id"]
                # Stop this disposable fixture while receiving an upload. A
                # recovered receipt is not a request and must not publish it.
                interrupted = root / "secret-name-interrupted"
                with connect(data_port) as data, data.makefile("rb") as reader:
                    assert transact(data, owner.sid, 1, "BIND", ticket=owner.ticket)[1]["status"] == "success"
                    send_request(data, owner.sid, 12, "UPLOAD", stream=3, path=str(interrupted), size=4)
                    h, _ = read_frame(reader)
                    assert h[3:6] == (2, 12, 8)
                    pending = owner.wait("UPLOAD", "RUNNING")
                    proc.kill()
                    proc.wait(timeout=5)
                    assert not interrupted.exists()
            else:
                owner.request(11, "RESET_STREAM", stream_id=STREAM)
                assert owner.request(11, "LIST_STREAMS") == []
        assert key not in (root / ".tasks.json").read_text() and key not in (root / "audit.log").read_text()
        redacted = (root / ".tasks.json.outputs" / "events.json").read_text()
        assert key not in redacted and "fixture-managed" not in redacted and "secret-name" not in redacted
    with start() as proc, client(proc) as restored:
        # Recovered device owner journal: restore command state, never dispatch a new command.
        info = restored.subscribe(key, known_task_ids=[task["task_id"]], last_seen_rev=task["rev"])
        assert not info["missing_ids"]
        assert any(row["task_id"] == recovered_id and row["status"] == "SUCCEEDED" for row in info["tasks"])
        if not single:
            item, = [row for row in info["tasks"] if row["task_id"] == pending["task_id"]]
            assert item["status"] == "UNKNOWN" and not item["cancelable"] and item["rev"] > pending["rev"]
            assert not interrupted.exists()
        rows = [row for row in info["tasks"] if row["module"] == "Command"]
        assert len(rows) == 1 and rows[0]["rev"] == end["rev"] and rows[0]["status"] == "SUCCEEDED"
        assert restored.request(10, "QUERY_TASK", task_id=task["task_id"])["rev"] == end["rev"]
    print(("single" if single else "dual") + ": scoped task events, resume, credit, ownership and restart passed")


if __name__ == "__main__":
    for single in (False, True):
        with tempfile.TemporaryDirectory(prefix="ers-events-") as name:
            run(Path(sys.argv[1]).resolve(), sys.argv[2], Path(name), single)
