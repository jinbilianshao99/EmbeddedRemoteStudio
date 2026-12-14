"""Crash a Host and an Agent, then reuse the managed PID in an isolated namespace."""
import os
import signal
import subprocess
import time
from pathlib import Path
from wire import transact


def exercise(proc, root, agent, connect, port, token):
    if os.getpid() != 1 or os.readlink("/proc/self/ns/pid") != os.readlink("/proc/1/ns/pid"):
        raise RuntimeError("Requires a private PID namespace with this test as init")

    def login():
        for _ in range(60):
            try:
                sock = connect(port)
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise AssertionError("Agent did not restart")
        sid, reply = transact(sock, 0, 1, "LOGIN", token=token)
        assert reply["status"] == "success", reply
        return sock, sid

    def state(sock, sid):
        rows = transact(sock, sid, 6, "PROCESS_LIST")[1]["data"]
        return next(row for row in rows if row["id"] == "sleep")

    client = os.fork()
    if not client:
        try:
            sock, sid = login()
            assert transact(sock, sid, 6, "PROCESS_START", id="sleep")[1]["status"] == "success"
            os.kill(os.getpid(), signal.SIGKILL)
        finally:
            os._exit(2)
    assert os.waitpid(client, 0)[1] == signal.SIGKILL
    time.sleep(.4)
    sock, sid = login()
    with sock:
        original = state(sock, sid)
        pid = original["pid"]
        assert pid > 1 and original["status"] == "RUNNING", original
    proc.kill()
    proc.wait(timeout=3)
    time.sleep(.1)
    # Only signal our own adopted child, never an arbitrary recorded PID.
    assert os.waitpid(pid, os.WNOHANG) == (0, 0)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    Path("/proc/sys/kernel/ns_last_pid").write_text(str(pid-1))
    with subprocess.Popen(["/bin/sleep", "10"], start_new_session=True) as substitute:
        try:
            assert substitute.pid == pid
            restarted = subprocess.Popen([agent, "agent.json"], cwd=root)
            sock, sid = login()
            with sock:
                row = state(sock, sid)
                assert row["pid"] <= 1 and row["status"] == "STOPPED", row
                assert transact(sock, sid, 6, "PROCESS_STOP", id="sleep")[1]["status"] == "error"
                time.sleep(.2)
                assert substitute.poll() is None
                print("Host SIGKILL, Agent SIGKILL and same-executable PID reuse passed", pid)
            return restarted
        finally:
            substitute.terminate()
