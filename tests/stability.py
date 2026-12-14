"""Standalone Linux stability run against an isolated, temporary Device Agent."""
import argparse
import hashlib
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

from wire import packet, read_frame, transact

TASK_MODULE = 10


def resources(pid):
    stats = Path(f"/proc/{pid}/status").read_text().splitlines()
    rss = next(int(line.split()[1]) for line in stats if line.startswith("VmRSS:"))
    return {"rss_kib": rss, "fds": len(list(Path(f"/proc/{pid}/fd").iterdir())),
            "threads": next(int(line.split()[1]) for line in stats if line.startswith("Threads:"))}


def ping(sock, reader, session, request):
    sock.sendall(packet(5, 1, 0, session, request, 0, 0, b""))
    response, payload = read_frame(reader)
    assert response[3:11] == (6, 1, 0, 0, session, request, 0, 0) and not payload


def measure_latency(sock, reader, session, channel):
    results = []
    for request in range(1, 1001):
        started = time.perf_counter_ns()
        ping(sock, reader, session, request)
        results.append((time.perf_counter_ns() - started) / 1e6)
    results.sort()
    report = {"ping_count": len(results), "p50_ms": (results[499] + results[500]) / 2,
              "p99_ms": results[989], "channel": channel}
    print(json.dumps(report), flush=True)
    assert report["p50_ms"] < 20 and report["p99_ms"] < 100, report


def wait_for_task(control, session, task_id):
    deadline = time.monotonic() + 5
    while True:
        _, reply = transact(control, session, TASK_MODULE, "QUERY_TASK", task_id=task_id)
        state = reply["data"]["status"]
        if state == "SUCCEEDED":
            return
        assert state in ("QUEUED", "RUNNING") and time.monotonic() < deadline, reply
        time.sleep(.02)


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def measure_idle(pid, control, control_reader, data, data_reader, session, seconds):
    ns = 1_000_000_000
    started = time.monotonic_ns()
    deadline = started + seconds * ns
    cpu_window = min(60, seconds)
    measurement = None
    request = 100000
    while time.monotonic_ns() < deadline:
        now = time.monotonic_ns()
        if measurement is None and now >= deadline - cpu_window * ns:
            # Heartbeats may straddle the planned start. Extend the end instead
            # of accepting a shorter sample. Integer deadlines avoid rounding.
            measurement = now, cpu_seconds(pid)
            deadline = now + cpu_window * ns
        ping(control, control_reader, session, request)
        ping(data, data_reader, session, request)
        request += 1
        time.sleep(max(0, min(2, (deadline - time.monotonic_ns()) / ns)))
    stamp, baseline = measurement
    measured = (time.monotonic_ns() - stamp) / ns
    percent = 100 * (cpu_seconds(pid) - baseline) / measured
    report = {"idle_seconds": (time.monotonic_ns() - started) / ns, "cpu_window_seconds": measured,
              "idle_cpu_percent": percent, "resources": resources(pid)}
    print(json.dumps(report), flush=True)
    assert measured >= cpu_window and percent < .5
    assert 0 < report["resources"]["rss_kib"] * 1024 <= 30_000_000, report
    assert report["resources"]["threads"] <= 4, report


def verify_observation(report, target_seconds):
    """The post-warmup, not rounded wall clock, determines coverage."""
    if report["duration_seconds"] < target_seconds:
        raise AssertionError("Observation shorter than requested")
    initial, final = report["baseline"], report["end"]
    if initial["fds"] != final["fds"] or initial["threads"] != final["threads"]:
        raise AssertionError("FD or thread count changed")
    # Strictly below 5%, with no rounding at either boundary.
    if (min(initial["rss_kib"], final["rss_kib"]) <= 0 or
            100 * final["rss_kib"] >= 105 * initial["rss_kib"]):
        raise AssertionError("Missing RSS sample or RSS growth >= 5%")


def run(args):
    if not __debug__:
        raise RuntimeError("Run without -O so protocol checks are active")
    print(json.dumps({"agent_sha256": hashlib.sha256(Path(args.agent).read_bytes()).hexdigest(),
                      "started_unix": time.time(), "target_seconds": args.seconds,
                      "runner": "qemu" if args.qemu else "direct"}), flush=True)
    with tempfile.TemporaryDirectory(prefix="studio-stability-") as dirname:
        directory = Path(dirname)
        subprocess.run([args.openssl, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout",
                        "device.key", "-out", "device.crt"], cwd=directory, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        token = secrets.token_hex(32)
        credential = directory / "credential"
        credential.write_text(token)
        credential.chmod(0o600)
        with socket.socket() as a, socket.socket() as b:
            a.bind(("127.0.0.1", 0))
            b.bind(("127.0.0.1", 0))
            control_port, data_port = a.getsockname()[1], b.getsockname()[1]
        config = {
            "network": {"bind_address": "127.0.0.1", "control_port": control_port, "data_port": data_port},
            "tls": {"certificate": "device.crt", "private_key": "device.key"},
            "file_service": {"root_whitelist": [str(directory)]},
            "authentication": {"credential_file": "credential"},
        }
        (directory / "agent.json").write_text(json.dumps(config))
        context = ssl.create_default_context(cafile=str(directory / "device.crt"))

        def connect(port):
            return context.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=4),
                                       server_hostname="localhost")

        with (directory / "agent.log").open("w") as log:
            command = [args.agent, "agent.json"]
            if args.qemu:
                command = [str(Path(args.qemu).resolve()), "-L", str(Path(args.sysroot).resolve()), *command]
            proc = subprocess.Popen(command, cwd=directory, stderr=log)
            try:
                for index in range(80):
                    try:
                        control = connect(control_port)
                        break
                    except ConnectionRefusedError:
                        if index == 79 or proc.poll() is not None:
                            raise
                        time.sleep(.05)
                with control, connect(data_port) as data, data.makefile("rb") as reader:
                    sid, reply = transact(control, 0, 1, "LOGIN", token=token)
                    transact(data, sid, 1, "BIND", ticket=reply["ticket"])
                    with control.makefile("rb") as control_reader:
                        measure_latency(control, control_reader, sid, "control")
                    measure_latency(data, reader, sid, "data")
                    if args.idle_seconds:
                        with control.makefile("rb") as control_reader:
                            measure_idle(proc.pid, control, control_reader, data, reader, sid, args.idle_seconds)
                    started = time.monotonic()
                    observed_from = None
                    iterations = 0
                    baseline = None
                    peak = None
                    previous_task = None
                    warmup = min(60, args.seconds / 3)
                    deadline = started + warmup + 10
                    while time.monotonic() < deadline:
                        _, info = transact(control, sid, 2, "GET_SYSTEM_INFO")
                        assert info["status"] == "success" and info["data"]["hostname"]
                        ping(data, reader, sid, 1001 + iterations)
                        if iterations % 8 == 0:
                            assert transact(control, sid, 4, "LIST_INTERFACES")[1]["status"] == "success"
                        if iterations % 31 == 0:
                            if previous_task is not None:
                                _, reply = transact(control, sid, TASK_MODULE, "QUERY_TASK", task_id=previous_task)
                                assert reply["data"]["status"] == "SUCCEEDED", reply
                            _, reply = transact(control, sid, 5, "RUN_DIAGNOSTIC", command="uname")
                            previous_task = reply["data"]["task_id"]
                        iterations += 1
                        sample = resources(proc.pid)
                        if baseline is None and time.monotonic() - started >= warmup:
                            wait_for_task(control, sid, previous_task)
                            baseline = peak = resources(proc.pid)
                            observed_from = time.monotonic()
                            deadline = observed_from + args.seconds
                        elif peak is not None:
                            peak = {key: max(peak[key], sample[key]) for key in sample}
                        if iterations == 1 or iterations % 300 == 0:
                            _, reply = transact(control, sid, TASK_MODULE, "LIST_TASKS")
                            history = reply["data"]
                            active = sum(row["status"] in ("QUEUED", "RUNNING", "CANCEL_REQUESTED")
                                         for row in history)
                            assert active <= 1
                            print(json.dumps({"elapsed_seconds": round(time.monotonic()-started),
                                              "iterations": iterations, "resources": sample,
                                              "active_tasks": active, "retained_tasks": len(history)}), flush=True)
                        time.sleep(min(1, max(0, deadline-time.monotonic())))
                    wait_for_task(control, sid, previous_task)
                    end = resources(proc.pid)
                    assert observed_from is not None, "No post-warmup baseline"
                    report = {"duration_seconds": time.monotonic() - observed_from,
                              "warmup_seconds": observed_from - started,
                              "iterations": iterations, "baseline": baseline, "peak": peak, "end": end}
                    print(json.dumps(report), flush=True)
                    verify_observation(report, args.seconds)
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("agent", type=lambda path: str(Path(path).resolve()))
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--seconds", type=int, default=86400)
    parser.add_argument("--idle-seconds", type=int, default=0)
    parser.add_argument("--qemu")
    parser.add_argument("--sysroot")
    args = parser.parse_args()
    if bool(args.qemu)!=bool(args.sysroot):
        parser.error("--qemu and --sysroot must be used together")
    if args.idle_seconds and args.idle_seconds < 60:
        parser.error("--idle-seconds must be zero or at least 60")
    parser.error("--seconds must be at least six") if args.seconds < 6 else run(args)
