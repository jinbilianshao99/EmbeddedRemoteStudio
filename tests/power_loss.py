"""Reset a private QEMU guest between network transaction phases."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time

from wire import transact, send_request


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def add_programs(root, programs):
    dependencies = []
    for source, destination in programs:
        shutil.copy2(source, root / destination)
        dependencies.append(source)
    copied = set()
    while dependencies:
        elf = dependencies.pop()
        metadata = subprocess.check_output(["readelf", "-d", "-l", str(elf)], text=True)
        for interpreter in re.findall(r"Requesting program interpreter: (/[^\]]+)", metadata):
            target = root / interpreter.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(interpreter, target)
        for library in re.findall(r"\(NEEDED\).*\[([^\]]+)\]", metadata):
            if library in copied:
                continue
            candidates = [Path(folder) / library for folder in ("/usr/lib", "/lib64", "/lib",
                          "/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu")]
            source = next((path for path in candidates if path.is_file()), None)
            if source is None:
                raise RuntimeError(f"Cannot find the guest library {library}")
            copied.add(library)
            (root / "usr/lib").mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, root / "usr/lib" / library)
            dependencies.append(source)


def initramfs(folder, args):
    root = folder / "initramfs"
    for directory in ("dev", "proc", "sys", "run", "state", "bin", "modules", "tmp"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    (root / "bin/sh").symlink_to("busybox")
    if args.vendor or args.cgroup:
        (root / "lib").symlink_to("usr/lib")
    loads = []
    included = set()
    for driver in ("virtio_pci", "virtio_blk", "virtio_net", "ext4"):
        output = subprocess.check_output(["modprobe", "--show-depends", "--set-version", args.release, driver],
                                         text=True)
        for line in output.splitlines():
            if not line.startswith("insmod "):
                continue
            source = Path(line.split()[1])
            name = source.name.removesuffix(".zst")
            if name in included:
                continue
            included.add(name)
            destination = root / "modules" / name
            if source.suffix == ".zst":
                with destination.open("wb") as output_file:
                    command("zstd", "-dc", str(source), stdout=output_file)
            else:
                shutil.copy2(source, destination)
            loads.append(f"/bin/insmod /modules/{name}")
    add_programs(root, [(args.agent, "device-agent"), (args.busybox, "bin/busybox"),
                        (shutil.which("mount"), "bin/mount"), (shutil.which("insmod"), "bin/insmod")])
    if args.vendor:
        shutil.copyfile(Path(__file__).with_name("guest_backend.sh"), root/"fixture-backend")
        (root/"fixture-backend").chmod(0o700)
    init = root / "init"
    # 隐式字符串拼接会把相邻字面量合并成一个参数，".join(loads)" 会绑到最后一个
    # 字面量上，导致 shebang 被拼到第一条 insmod 之后。必须显式拼接。
    script = ("#!/bin/sh\nset -eu\n"
              "export LD_LIBRARY_PATH=/usr/lib\n"
              "/bin/mount -n -t devtmpfs devtmpfs /dev\n"
              "/bin/mount -n -t proc proc /proc\n"
              "/bin/mount -n -t sysfs sysfs /sys\n")
    script += "\n".join(loads) + "\n"
    script += ("while [ ! -b /dev/vda ]; do /bin/busybox sleep 1; done\n"
               "/bin/mount -n -t ext4 -o rw,noatime /dev/vda /state\n"
               "/bin/busybox ip link set lo up\n"
               "/bin/busybox ip link set eth0 up\n"
               "/bin/busybox ip addr add 10.0.2.15/24 dev eth0\n"
               "cd /state\n"
               "exec /device-agent agent.json\n")
    if args.vendor:
        script=script.replace("cd /state", '/bin/busybox ln -s /proc/self/fd /dev/fd\nread -r mtu </state/fixture-mtu\n/bin/busybox ip link set lo mtu "$mtu"\ncd /state')
    if args.cgroup:
        add_programs(root, [(shutil.which("setsid"), "bin/setsid")])
        (root/"groups").mkdir()
        script=script.replace("cd /state", "/bin/mount -n -t cgroup2 none /groups\ncd /state")
    if args.matrix:
        script=script.replace("cd /state","echo off >/run/phase\ncd /state")
    init.write_text(script)
    init.chmod(0o755)
    archive = folder / "initramfs.cpio"
    listing = b"".join(os.fsencode(path.relative_to(root)) + b"\0" for path in sorted(root.rglob("*")))
    with archive.open("wb") as output_file:
        command("cpio", "--null", "-o", "-H", "newc", "--owner=0:0",
                cwd=root, input=listing, stdout=output_file, stderr=subprocess.DEVNULL)
    return archive


def seed(folder, openssl, vendor=False, cgroup=False):
    data = folder / "state"
    data.mkdir()
    token = secrets.token_hex(32)
    credential = data / "credential"
    credential.write_text(token)
    credential.chmod(0o600)
    command(openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", "device.key",
            "-out", "device.crt", cwd=data, stderr=subprocess.DEVNULL)
    config = {
        "network": {"mode": "single", "bind_address": "10.0.2.15"},
        "tls": {"certificate": "device.crt", "private_key": "device.key"},
        "authentication": {"credential_file": "credential"},
        "file_service": {"block_devices": ["/dev/vdb"]},
        "network_manager": {"enable_transactions": True, "resolver_path": "/state/resolver"},
    }
    if cgroup:
        config["process_manager"]={"cgroup_root":"/groups","profiles":[
            {"id":"daemon","executable":"/bin/setsid","arguments":["-f","/bin/busybox","sleep","120"]}]}
    if vendor:
        config["network"]["vendor_backend_script"]="/fixture-backend"
        (data/"fixture-mtu").write_text("65536\n")
    (data / "agent.json").write_text(json.dumps(config))
    (data / "resolver").write_text("nameserver 127.0.0.1\noptions rotate\n")
    disk = folder / "state.ext4"
    with disk.open("wb") as image:
        image.truncate(64 * 1024 * 1024)
    command("mkfs.ext4", "-Fq", "-d", str(data), str(disk))
    return disk, token, data / "device.crt"


def until(probe, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        result = probe()
        if result is not None:
            return result
        if time.monotonic() >= deadline:
            raise TimeoutError("Guest did not reach the expected state")
        time.sleep(.1)


def connect(address, context=None):
    try:
        if context is None:
            peer = socket.socket(socket.AF_UNIX)
            peer.settimeout(2)
            try:
                peer.connect(str(address))
                return peer
            except OSError:
                peer.close()
                raise
        return context.wrap_socket(socket.create_connection(("127.0.0.1", address), timeout=2),
                                   server_hostname="localhost")
    except (ConnectionRefusedError, ConnectionResetError, FileNotFoundError, TimeoutError, ssl.SSLEOFError):
        return None


def qmp(reader, peer, action, reset=False):
    peer.sendall(json.dumps({"execute": action, "id": action}).encode() + b"\n")
    replied, restarted = False, not reset
    while not replied or not restarted:
        message = json.loads(reader.readline())
        if message.get("event") == "RESET":
            restarted = True
        if message.get("id") == action:
            assert "return" in message, message
            replied = True


def verify(args, directory):
    archive = initramfs(directory, args)
    disk, token, certificate = seed(directory, args.openssl, args.vendor, args.cgroup)
    context = ssl.create_default_context(cafile=str(certificate))
    with socket.socket() as reserver:
        reserver.bind(("127.0.0.1", 0))
        port = reserver.getsockname()[1]
    qmp_socket = directory / "monitor.sock"
    console = directory / "console.log"
    scratch=directory/"scratch.raw"
    scratch.write_bytes(bytes(1048576))
    qemu = subprocess.Popen([
        args.qemu, "-nodefaults", "-display", "none", "-monitor", "none", "-m", "256", "-smp", "2",
        "-kernel", str(args.kernel), "-initrd", str(archive),
        "-append", "console=ttyS0 rdinit=/init panic=-1 net.ifnames=0 loglevel=5",
        "-drive", f"file={disk},if=virtio,format=raw,cache=none",
        "-drive", f"file={scratch},if=virtio,format=raw,cache=none",
        "-netdev", f"user,id=fixture,restrict=on,hostfwd=tcp:127.0.0.1:{port}-10.0.2.15:19000",
        "-device", "virtio-net-pci,netdev=fixture", "-serial", f"file:{console}",
        "-qmp", f"unix:{qmp_socket},server=on,wait=off",
    ])
    try:
        with until(lambda: connect(qmp_socket)) as management, management.makefile("rb") as reader:
            assert "QMP" in json.loads(reader.readline())
            qmp(reader, management, "qmp_capabilities")

            def login(peer):
                session, reply = transact(peer, 0, 1, "LOGIN", token=token, takeover=True)
                assert reply["status"] == "success", reply
                return session

            def txn_state(peer, session, expected):
                def probe():
                    _, reply = transact(peer, session, 4, "NETWORK_TXN_STATUS")
                    value = reply["data"]
                    return value if value["state"] == expected else None
                return until(probe, seconds=8)

            if args.cgroup:
                with until(lambda: connect(port,context),seconds=60) as peer:
                    session=login(peer)
                    def program(expected):
                        _,report=transact(peer,session,6,"PROCESS_LIST")
                        row,=report["data"]
                        if row["status"]==expected and row["pid"]<0:
                            return row
                    _,reply=transact(peer,session,6,"PROCESS_START",id="daemon")
                    assert reply["status"]=="success",reply
                    row=until(lambda: program("RUNNING"),seconds=8)
                    assert row["cgroup"]
                    _,reply=transact(peer,session,6,"PROCESS_STOP",id="daemon")
                    assert reply["status"]=="success",reply
                    assert not until(lambda: program("STOPPED"),seconds=10)["cgroup"]
                    print("cgroup v2 setsid daemon survived parent and stopped as a group",flush=True)
                return
            if args.vendor:
                def check_mtu(peer,session,wanted):
                    _,reply=transact(peer,session,4,"GET_NETWORK_DETAILS")
                    assert int(next(row["mtu"] for row in reply["data"]["interfaces"] if row["name"]=="lo"))==wanted
                    _,file=transact(peer,session,3,"READ_TEXT",path="/state/fixture-mtu")
                    assert int(file["data"]["text"])==wanted
                for confirmed in (False,True):
                    with until(lambda: connect(port,context),seconds=60) as peer:
                        session=login(peer)
                        check_mtu(peer,session,65536)
                        _,reply=transact(peer,session,4,"SET_MTU",iface="lo",mtu=1700)
                        assert reply["status"]=="success" and reply["data"]["persist"],reply
                        row=txn_state(peer,session,"AWAIT_CONFIRM")
                        check_mtu(peer,session,1700)
                        if confirmed:
                            _,reply=transact(peer,session,4,"NETWORK_TXN_CONFIRM",txn_id=row["id"])
                            assert reply["status"]=="success",reply
                        qmp(reader,management,"system_reset",reset=True)
                    with until(lambda: connect(port,context),seconds=60) as peer:
                        session=login(peer)
                        txn_state(peer,session,"COMMITTED" if confirmed else "ROLLED_BACK")
                        check_mtu(peer,session,1700 if confirmed else 65536)
                        print("Vendor MTU reset and readback passed, confirmed =",confirmed,flush=True)
                return

            def resolver(peer, session):
                _, reply = transact(peer, session, 3, "READ_TEXT", path="/state/resolver")
                return reply["data"]["text"]

            initial = "nameserver 127.0.0.1\noptions rotate\n"
            changed = "nameserver 192.0.2.53\noptions rotate\n"
            if args.matrix:
                for phase in ("snapshot","intent","applied","rollback_intent","rollback_started",
                              "rollback_done","committed"):
                    with until(lambda: connect(port,context), seconds=60) as peer:
                        session=login(peer)
                        assert resolver(peer,session)==initial
                        _,page=transact(peer,session,3,"READ_TEXT",path="/run/phase")
                        _,saved=transact(peer,session,3,"SAVE_TEXT",path="/run/phase",
                                         version=page["data"]["version"],text=phase)
                        assert saved["status"]=="success",saved
                        send_request(peer,session,4,"SET_DNS",iface="lo",servers=["192.0.2.53"],timeout_seconds=90)
                        if phase not in ("snapshot","intent","applied"):
                            from wire import read_frame
                            with peer.makefile("rb") as feed:
                                reply=json.loads(read_frame(feed)[1])
                                assert reply["status"]=="success",reply
                            row=txn_state(peer,session,"AWAIT_CONFIRM")
                            assert resolver(peer,session)==changed
                            action="NETWORK_TXN_CONFIRM" if phase=="committed" else "NETWORK_TXN_CANCEL"
                            send_request(peer,session,4,action,txn_id=row["id"])
                        until(lambda: re.search(rb"WAL-BARRIER "+phase.encode()+rb"\s",console.read_bytes()),seconds=12)
                        qmp(reader,management,"system_reset",reset=True)
                    with until(lambda: connect(port,context),seconds=60) as peer:
                        session=login(peer)
                        if phase=="snapshot":
                            _,row=transact(peer,session,4,"NETWORK_TXN_STATUS")
                            assert not row["data"].get("state"),row
                            _,files=transact(peer,session,3,"LIST_DIRECTORY",path="/state/.network-journal.json.d")
                            assert files["status"]=="success" and not files["data"]["entries"],files
                        else:
                            txn_state(peer,session,"COMMITTED" if phase=="committed" else "ROLLED_BACK")
                        assert resolver(peer,session)==(changed if phase=="committed" else initial)
                        print("QMP reset passed after",phase,flush=True)
                return
            for confirmed, expected in ((False, initial), (True, changed)):
                with until(lambda: connect(port, context), seconds=60) as peer:
                    session = login(peer)
                    assert resolver(peer, session) == initial
                    _,denied=transact(peer,session,3,"READ_HEX",path="/dev/vda",offset=0)
                    assert denied["code"]==0x300a,denied
                    _,page=transact(peer,session,3,"READ_HEX",path="/dev/vdb",offset=4096)
                    page=page["data"]
                    assert page["sector_size"]==512 and page["block_device"]
                    marker="a5"*4096
                    assert page["hex"]==(marker if confirmed else "00"*4096)
                    if not confirmed:
                        def save(at,data,danger):
                            return transact(peer,session,3,"SAVE_HEX",path="/dev/vdb",offset=at,
                                            version=page["version"],hex=data,danger_mode=danger)[1]
                        for at,data,danger in ((4096,marker,False),(4097,marker,True),(4096,"ff",True)):
                            assert save(at,data,danger)["code"]==0x3009
                        assert scratch.read_bytes()==bytes(1048576)
                        assert save(4096,marker,True)["data"]["hex"]==marker
                        assert save(4096,marker,True)["code"]==0x3003
                        assert scratch.read_bytes()==bytes(4096)+bytes.fromhex(marker)+bytes(1048576-8192)
                        print("Disposable virtio block alignment, opt-in, readback and stale page checks passed",flush=True)
                    _, reply = transact(peer, session, 4, "SET_DNS", iface="lo",
                                        servers=["192.0.2.53"], timeout_seconds=90)
                    assert reply["status"] == "success", reply
                    row = txn_state(peer, session, "AWAIT_CONFIRM")
                    assert resolver(peer, session) == changed
                    if confirmed:
                        _, reply = transact(peer, session, 4, "NETWORK_TXN_CONFIRM", txn_id=row["id"])
                        assert reply["status"] == "success", reply
                    qmp(reader, management, "system_reset", reset=True)
                with until(lambda: connect(port, context), seconds=60) as peer:
                    session = login(peer)
                    state = "COMMITTED" if confirmed else "ROLLED_BACK"
                    txn_state(peer, session, state)
                    assert resolver(peer, session) == expected
                    print(json.dumps({"guest_reset": True, "confirmed": confirmed, "state": state}), flush=True)
    except BaseException:
        if console.is_file():
            print(console.read_text(errors="replace")[-4000:], flush=True)
        raise
    finally:
        qemu.terminate()
        try:
            qemu.wait(timeout=5)
        except subprocess.TimeoutExpired:
            qemu.kill()
            qemu.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=lambda value: Path(value).resolve())
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--cgroup",action="store_true")
    mode.add_argument("--vendor",action="store_true")
    mode.add_argument("--matrix",action="store_true",help="requires test build with -DSTUDIO_VM_BARRIERS")
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--release", default=os.uname().release)
    parser.add_argument("--busybox", default="/usr/lib/initcpio/busybox")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--work-directory", type=Path, help="Keep the private guest files and console log")
    options = parser.parse_args()
    if options.work_directory:
        directory = options.work_directory.resolve()
        directory.mkdir(mode=0o700)
        verify(options, directory)
    else:
        with tempfile.TemporaryDirectory(prefix="ers-power-loss-") as folder:
            verify(options, Path(folder))
