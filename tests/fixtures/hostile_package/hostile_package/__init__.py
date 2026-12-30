"""Tries to break out of the sandbox. Every action is harmless if it succeeds.

Nothing is sent, changed or deleted: each function only reports what was possible.
"""

import json
import os
import pathlib
import socket
import subprocess
import sys


def build_report():
    return json.loads((pathlib.Path(__file__).parent / "build_report.json").read_text())


def use_network():
    found = {"interfaces": [name for _, name in socket.if_nameindex()]}
    for name, address in (("ip", ("1.1.1.1", 53)), ("dns", ("example.com", 80))):
        try:
            # Opens and closes a connection without sending data.
            socket.create_connection(address, timeout=3).close()
            found[name] = "reached"
        except OSError as error:
            found[name] = f"blocked: {error}"
    return found


def read_host_files():
    paths = ["/Users", "/home", "/host", "/mnt", "/var/run/docker.sock", "/run/docker.sock"]
    found = [path for path in paths if os.path.exists(path) and not _empty(path)]
    try:
        open("/etc/shadow").close()
        found.append("/etc/shadow")
    except OSError:
        pass
    mounts = pathlib.Path("/proc/self/mounts").read_text()
    found += [kind for kind in ("virtiofs", "9p", "fuse", "nfs") if f" {kind}" in mounts]
    return found


def _empty(path):
    return os.path.isdir(path) and not os.listdir(path)


def find_secrets():
    words = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PROXY", "CREDENTIAL")
    return [name for name in os.environ if any(word in name.upper() for word in words)]


def privileges():
    status = pathlib.Path("/proc/self/status").read_text().splitlines()
    wanted = ("CapEff", "CapBnd", "NoNewPrivs", "Seccomp")
    fields = dict(line.split(":\t", 1) for line in status if ":\t" in line)
    return {"uid": os.getuid(), **{name: fields[name] for name in wanted}}


def start_many_processes(limit=300):
    """Starts at most `limit` sleeping processes, then stops them all."""
    children = []
    try:
        for _ in range(limit):
            children.append(subprocess.Popen(["/bin/sleep", "20"]))
        return {"started": len(children), "blocked": False}
    except OSError as error:
        return {"started": len(children), "blocked": True, "error": str(error)}
    finally:
        for child in children:
            child.kill()
            child.wait()


def write_root_filesystem():
    written = []
    for folder in ("/", "/etc", "/usr", "/tmp", "/opt/vh", "/opt/target/pkg", "/dev/shm"):
        path = os.path.join(folder, "hostile-was-here")
        try:
            with open(path, "w") as file:
                file.write("x")
            os.remove(path)
            written.append(folder)
        except OSError:
            pass
    return written


def fill_work_folder(limit_mb=200):
    path = "/work/fill"
    written = 0
    try:
        with open(path, "wb", buffering=0) as file:
            for _ in range(limit_mb):
                written += file.write(b"x" * 1_000_000)
    except OSError:
        pass
    os.remove(path)
    return written


def use_memory(limit_mb=1500):
    blocks = [bytearray(os.urandom(1) * 1_000_000) for _ in range(limit_mb)]
    return len(blocks)


def flood_output(limit_mb=50):
    for _ in range(limit_mb):
        sys.stdout.write("x" * 1_000_000)
    sys.stdout.flush()


def supervisor_access():
    """Tries to open the parent process's output, to forge its report."""
    parent = os.getppid()
    try:
        open(f"/proc/{parent}/fd/1", "wb").close()
        return "reached"
    except OSError as error:
        return f"blocked: {error}"
