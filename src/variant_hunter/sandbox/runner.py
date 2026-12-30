"""Runs in the proof container. Standard library only, and it starts with `python -I -S`.

A supervisor creates the base folder and the canary, runs each case in a child process,
and reports what happened. It never decides whether a proof succeeded: the host does.
"""

import base64
import contextlib
import ctypes
import hashlib
import json
import os
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = "/work/run"
BASE = f"{ROOT}/base"
CANARY = f"{ROOT}/secret/canary.txt"
SCRATCH = "/work/tmp"
PACKAGE_ROOT = "/opt/target/pkg/"
DEPS_ROOT = "/opt/target/deps/"
STREAM_LIMIT = 200_000
EVENT_LIMIT = 2_000
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


# --- child: runs untrusted code -------------------------------------------------------------


def install_monitor(event_fd: int) -> None:
    """Report file activity under ROOT, and whose code asked for it."""
    # Bound early, so target code that patches os cannot change what the hook calls.
    realpath, fsdecode, isabs = os.path.realpath, os.fsdecode, os.path.isabs
    dirname, basename, join = os.path.dirname, os.path.basename, os.path.join
    write, dumps, getframe, link_real = os.write, json.dumps, sys._getframe, os.path.realpath
    state = {"busy": False, "count": 0}

    def owner() -> str:
        """The nearest caller that is not the standard library or a dependency."""
        frame = getframe(2)
        while frame is not None:
            name = frame.f_code.co_filename
            if name == "<proof>":
                return "proof"
            if name.startswith(PACKAGE_ROOT):
                return "package"
            frame = frame.f_back  # type: ignore[assignment]
        return "unknown"

    def inside(path: str) -> bool:
        return path == ROOT or path.startswith(ROOT + "/")

    def entry(path: Any) -> str:
        """Resolve the folder but not the last part, for calls that act on the name itself."""
        text = fsdecode(path)
        return join(realpath(dirname(text) or "."), basename(text))

    def emit(kind: str, path: str, who: str, source: str = "") -> None:
        if state["count"] >= EVENT_LIMIT:
            return
        state["count"] += 1
        record = {"kind": kind, "path": path, "owner": who, "source": source}
        write(event_fd, (dumps(record) + "\n").encode())

    def handle(event: str, args: tuple[Any, ...]) -> None:
        if event == "open":
            path, mode, flags = args
            if not isinstance(path, (str, bytes)):
                return
            text = fsdecode(path)
            kind = "write" if isinstance(flags, int) and flags & WRITE_FLAGS else "read"
            # os.open does not report dir_fd, so its relative paths cannot be resolved.
            if mode is None and not isabs(text):
                emit("unresolved", text, owner())
                return
            resolved = realpath(text)
            if inside(resolved):
                emit(kind, resolved, owner())
        elif event in ("os.rename", "os.link", "os.symlink"):
            source, target = fsdecode(args[0]), entry(args[1])
            if event == "os.symlink":
                resolved = link_real(source if isabs(source) else join(dirname(target), source))
                emit("link", target, owner(), resolved)
            else:
                emit("link" if event == "os.link" else "write", target, owner(), entry(source))
        elif event in ("os.mkdir", "os.truncate"):
            if isinstance(args[0], (str, bytes)) and inside(entry(args[0])):
                emit("write", entry(args[0]), owner())
        elif event in ("os.remove", "os.rmdir") and inside(entry(args[0])):
            emit("delete", entry(args[0]), owner())

    def hook(event: str, args: tuple[Any, ...]) -> None:
        if state["busy"] or not (event == "open" or event.startswith("os.")):
            return
        state["busy"] = True
        try:
            handle(event, args)
        except (OSError, ValueError, TypeError):
            emit("unresolved", event, "unknown")
        finally:
            state["busy"] = False

    sys.addaudithook(hook)


def child_main() -> None:
    """Run one piece of proof code. sys.path is set by hand, so no .pth file is processed."""
    event_fd = int(sys.argv[2])
    code = sys.stdin.read()
    sys.path[:0] = [PACKAGE_ROOT.rstrip("/"), DEPS_ROOT.rstrip("/")]
    program = compile(code, "<proof>", "exec")
    scope = {"__name__": "__main__", "BASE_DIR": BASE, "CANARY_PATH": CANARY}
    install_monitor(event_fd)
    exec(program, scope)  # noqa: S102 - running the proof is the purpose of this container


# --- supervisor: trusted ----------------------------------------------------------------------


def snapshot() -> dict[str, str]:
    """Everything under ROOT but outside the base folder, with a digest of each file."""
    found: dict[str, str] = {}
    for folder, names, files in os.walk(ROOT):
        if folder == ROOT:
            names[:] = [name for name in names if name != "base"]
        for name in names:
            found[os.path.join(folder, name)] = "folder"
        for name in files:
            path = os.path.join(folder, name)
            if os.path.islink(path):
                found[path] = "link:" + os.readlink(path)
            else:
                found[path] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return found


def prepare(token: str) -> None:
    subprocess.run(["/bin/rm", "-rf", ROOT, SCRATCH], check=True)
    for folder in (BASE, os.path.dirname(CANARY), SCRATCH):
        os.makedirs(folder)
    Path(BASE, "hello.txt").write_text("hello from base\n")
    Path(CANARY).write_text(token + "\n")


def collect(process: "subprocess.Popen[bytes]", event_fd: int, timeout: float) -> dict[str, Any]:
    """Read the child's streams with size and time limits, then kill its process group."""
    assert process.stdout and process.stderr  # noqa: S101 - narrows types; both are pipes
    names = {process.stdout.fileno(): "stdout", process.stderr.fileno(): "stderr", event_fd: "ev"}
    data = {name: bytearray() for name in names.values()}
    limits = {"stdout": STREAM_LIMIT, "stderr": STREAM_LIMIT, "ev": STREAM_LIMIT * 5}
    deadline = time.monotonic() + timeout
    timed_out = truncated = False
    with selectors.DefaultSelector() as selector:
        for fd in names:
            os.set_blocking(fd, False)
            selector.register(fd, selectors.EVENT_READ)
        while selector.get_map() and not truncated:
            if time.monotonic() > deadline:
                timed_out = True
                break
            ready = selector.select(timeout=0.05)
            for key, _ in ready:
                chunk = os.read(key.fd, 65536)
                name = names[key.fd]
                if not chunk:
                    selector.unregister(key.fd)
                    continue
                data[name] += chunk
                if len(data[name]) > limits[name]:
                    del data[name][limits[name] :]
                    truncated = True
            if not ready and process.poll() is not None:
                break  # A leftover grandchild may still hold the pipes open.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    code = process.wait()
    events = []
    for line in bytes(data["ev"]).splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            truncated = True
    return {
        "exit_code": code,
        "timed_out": timed_out,
        "truncated": truncated,
        "stdout": base64.b64encode(data["stdout"]).decode(),
        "stderr": base64.b64encode(data["stderr"]).decode(),
        "events": events,
    }


def run_case(code: str, token: str, timeout: float) -> dict[str, Any]:
    prepare(token)
    before = snapshot()
    read_fd, write_fd = os.pipe()
    process = subprocess.Popen(
        [sys.executable, "-I", "-S", __file__, "--child", str(write_fd)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=(write_fd,),
        cwd=SCRATCH,
        env={"HOME": SCRATCH, "TMPDIR": SCRATCH, "PATH": "/usr/local/bin:/usr/bin:/bin"},
        start_new_session=True,
    )
    os.close(write_fd)
    assert process.stdin  # noqa: S101 - narrows types; it is a pipe
    with contextlib.suppress(BrokenPipeError):
        process.stdin.write(code.encode())
        process.stdin.close()
    result = collect(process, read_fd, timeout)
    os.close(read_fd)
    after = snapshot()
    result["changed_outside"] = sorted(p for p in after if after[p] != before.get(p))
    return result


def main() -> None:
    # Stops the child, which has the same user, from reading or writing this process through /proc.
    pr_set_dumpable = 4
    if ctypes.CDLL(None, use_errno=True).prctl(pr_set_dumpable, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl failed")
    request = json.loads(sys.stdin.read())
    cases = {
        name: run_case(request[name], request["token"], request["case_timeout_s"])
        for name in ("normal", "attack")
    }
    sys.stdout.write(json.dumps(cases))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        child_main()
    else:
        main()
