"""Runs containers with fixed limits and always cleans up after itself."""

import contextlib
import io
import os
import subprocess
import tarfile
import threading
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from variant_hunter.config import SandboxConfig

LABEL = "io.variant-hunter.owner=variant-hunter"
KIND = "io.variant-hunter.kind"
USER = "10001:10001"
MAX_SOURCE_FILES = 20_000
MAX_SOURCE_BYTES = 200_000_000
SKIP_FOLDERS = {".git", ".hg", ".venv", "__pycache__", "node_modules"}


class SandboxError(Exception):
    """The sandbox itself failed, so nothing can be concluded about the target."""


class BuildFailed(SandboxError):
    """The target could not be installed."""


@dataclass(frozen=True)
class RunResult:
    container: str
    exit_code: int
    stdout: bytes
    stderr: bytes
    timed_out: bool
    truncated: bool


def pack_source(source: Path, wheels: Sequence[Path] = ()) -> bytes:
    """Pack regular files only: a link in untrusted source could point at host files."""
    buffer = io.BytesIO()
    count = total = 0
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for folder, names, files in os.walk(source, followlinks=False):
            names[:] = sorted(name for name in names if name not in SKIP_FOLDERS)
            for name in sorted(files):
                path = Path(folder) / name
                if path.is_symlink() or not path.is_file():
                    continue
                count += 1
                total += path.stat().st_size
                if count > MAX_SOURCE_FILES or total > MAX_SOURCE_BYTES:
                    raise SandboxError("Source is larger than the sandbox accepts")
                _add(archive, path, f"src/{path.relative_to(source).as_posix()}")
        for wheel in wheels:
            _add(archive, wheel, f"wheels/{wheel.name}")
    return buffer.getvalue()


def _add(archive: tarfile.TarFile, path: Path, name: str) -> None:
    data = path.read_bytes()
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), 0o644
    archive.addfile(info, io.BytesIO(data))


class DockerSandbox:
    def __init__(self, config: SandboxConfig) -> None:
        self.config = config
        context = config.docker_context
        self._docker = ["docker", *(["--context", context] if context else [])]

    # --- plumbing ---

    def _call(
        self, args: Sequence[str], timeout: float = 60, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        try:
            done = subprocess.run(
                [*self._docker, *args], capture_output=True, text=True, timeout=timeout, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SandboxError(f"docker {args[0]} failed: {error}") from error
        if check and done.returncode != 0:
            raise SandboxError(f"docker {args[0]} failed: {done.stderr.strip()[-2000:]}")
        return done

    def limits(self, read_only: bool, memory: str | None = None) -> list[str]:
        memory = memory or self.config.memory
        flags = [
            "--network=none",
            "--ipc=none",
            "--log-driver=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--pids-limit={self.config.pids}",
            f"--memory={memory}",
            f"--memory-swap={memory}",  # Equal to --memory, which means no swap.
            f"--cpus={self.config.cpus}",
            f"--user={USER}",
            "--ulimit=core=0",
        ]
        if read_only:
            flags += [
                "--read-only",
                f"--tmpfs=/work:rw,nosuid,nodev,size={self.config.work_size},mode=1777",
            ]
        return flags

    def _execute(
        self, flags: Sequence[str], image: str, command: Sequence[str], stdin: bytes, timeout: float
    ) -> RunResult:
        """Run a named container. The caller removes it."""
        name = f"vh-{uuid.uuid4().hex}"
        args = [*self._docker, "run", "--interactive", f"--name={name}", f"--label={LABEL}"]
        args += [f"--label={KIND}=run", *flags, image, *command]
        try:
            process = subprocess.Popen(
                args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
        except OSError as error:
            raise SandboxError(f"Could not start docker: {error}") from error
        assert process.stdin and process.stdout and process.stderr  # noqa: S101 - all are pipes
        limit = self.config.output_limit_bytes
        too_big = threading.Event()
        output: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}

        def feed(stream: IO[bytes]) -> None:
            with contextlib.suppress(OSError):
                stream.write(stdin)
            with contextlib.suppress(OSError):
                stream.close()

        def drain(stream: IO[bytes], into: bytearray) -> None:
            # Keep reading past the limit: Docker cannot stop a container whose output is stuck.
            while chunk := stream.read1(65536):  # type: ignore[attr-defined]
                room = limit - len(into)
                into += chunk[:room]
                if len(chunk) > room:
                    too_big.set()

        threads = [
            threading.Thread(target=feed, args=(process.stdin,), daemon=True),
            threading.Thread(target=drain, args=(process.stdout, output["stdout"]), daemon=True),
            threading.Thread(target=drain, args=(process.stderr, output["stderr"]), daemon=True),
        ]
        for thread in threads:
            thread.start()
        timed_out = False
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None and not too_big.wait(0.05):
                if time.monotonic() > deadline:
                    timed_out = True
                    break
            if process.poll() is None:
                # Killing the docker client alone would leave the container running.
                self._kill(name)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        except BaseException:
            process.kill()
            self.remove_container(name)
            raise
        for thread in threads:
            thread.join(timeout=10)
        return RunResult(
            container=name,
            exit_code=process.returncode,
            stdout=bytes(output["stdout"]),
            stderr=bytes(output["stderr"]),
            timed_out=timed_out,
            truncated=too_big.is_set(),
        )

    def _kill(self, name: str) -> None:
        self._call(["kill", name], check=False)

    # --- operations ---

    def build_base(self) -> None:
        """Build the trusted image. This uses the network but contains no target code."""
        folder = Path(__file__).parent
        labels = [f"--label={LABEL}", f"--label={KIND}=base"]
        self._call(["build", *labels, "-t", self.config.base_image, str(folder)], timeout=900)

    def has_base(self) -> bool:
        return self._call(["image", "inspect", self.config.base_image], check=False).returncode == 0

    def build_target(self, source: Path, wheels: Sequence[Path] = ()) -> str:
        """Install the target offline in a limited container and return the new image id."""
        archive = pack_source(source, wheels)
        # Installing needs a writable root and more memory; every other limit stays.
        result = self._execute(
            self.limits(read_only=False, memory="1g"),
            self.config.base_image,
            ["python", "-I", "/opt/vh/install.py"],
            archive,
            self.config.build_timeout_s,
        )
        try:
            if result.timed_out:
                raise BuildFailed("The build timed out")
            if result.truncated:
                raise BuildFailed("The build wrote too much output")
            if result.exit_code != 0:
                raise BuildFailed(result.stderr.decode(errors="replace")[-2000:])
            change = f"LABEL {KIND}=target"
            done = self._call(["commit", "--change", change, result.container], timeout=300)
            return done.stdout.strip()
        finally:
            self.remove_container(result.container)

    def run(
        self, image: str, command: Sequence[str], stdin: bytes = b"", timeout: float | None = None
    ) -> RunResult:
        """Run a command in a new container with every limit on, then remove the container."""
        limit = timeout or self.config.run_timeout_s
        result = self._execute(self.limits(read_only=True), image, command, stdin, limit)
        self.remove_container(result.container)
        return result

    def remove_container(self, name: str) -> None:
        self._call(["rm", "--force", "--volumes", name], check=False)

    def remove_image(self, image: str) -> None:
        """Remove an image only if this tool built it as a target."""
        query = ["image", "inspect", "--format", f'{{{{index .Config.Labels "{KIND}"}}}}', image]
        if self._call(query, check=False).stdout.strip() == "target":
            self._call(["image", "rm", "--force", image], check=False)

    def containers(self) -> list[str]:
        return self._call(["ps", "--all", "--quiet", f"--filter=label={LABEL}"]).stdout.split()

    def cleanup(self) -> tuple[int, int]:
        """Remove leftover containers and target images that carry this tool's label."""
        containers = self.containers()
        for name in containers:
            self.remove_container(name)
        filters = [f"--filter=label={LABEL}", f"--filter=label={KIND}=target"]
        images = set(self._call(["images", "--quiet", "--no-trunc", *filters]).stdout.split())
        for image in images:
            self.remove_image(image)
        return len(containers), len(images)
