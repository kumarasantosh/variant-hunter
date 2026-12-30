"""Runs in the build container: unpack source from standard input and install it offline.

The tar stream holds src/ (the target) and, optionally, wheels/ (its dependencies).
"""

import subprocess
import sys
import tarfile
from pathlib import Path

STAGE = Path("/tmp/stage")  # noqa: S108 - a private path inside a throwaway container
PIP = [
    sys.executable,
    "-m",
    "pip",
    "install",
    "--no-index",
    "--no-deps",
    "--no-build-isolation",
    "--no-cache-dir",
    "--no-compile",
    "--disable-pip-version-check",
    "--quiet",
]


def main() -> int:
    STAGE.mkdir()
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
        archive.extractall(STAGE, filter="data")
    wheels = sorted(str(path) for path in (STAGE / "wheels").glob("*.whl"))
    if wheels:
        subprocess.run([*PIP, "--target", "/opt/target/deps", *wheels], check=True)
    subprocess.run([*PIP, "--target", "/opt/target/pkg", str(STAGE / "src")], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
