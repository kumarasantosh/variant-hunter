"""Downloads dependency wheels on the host, without running any target code.

`pip download --only-binary=:all:` fetches built wheels only, so no setup.py or build backend
from a dependency runs here. The wheels are copied into the build container, where they are
installed with `--no-deps`. A dependency that has no wheel makes the package inconclusive.
"""

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from variant_hunter.corpus import canonical


class WheelError(Exception):
    """Dependencies could not be fetched as wheels. The message says why."""


@dataclass(frozen=True)
class Wheels:
    paths: list[Path]
    names: list[str]


def _wheel_package(filename: str) -> str:
    return canonical(filename.split("-", 1)[0])


def fetch(dest: Path, name: str, version: str, timeout: float = 600) -> Wheels:
    """Download the wheel closure for name==version, minus the package's own wheel."""
    dest.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable, "-m", "pip", "download",
        "--only-binary=:all:", "--no-cache-dir", "--disable-pip-version-check",
        f"{name}=={version}", "--dest", str(dest),
    ]  # fmt: skip
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise WheelError(f"pip download did not finish: {error}") from error
    if done.returncode != 0:
        tail = done.stderr.strip()[-600:]
        raise WheelError(f"No wheels for every dependency of {name}=={version}: {tail}")
    target = canonical(name)
    paths = [path for path in sorted(dest.glob("*.whl")) if _wheel_package(path.name) != target]
    return Wheels(paths, [path.name for path in paths])
