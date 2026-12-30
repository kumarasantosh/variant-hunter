"""Checks that the tools VariantHunter needs are present, with a fix for each problem."""

import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from variant_hunter.config import Config

Runner = Callable[[Sequence[str]], tuple[int, str]]
Which = Callable[[str], str | None]


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str
    fix: str = ""


def run_command(args: Sequence[str]) -> tuple[int, str]:
    try:
        done = subprocess.run(list(args), capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return 1, str(error)
    return done.returncode, (done.stdout.strip() or done.stderr.strip())


def _last_line(text: str) -> str:
    return text.splitlines()[-1] if text else ""


def check_python(version: tuple[int, int] = sys.version_info[:2]) -> Check:
    ok = version == (3, 13)
    return Check("Python", ok, f"{version[0]}.{version[1]}", "" if ok else "Run: uv sync")


def check_docker(config: Config, run: Runner = run_command, which: Which = shutil.which) -> Check:
    if which("docker") is None:
        return Check("Docker", False, "not installed", "Run: brew install docker colima")
    context = config.sandbox.docker_context
    prefix = ["docker", *(["--context", context] if context else [])]
    code, output = run([*prefix, "version", "--format", "{{.Server.Version}}"])
    if code != 0:
        fix = "Run: colima start --profile vh --mount none --activate=false"
        return Check("Docker", False, _last_line(output) or "daemon not reachable", fix)
    where = f"context {context}" if context else "active context"
    return Check("Docker", True, f"server {output}, {where}")


def check_isolation(config: Config) -> Check:
    if config.sandbox.docker_context:
        return Check("Sandbox VM", True, f"pinned to {config.sandbox.docker_context}")
    fix = "Set sandbox.docker_context in config.toml (see config.example.toml)"
    return Check("Sandbox VM", False, "no Docker context pinned", fix)


def check_semgrep(run: Runner = run_command, which: Which = shutil.which) -> Check:
    if which("semgrep") is None:
        return Check("Semgrep", False, "not installed", "Run: uv tool install semgrep")
    code, output = run(["semgrep", "--version"])
    fix = "" if code == 0 else "Run: uv tool install --reinstall semgrep"
    return Check("Semgrep", code == 0, _last_line(output), fix)


def run_checks(config: Config) -> list[Check]:
    return [check_python(), check_docker(config), check_isolation(config), check_semgrep()]
