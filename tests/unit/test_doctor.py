from collections.abc import Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

from variant_hunter import cli
from variant_hunter.config import Config, SandboxConfig
from variant_hunter.doctor import (
    Check,
    check_docker,
    check_isolation,
    check_python,
    check_semgrep,
)

PINNED = Config(sandbox=SandboxConfig(docker_context="colima-vh"))


def missing(_: str) -> None:
    return None


def found(name: str) -> str:
    return f"/bin/{name}"


def test_python_version() -> None:
    assert check_python((3, 13)).ok
    assert not check_python((3, 15)).ok


def test_missing_tools_explain_the_fix() -> None:
    for check in (check_docker(PINNED, which=missing), check_semgrep(which=missing)):
        assert not check.ok
        assert check.fix.startswith("Run: ")


def test_docker_uses_the_pinned_context() -> None:
    seen: list[Sequence[str]] = []

    def run(args: Sequence[str]) -> tuple[int, str]:
        seen.append(args)
        return 0, "29.1"

    assert check_docker(PINNED, run, found).ok
    assert list(seen[0][:3]) == ["docker", "--context", "colima-vh"]


def test_docker_daemon_down() -> None:
    check = check_docker(PINNED, lambda _: (1, "cannot connect"), found)
    assert not check.ok
    assert "colima start" in check.fix


def test_unpinned_context_fails() -> None:
    assert not check_isolation(Config()).ok
    assert check_isolation(PINNED).ok


def test_doctor_exit_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    args = ["--config", str(Path("config.example.toml")), "doctor"]
    monkeypatch.setattr(cli, "run_checks", lambda _: [Check("X", True, "fine")])
    assert CliRunner().invoke(cli.app, args).exit_code == 0
    monkeypatch.setattr(cli, "run_checks", lambda _: [Check("X", False, "bad", "Run: fix it")])
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 1
    assert "Run: fix it" in result.output
