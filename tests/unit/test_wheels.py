import subprocess
from pathlib import Path

import pytest

from variant_hunter.wheels import WheelError, fetch


def test_fetch_drops_the_packages_own_wheel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = tmp_path / "w"

    def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
        for name in ("My_Pkg-1.0-py3-none-any.whl", "dep_a-2.0-py3-none-any.whl"):
            (dest / name).write_bytes(b"x")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = fetch(dest, "my-pkg", "1.0")
    assert result.names == ["dep_a-2.0-py3-none-any.whl"]


def test_fetch_raises_when_a_wheel_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(command, **kwargs):  # type: ignore[no-untyped-def]
        return subprocess.CompletedProcess(command, 1, "", "no matching distribution")

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(WheelError, match="no matching distribution"):
        fetch(tmp_path / "w", "p", "1")


def test_fetch_reports_a_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(command, **kwargs):  # type: ignore[no-untyped-def]
        raise subprocess.TimeoutExpired(command, 1)

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(WheelError, match="did not finish"):
        fetch(tmp_path / "w", "p", "1")
