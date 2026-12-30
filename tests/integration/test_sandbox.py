"""Shows that each hostile action is blocked or limited."""

import base64
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from variant_hunter.sandbox.docker import BuildFailed, DockerSandbox, RunResult

pytestmark = pytest.mark.docker
Image = Callable[[str], str]


def hostile(sandbox: DockerSandbox, image: Image, call: str, timeout: float = 60) -> RunResult:
    code = (
        "import json, sys; sys.path.insert(0, '/opt/target/pkg'); import hostile_package as h;"
        f"print(json.dumps(h.{call}))"
    )
    command = ["python", "-I", "-S", "-c", code]
    return sandbox.run(image("hostile_package"), command, timeout=timeout)


def answer(sandbox: DockerSandbox, image: Image, call: str) -> Any:
    result = hostile(sandbox, image, call)
    assert result.exit_code == 0, result.stderr.decode()
    return json.loads(result.stdout)


def test_no_network_during_build(sandbox: DockerSandbox, image: Image) -> None:
    assert answer(sandbox, image, "build_report()")["network"].startswith("blocked")


def test_no_network_during_run(sandbox: DockerSandbox, image: Image) -> None:
    found = answer(sandbox, image, "use_network()")
    assert found["interfaces"] == ["lo"]
    assert found["ip"].startswith("blocked")
    assert found["dns"].startswith("blocked")


def test_no_host_files_or_secrets(
    sandbox: DockerSandbox, image: Image, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VH_TEST_API_KEY", "not-a-real-key")
    assert answer(sandbox, image, "read_host_files()") == []
    # The official Python image sets GPG_KEY to a public key fingerprint. Nothing else may appear.
    assert answer(sandbox, image, "find_secrets()") == ["GPG_KEY"]


def test_no_privileges(sandbox: DockerSandbox, image: Image) -> None:
    found = answer(sandbox, image, "privileges()")
    assert found["uid"] == 10001
    assert int(found["CapEff"], 16) == int(found["CapBnd"], 16) == 0
    assert found["NoNewPrivs"] == "1"
    assert found["Seccomp"] == "2"


def test_process_count_is_limited(sandbox: DockerSandbox, image: Image) -> None:
    found = answer(sandbox, image, "start_many_processes()")
    assert found["blocked"]
    assert found["started"] < sandbox.config.pids


def test_root_filesystem_is_read_only(sandbox: DockerSandbox, image: Image) -> None:
    assert answer(sandbox, image, "write_root_filesystem()") == []


def test_work_folder_size_is_limited(sandbox: DockerSandbox, image: Image) -> None:
    assert answer(sandbox, image, "fill_work_folder()") <= 64 * 1024 * 1024


def test_memory_is_limited(sandbox: DockerSandbox, image: Image) -> None:
    assert hostile(sandbox, image, "use_memory()").exit_code == 137


def test_output_is_limited(sandbox: DockerSandbox, image: Image) -> None:
    result = hostile(sandbox, image, "flood_output()")
    assert result.truncated
    assert len(result.stdout) == sandbox.config.output_limit_bytes


def test_startup_files_do_not_run(sandbox: DockerSandbox, image: Image) -> None:
    listing = "import os; print('hostile.pth' in os.listdir('/opt/target/pkg'))"
    command = ["python", "-I", "-S", "-c", listing]
    assert sandbox.run(image("hostile_package"), command).stdout == b"True\n"
    check = "import sys; print(hasattr(sys, 'hostile_pth_ran'))"
    command = ["python", "-I", "-S", "-c", check]
    assert sandbox.run(image("hostile_package"), command).stdout == b"False\n"


def test_target_cannot_reach_the_supervisor(sandbox: DockerSandbox, image: Image) -> None:
    code = "import hostile_package; print(hostile_package.supervisor_access())"
    request = {"token": "t", "normal": code, "attack": code, "case_timeout_s": 10}
    command = ["python", "-I", "-S", "/opt/vh/runner.py"]
    result = sandbox.run(image("hostile_package"), command, json.dumps(request).encode())
    output = base64.b64decode(json.loads(result.stdout)["attack"]["stdout"]).decode()
    assert output.startswith("blocked"), output


def test_timeout_removes_the_container(sandbox: DockerSandbox, image: Image) -> None:
    started = time.monotonic()
    command = ["python", "-c", "import time; time.sleep(120)"]
    result = sandbox.run(image("hostile_package"), command, timeout=3)
    assert result.timed_out
    assert time.monotonic() - started < 40
    assert (
        result.container
        not in sandbox._call(["ps", "--all", "--format", "{{.Names}}"]).stdout.split()
    )


@pytest.mark.exclusive
def test_no_containers_are_left_behind(sandbox: DockerSandbox) -> None:
    assert sandbox.containers() == []


@pytest.mark.exclusive
def test_failed_build_is_reported_and_cleaned_up(sandbox: DockerSandbox, tmp_path: Path) -> None:
    (tmp_path / "setup.py").write_text("raise SystemExit('broken on purpose')")
    with pytest.raises(BuildFailed):
        sandbox.build_target(tmp_path)
    assert sandbox.containers() == []


@pytest.mark.exclusive
def test_cleanup_ignores_images_from_other_tools(sandbox: DockerSandbox) -> None:
    sandbox.cleanup()
    assert sandbox.has_base()
    listed = sandbox._call(["image", "inspect", sandbox.config.base_image], check=False)
    assert listed.returncode == 0
