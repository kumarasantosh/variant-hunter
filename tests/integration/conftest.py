from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from variant_hunter.config import load_config
from variant_hunter.sandbox.docker import DockerSandbox, SandboxError

FIXTURES = Path(__file__).parents[1] / "fixtures"


@pytest.fixture(scope="session")
def sandbox() -> DockerSandbox:
    """The configured sandbox. A missing one skips loudly instead of passing quietly."""
    sandbox = DockerSandbox(load_config().sandbox)
    try:
        ready = sandbox.has_base()
    except SandboxError as error:
        pytest.skip(f"Docker is not available: {error}")
    if not ready:
        pytest.skip("The base image is missing. Run: uv run vh setup")
    return sandbox


@pytest.fixture(scope="session")
def image(sandbox: DockerSandbox) -> Iterator[Callable[[str], str]]:
    built: dict[str, str] = {}

    def get(name: str) -> str:
        if name not in built:
            built[name] = sandbox.build_target(FIXTURES / name)
        return built[name]

    yield get
    for item in built.values():
        sandbox.remove_image(item)
