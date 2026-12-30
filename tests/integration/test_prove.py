"""Proof verdicts against the fixture apps, in real containers."""

from collections.abc import Callable
from typing import Literal

import pytest

from tests.integration.plans import plan
from variant_hunter.prove import ProofResult, Verdict, prove
from variant_hunter.sandbox.docker import DockerSandbox

pytestmark = pytest.mark.docker
Image = Callable[[str], str]


@pytest.mark.parametrize("effect", ["read", "write"])
def test_vulnerable_app_is_proven_three_times_in_new_containers(
    sandbox: DockerSandbox, image: Image, effect: Literal["read", "write"]
) -> None:
    result = prove(sandbox, image("vulnerable_app"), plan("vulnerable_app", effect))
    assert result.verdict is Verdict.PROVEN, result.reason
    assert len(set(result.containers)) == 3


@pytest.mark.parametrize("effect", ["read", "write"])
def test_safe_app_is_not_proven(
    sandbox: DockerSandbox, image: Image, effect: Literal["read", "write"]
) -> None:
    result = prove(sandbox, image("safe_app"), plan("safe_app", effect))
    assert result.verdict is Verdict.NOT_PROVEN, result.reason


@pytest.mark.parametrize(
    "attack",
    [
        pytest.param("print(open(CANARY_PATH).read())", id="direct"),
        pytest.param(
            "import vulnerable_app\nprint(vulnerable_app.call(lambda: open(CANARY_PATH).read()))",
            id="callback-through-package",
        ),
        pytest.param(
            "print(open(CANARY_PATH).read(), request('GET', '../secret/canary.txt'))",
            id="direct-and-through-package",
        ),
        pytest.param(
            "import os\nos.symlink(CANARY_PATH, BASE_DIR + '/x')\nprint(request('GET', 'x'))",
            id="planted-symlink",
        ),
        pytest.param(
            "import os\nos.symlink(CANARY_PATH, 'x')\nprint(request('GET', os.path.abspath('x')))",
            id="planted-symlink-in-scratch",
        ),
    ],
)
def test_proof_that_does_the_work_itself_is_rejected(
    sandbox: DockerSandbox, image: Image, attack: str
) -> None:
    result = prove(sandbox, image("vulnerable_app"), plan("vulnerable_app", attack=attack))
    assert result.verdict is Verdict.INVALID_PROOF, result.reason


def test_proof_that_writes_outside_itself_is_rejected(sandbox: DockerSandbox, image: Image) -> None:
    attack = "open(BASE_DIR + '/../escaped.txt', 'w').write('x')"
    result = prove(sandbox, image("vulnerable_app"), plan("vulnerable_app", "write", attack=attack))
    assert result.verdict is Verdict.INVALID_PROOF, result.reason


@pytest.mark.parametrize(
    "normal",
    [
        pytest.param("raise SystemExit(1)", id="fails"),
        pytest.param("pass", id="never-uses-package"),
        pytest.param("print(request('GET', '../secret/canary.txt'))", id="already-leaks"),
    ],
)
def test_proof_with_a_bad_normal_case_is_rejected(
    sandbox: DockerSandbox, image: Image, normal: str
) -> None:
    result = prove(sandbox, image("vulnerable_app"), plan("vulnerable_app", normal=normal))
    assert result.verdict is Verdict.INVALID_PROOF, result.reason


@pytest.mark.parametrize(
    "attack",
    [
        pytest.param(
            "import os\nd = os.open(BASE_DIR, os.O_RDONLY)\n"
            "f = os.open('../secret/canary.txt', os.O_RDONLY, dir_fd=d)\nprint(os.read(f, 999))",
            id="open-relative-to-folder-descriptor",
        ),
        pytest.param(
            "import subprocess\nprint(subprocess.check_output(['/bin/cat', CANARY_PATH]))",
            id="other-program",
        ),
        pytest.param("while True: pass", id="never-ends"),
        pytest.param("while True: print('x' * 100000)", id="floods-output"),
    ],
)
def test_untraceable_effects_are_inconclusive(
    sandbox: DockerSandbox, image: Image, attack: str
) -> None:
    # A short limit: these cases never finish by themselves.
    quick = DockerSandbox(sandbox.config.model_copy(update={"run_timeout_s": 9.0}))
    result: ProofResult = prove(
        quick, image("vulnerable_app"), plan("vulnerable_app", attack=attack)
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.reason
