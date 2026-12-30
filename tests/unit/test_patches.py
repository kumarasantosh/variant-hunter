from pathlib import Path

import pytest

from variant_hunter import patches
from variant_hunter.db import connect
from variant_hunter.models import AttackCase, PatchPlan, ProofPlan
from variant_hunter.prove import Judgement, Verdict

PROOF = ProofPlan(
    effect="read",
    entry_point="pkg.read",
    normal_code="print('ok')\n",
    attack_code="print('dotdot attack')\n",
)
PLAN = PatchPlan(
    file="src/pkg/thing.py",
    new_content="SAFE = True\n",
    explanation="Confine the path to the base folder with realpath and commonpath.",
    extra_attacks=[
        AttackCase(technique="absolute", attack_code="print('abs')\n"),
        AttackCase(technique="symlink", attack_code="print('link')\n"),
    ],
)


def _make_source(tmp_path: Path) -> Path:
    src = tmp_path / "src-pkg"
    (src / "src" / "pkg").mkdir(parents=True)
    (src / "src" / "pkg" / "thing.py").write_text("UNSAFE = True\n")
    return src


def test_apply_replaces_one_file_and_returns_a_diff(tmp_path: Path) -> None:
    src = _make_source(tmp_path)
    diff = patches.apply(src, PLAN, tmp_path / "out")
    assert (tmp_path / "out" / "src" / "pkg" / "thing.py").read_text() == "SAFE = True\n"
    assert "-UNSAFE = True" in diff and "+SAFE = True" in diff


def test_apply_rejects_a_file_outside_the_package(tmp_path: Path) -> None:
    src = _make_source(tmp_path)
    escaping = PLAN.model_copy(update={"file": "../escape.py"})
    with pytest.raises(patches.PatchError, match="outside the package"):
        patches.apply(src, escaping, tmp_path / "out")


def test_apply_rejects_a_missing_file(tmp_path: Path) -> None:
    src = _make_source(tmp_path)
    missing = PLAN.model_copy(update={"file": "src/pkg/nope.py"})
    with pytest.raises(patches.PatchError, match="does not exist"):
        patches.apply(src, missing, tmp_path / "out")


def test_tests_state_detects_a_test_dir(tmp_path: Path) -> None:
    src = _make_source(tmp_path)
    assert "none shipped" in patches._tests_state(src)
    (src / "tests").mkdir()
    assert "unavailable" in patches._tests_state(src)


class _FakeSandbox:
    def __init__(self, verdicts: dict[tuple[str, str], Verdict]) -> None:
        self.verdicts = verdicts


def _fake_run(verdicts: dict[tuple[str, str], Verdict]):  # type: ignore[no-untyped-def]
    def run(sandbox, image, plan):  # type: ignore[no-untyped-def]
        verdict = verdicts[(image, plan.attack_code)]
        return Judgement(verdict, f"{verdict} for {plan.attack_code.strip()}"), "c1"

    return run


def _verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verdicts) -> patches.PatchResult:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(patches, "run_case", _fake_run(verdicts))
    return patches.verify(
        _FakeSandbox({}),  # type: ignore[arg-type]
        "vuln",
        "patched",
        PROOF,
        PLAN,
        _make_source(tmp_path),
    )


def test_verify_accepts_a_fix_that_stops_every_real_attack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verdicts = {
        ("vuln", PROOF.attack_code): Verdict.PROVEN,
        ("patched", PROOF.attack_code): Verdict.NOT_PROVEN,
        ("vuln", "print('abs')\n"): Verdict.PROVEN,
        ("patched", "print('abs')\n"): Verdict.NOT_PROVEN,
        ("vuln", "print('link')\n"): Verdict.NOT_PROVEN,  # not a real vector here
        ("patched", "print('link')\n"): Verdict.NOT_PROVEN,
    }
    result = _verify(tmp_path, monkeypatch, verdicts)
    assert result.ok and "stops 2 real attacks" in result.reason


def test_verify_fails_when_an_attack_still_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verdicts = {
        ("vuln", PROOF.attack_code): Verdict.PROVEN,
        ("patched", PROOF.attack_code): Verdict.NOT_PROVEN,
        ("vuln", "print('abs')\n"): Verdict.PROVEN,
        ("patched", "print('abs')\n"): Verdict.PROVEN,  # still works
        ("vuln", "print('link')\n"): Verdict.PROVEN,
        ("patched", "print('link')\n"): Verdict.NOT_PROVEN,
    }
    result = _verify(tmp_path, monkeypatch, verdicts)
    assert not result.ok and "absolute" in result.reason


def test_verify_fails_when_the_patch_breaks_normal_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verdicts = {
        ("vuln", PROOF.attack_code): Verdict.PROVEN,
        ("patched", PROOF.attack_code): Verdict.INVALID_PROOF,  # normal case broke
        ("vuln", "print('abs')\n"): Verdict.PROVEN,
        ("patched", "print('abs')\n"): Verdict.NOT_PROVEN,
        ("vuln", "print('link')\n"): Verdict.PROVEN,
        ("patched", "print('link')\n"): Verdict.NOT_PROVEN,
    }
    result = _verify(tmp_path, monkeypatch, verdicts)
    assert not result.ok and "broke normal use" in result.reason


def test_record_moves_the_finding(tmp_path: Path) -> None:
    conn = connect(tmp_path / "vh.db")
    conn.execute(
        "INSERT INTO advisory (id, package, published_at, split) VALUES ('G','p','2026','dev')"
    )
    conn.execute(
        "INSERT INTO rule (id, advisory_id, pattern_json, rule_yaml, status, attempts)"
        " VALUES ('r','G','{}','','accepted',1)"
    )
    conn.execute("INSERT INTO package (name, version, sha256) VALUES ('p','1','x')")
    conn.execute(
        "INSERT INTO finding (fingerprint, rule_id, package_id, file, line, function, sink, state)"
        " VALUES ('fp','r',1,'f.py',1,'fn','open(...)','proven')"
    )
    row = conn.execute("SELECT * FROM finding WHERE id=1").fetchone()
    good = patches.PatchResult(True, "stops 1 real attacks", "", "none", [])
    patches.record(conn, row, good, tmp_path / "1.diff")
    assert conn.execute("SELECT state FROM finding WHERE id=1").fetchone()[0] == "patched"
    assert conn.execute("SELECT result FROM attempt WHERE finding_id=1").fetchone()[0] == "patched"
    conn.execute("UPDATE finding SET state='candidate' WHERE id=1")
    with pytest.raises(PermissionError):
        patches.to_patch(conn, 1)


def test_to_patch_rejects_unknown_finding(tmp_path: Path) -> None:
    conn = connect(tmp_path / "vh.db")
    with pytest.raises(LookupError):
        patches.to_patch(conn, 99)
