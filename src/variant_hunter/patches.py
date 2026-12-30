"""Stage 6: generate a one-file fix, then verify it in the sandbox against extra attacks.

The fix is accepted only when, on the patched build, the normal case still works and every
attack that was real on the vulnerable build is blocked. The reviewer gets a unified diff.
"""

import difflib
import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from variant_hunter.callers import Unit, context
from variant_hunter.db import change_state, now, transaction
from variant_hunter.llm import LLM, load_prompt
from variant_hunter.models import PatchPlan, ProofPlan
from variant_hunter.prove import Verdict, run_case
from variant_hunter.sandbox.docker import DockerSandbox
from variant_hunter.states import TOOL, State

MAX_SECTION = 24_000


class PatchError(Exception):
    """The patch could not be applied. The message says why."""


@dataclass(frozen=True)
class AttackOutcome:
    technique: str
    vulnerable: str  # verdict on the vulnerable build
    patched: str  # verdict on the patched build
    relevant: bool  # was it a real attack on the vulnerable build?
    blocked: bool  # is it stopped on the patched build?


@dataclass(frozen=True)
class PatchResult:
    ok: bool
    reason: str
    diff: str
    tests: str
    outcomes: list[AttackOutcome]


def make_plan(
    llm: LLM, units: dict[str, Unit], finding: sqlite3.Row, proof: ProofPlan
) -> PatchPlan:
    """Ask the model for a whole-file fix and the extra attacks it must stop."""
    where = f"{finding['package']} {finding['version']}\n{finding['file']}:{finding['line']}"
    sections = {"candidate": f"{where}\n{finding['sink']}"}
    if finding["triage_json"]:
        sections["triage"] = finding["triage_json"]
    sections["proof"] = (
        f"effect: {proof.effect}\nentry_point: {proof.entry_point}\n\n"
        f"normal_code:\n{proof.normal_code}\n\nattack_code:\n{proof.attack_code}"
    )
    sections |= {
        name: text[:MAX_SECTION]
        for name, text in context(units, finding["file"], finding["line"]).items()
    }
    return llm.ask("patch", PatchPlan, load_prompt("patch"), sections)


def apply(source: Path, plan: PatchPlan, dest: Path) -> str:
    """Copy the source, replace one file with the new text, and return a reviewer diff."""
    target = (source / plan.file).resolve()
    root = source.resolve()
    if root != target and root not in target.parents:
        raise PatchError(f"The patch file {plan.file!r} is outside the package")
    if not target.is_file():
        raise PatchError(f"The patch file {plan.file!r} does not exist in the package")
    old = target.read_text(encoding="utf-8", errors="replace")
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)
    (dest / plan.file).write_text(plan.new_content, encoding="utf-8")
    diff = difflib.unified_diff(
        old.splitlines(keepends=True),
        plan.new_content.splitlines(keepends=True),
        fromfile=f"a/{plan.file}",
        tofile=f"b/{plan.file}",
    )
    return "".join(diff)


def _tests_state(source: Path) -> str:
    """Whether the package ships tests. Running them needs a runner the sandbox does not have."""
    has_tests = any(p.name in ("tests", "test") and p.is_dir() for p in source.rglob("*")) or any(
        source.rglob("test_*.py")
    )
    if not has_tests:
        return "none shipped in the source archive"
    return "unavailable: no test runner or test dependencies in the sandbox image"


def _variants(proof: ProofPlan, plan: PatchPlan) -> list[tuple[str, ProofPlan]]:
    """The original attack plus each extra attack, as proof plans sharing the normal case."""
    cases: list[tuple[str, ProofPlan]] = [("original", proof)]
    for attack in plan.extra_attacks:
        variant = proof.model_copy(update={"attack_code": attack.attack_code})
        cases.append((attack.technique, variant))
    return cases


def verify(
    sandbox: DockerSandbox,
    vuln_image: str,
    patched_image: str,
    proof: ProofPlan,
    plan: PatchPlan,
    source: Path,
) -> PatchResult:
    """Run each attack on both builds; accept the fix only if use works and real attacks stop."""
    outcomes: list[AttackOutcome] = []
    broke_use: str | None = None
    for technique, variant in _variants(proof, plan):
        vuln, _ = run_case(sandbox, vuln_image, variant)
        patched, _ = run_case(sandbox, patched_image, variant)
        # The original attack does not tamper, so an invalid result there means the patch broke
        # the normal case. A variant may be invalid for its own reasons (a symlink it creates),
        # which is not evidence about normal use.
        if technique == "original" and patched.verdict is Verdict.INVALID_PROOF:
            broke_use = patched.reason
        relevant = vuln.verdict is Verdict.PROVEN
        blocked = patched.verdict is not Verdict.PROVEN
        outcomes.append(AttackOutcome(technique, vuln.verdict, patched.verdict, relevant, blocked))

    original = next(o for o in outcomes if o.technique == "original")
    real = [o for o in outcomes if o.relevant]
    unblocked = [o for o in real if not o.blocked]
    if broke_use:
        ok, reason = False, f"The patch broke normal use: {broke_use}"
    elif not original.relevant:
        ok, reason = False, "The original attack no longer reproduces, so the fix is unverifiable"
    elif unblocked:
        names = ", ".join(o.technique for o in unblocked)
        ok, reason = False, f"The patch did not stop every attack: {names} still succeed"
    else:
        ok = True
        reason = f"The fix keeps normal use and stops {len(real)} real attacks"
    return PatchResult(ok, reason, "", _tests_state(source), outcomes)


def record(
    conn: sqlite3.Connection, finding: sqlite3.Row, result: PatchResult, diff_path: Path
) -> None:
    """Save the attempt and move the finding to patched or patch_failed."""
    verdict = "patched" if result.ok else "patch_failed"
    with transaction(conn):
        conn.execute(
            "INSERT INTO attempt (finding_id, kind, result, reason, artifact_path, created_at)"
            " VALUES (?, 'patch', ?, ?, ?, ?)",
            (finding["id"], verdict, result.reason, str(diff_path), now()),
        )
    new = State.PATCHED if result.ok else State.PATCH_FAILED
    if State(finding["state"]) != new:
        change_state(conn, finding["id"], new, TOOL, f"patch: {result.reason}")


def to_patch(conn: sqlite3.Connection, finding_id: int) -> sqlite3.Row:
    """One proven (or patch_failed) finding, ready for a patch attempt."""
    row: sqlite3.Row | None = conn.execute(
        "SELECT f.*, p.name AS package, p.version FROM finding f"
        " JOIN package p ON p.id = f.package_id WHERE f.id = ?",
        (finding_id,),
    ).fetchone()
    if row is None:
        raise LookupError(f"No finding with id {finding_id}")
    state = State(row["state"])
    if state not in (State.PROVEN, State.PATCH_FAILED):
        raise PermissionError(f"Finding {finding_id} is {state}, not proven")
    return row
