"""Stage 5: build a proof plan for a candidate and judge it in the sandbox."""

import sqlite3
from pathlib import Path

from variant_hunter.callers import Unit, context
from variant_hunter.db import change_state, now, transaction
from variant_hunter.llm import LLM, load_prompt
from variant_hunter.models import ProofPlan
from variant_hunter.prove import ProofResult, Verdict
from variant_hunter.states import TOOL, State

MAX_SECTION = 24_000

_NEXT = {
    Verdict.PROVEN: State.PROVEN,
    Verdict.INCONCLUSIVE: State.INCONCLUSIVE,
}


def make_plan(llm: LLM, units: dict[str, Unit], finding: sqlite3.Row) -> ProofPlan:
    """Ask the model for a proof plan, using the same context triage saw."""
    where = f"{finding['package']} {finding['version']}\n{finding['file']}:{finding['line']}"
    sections = {"candidate": f"{where}\n{finding['sink']}"}
    if finding["triage_json"]:
        sections["triage"] = finding["triage_json"]
    sections |= {
        name: text[:MAX_SECTION]
        for name, text in context(units, finding["file"], finding["line"]).items()
    }
    return llm.ask("prove", ProofPlan, load_prompt("prove"), sections)


def record(conn: sqlite3.Connection, finding: sqlite3.Row, result: ProofResult) -> None:
    """Save the attempt and, when the verdict allows it, move the finding."""
    with transaction(conn):
        conn.execute(
            "INSERT INTO attempt (finding_id, kind, result, reason, artifact_path, created_at)"
            " VALUES (?, 'proof', ?, ?, ?, ?)",
            (finding["id"], result.verdict, result.reason, ",".join(result.containers), now()),
        )
    new = _NEXT.get(result.verdict)
    current = State(finding["state"])
    if new and new in {State.PROVEN, State.INCONCLUSIVE}:
        if new is State.INCONCLUSIVE and current is not State.LIKELY:
            return  # Only a likely finding can become inconclusive.
        change_state(conn, finding["id"], new, TOOL, f"prove: {result.reason}")


def to_prove(conn: sqlite3.Connection, finding_id: int | None) -> list[sqlite3.Row]:
    """Findings ready for a proof: one by id, or every likely and inconclusive one."""
    base = (
        "SELECT f.*, p.name AS package, p.version FROM finding f"
        " JOIN package p ON p.id = f.package_id"
    )
    if finding_id is not None:
        rows = list(conn.execute(f"{base} WHERE f.id = ?", (finding_id,)))
        if not rows:
            raise LookupError(f"No finding with id {finding_id}")
        state = State(rows[0]["state"])
        if state not in (State.LIKELY, State.INCONCLUSIVE):
            raise PermissionError(f"Finding {finding_id} is {state}, not likely or inconclusive")
        return rows
    order = "ORDER BY f.state = 'inconclusive', f.id"
    return list(conn.execute(f"{base} WHERE f.state IN ('likely', 'inconclusive') {order}"))


def corpus_folder(data_dir: Path, name: str, version: str) -> Path:
    from variant_hunter.corpus import package_folder

    return package_folder(data_dir / "corpus", name, version)
