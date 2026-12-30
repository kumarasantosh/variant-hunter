"""Stage 4: decide which candidates meet the full definition of a vulnerability."""

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from variant_hunter.callers import Unit, context
from variant_hunter.db import change_state, transaction
from variant_hunter.llm import LLM, InvalidAnswer, load_prompt
from variant_hunter.models import Evidence, TriageResult
from variant_hunter.paths import UnsafePath, safe_join
from variant_hunter.states import TOOL, State

MAX_SECTION = 24_000
TRUSTED = {"local_user", "administrator"}
PARTS = ("attacker_input", "file_operation", "missing_check", "boundary_crossed")


@dataclass(frozen=True)
class Decision:
    verdict: str  # likely, unlikely or needs_human
    reason: str
    result: TriageResult | None


def _squash(text: str) -> str:
    return " ".join(text.split())


def evidence_problem(folder: Path, evidence: Evidence) -> str | None:
    """Check that the quoted text is really on the cited line."""
    try:
        path = safe_join(folder, evidence.file)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (UnsafePath, OSError):
        return f"{evidence.file} does not exist"
    if evidence.line > len(lines):
        return f"{evidence.file} has no line {evidence.line}"
    quote = _squash(evidence.quote)
    if not quote or quote not in _squash(lines[evidence.line - 1]):
        return f"{evidence.file}:{evidence.line} does not contain the quoted text"
    return None


def decide(folder: Path, result: TriageResult) -> Decision:
    """Apply the evidence gate. A failed check goes to a person and is never dropped."""
    given = {name: getattr(result, name) for name in PARTS}
    for name, evidence in given.items():
        if evidence and (problem := evidence_problem(folder, evidence)):
            return Decision("needs_human", f"The evidence for {name} is wrong: {problem}", result)
    if result.verdict != "likely":
        return Decision(result.verdict, result.reason, result)
    if missing := [name for name, evidence in given.items() if evidence is None]:
        return Decision("needs_human", f"No evidence for {', '.join(missing)}", result)
    if result.attacker in TRUSTED:
        reason = f"Marked likely, but the input comes from a trusted {result.attacker}"
        return Decision("needs_human", reason, result)
    if result.attacker == "unknown":
        return Decision("needs_human", "Marked likely, but nobody was named as attacker", result)
    return Decision("likely", result.reason, result)


def triage_one(llm: LLM, folder: Path, units: dict[str, Unit], finding: sqlite3.Row) -> Decision:
    where = f"{finding['package']} {finding['version']}\n{finding['file']}:{finding['line']}"
    try:
        sections = context(units, finding["file"], finding["line"])
    except LookupError as error:
        return Decision("needs_human", str(error), None)
    data = {"candidate": f"{where}\n{finding['sink']}"}
    data |= {name: text[:MAX_SECTION] for name, text in sections.items()}
    try:
        return decide(folder, llm.ask("triage", TriageResult, load_prompt("triage"), data))
    except InvalidAnswer as error:
        return Decision("needs_human", str(error), None)


def waiting(
    conn: sqlite3.Connection, limit: int, finding_id: int | None = None
) -> list[sqlite3.Row]:
    """Untriaged candidates in fingerprint order, which is a stable random sample.

    Bugs that OSV already lists come later: they are not new, so they are less urgent.
    A finding_id picks just that one, even to re-check a candidate on its own.
    """
    if finding_id is not None:
        query = (
            "SELECT f.*, p.name AS package, p.version FROM finding f JOIN package p"
            " ON p.id = f.package_id WHERE f.id = ? AND f.state = 'candidate'"
        )
        return list(conn.execute(query, (finding_id,)))
    query = (
        "SELECT f.*, p.name AS package, p.version FROM finding f JOIN package p"
        " ON p.id = f.package_id WHERE f.state = 'candidate' AND f.triage_json IS NULL"
        " ORDER BY f.known_id IS NOT NULL, f.fingerprint LIMIT ?"
    )
    return list(conn.execute(query, (limit,)))


def save(conn: sqlite3.Connection, finding_id: int, decision: Decision) -> None:
    result = decision.result.model_dump() if decision.result else None
    body = {"verdict": decision.verdict, "reason": decision.reason, "result": result}
    with transaction(conn):
        conn.execute(
            "UPDATE finding SET triage_json = ? WHERE id = ?", (json.dumps(body), finding_id)
        )
    moves = {"likely": State.LIKELY, "unlikely": State.REJECTED}
    if new := moves.get(decision.verdict):
        change_state(conn, finding_id, new, TOOL, f"triage: {decision.reason}")
