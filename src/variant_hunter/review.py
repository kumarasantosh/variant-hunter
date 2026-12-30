"""Stage 8: a ranked queue for a person, the evidence dossier, and the human decision.

A review is a person's judgement. This module only gathers what the tool found and records the
decision the person makes; it never decides for them.
"""

import json
import sqlite3
from dataclasses import dataclass

from variant_hunter.db import change_state
from variant_hunter.states import Actor, ActorKind, State

# Proven and patched findings come first, then candidates a triage left for a person, then the
# inconclusive ones. New bugs (no OSV id) come before ones already published.
_RANK = {State.PATCHED: 0, State.PROVEN: 1, State.CANDIDATE: 2, State.INCONCLUSIVE: 3}


@dataclass(frozen=True)
class QueueItem:
    finding: sqlite3.Row
    reason: str


def _needs_human(row: sqlite3.Row) -> bool:
    if row["triage_json"] is None:
        return False
    verdict = json.loads(row["triage_json"]).get("verdict")
    return bool(verdict == "needs_human")


def queue(conn: sqlite3.Connection) -> list[QueueItem]:
    """Findings ready for a person, most worth their time first."""
    rows = conn.execute(
        "SELECT f.*, p.name AS package, p.version FROM finding f JOIN package p ON p.id ="
        " f.package_id WHERE f.state IN ('proven', 'patched', 'inconclusive', 'candidate')"
    )
    items: list[tuple[int, int, int, QueueItem]] = []
    for row in rows:
        state = State(row["state"])
        if state is State.CANDIDATE and not _needs_human(row):
            continue
        reason = {
            State.PATCHED: "proven and a fix is drafted",
            State.PROVEN: "proven in the sandbox",
            State.INCONCLUSIVE: "could not be proven automatically",
            State.CANDIDATE: "triage left it for a person",
        }[state]
        known = 1 if row["known_id"] else 0
        items.append((_RANK[state], known, row["id"], QueueItem(row, reason)))
    items.sort(key=lambda entry: entry[:3])
    return [entry[3] for entry in items]


def _evidence(triage: dict[str, object], part: str) -> str:
    value = triage.get(part)
    if not isinstance(value, dict):
        return f"- {part}: (none)"
    return f"- {part}: {value['file']}:{value['line']}  {value['quote']!r}"


def dossier(conn: sqlite3.Connection, finding: sqlite3.Row) -> str:
    """Everything the tool found about one finding, for a person to read before deciding."""
    title = f"{finding['package']} {finding['version']}"
    lines = [
        f"# {title}  (finding {finding['id']}, {finding['state']})",
        f"\n{finding['file']}:{finding['line']}  in {finding['function']}",
        f"\n```\n{finding['sink']}\n```",
    ]
    if finding["known_id"]:
        lines.append(f"\nAlready listed in OSV as {finding['known_id']}.")
    if finding["triage_json"]:
        triage = json.loads(finding["triage_json"])
        result = triage.get("result") or {}
        lines.append(f"\n## Triage: {triage['verdict']}\n{triage['reason']}")
        if isinstance(result, dict) and result:
            lines.append(f"\nAttacker: {result.get('attacker')}")
            for part in ("attacker_input", "file_operation", "missing_check", "boundary_crossed"):
                lines.append(_evidence(result, part))
    for row in conn.execute(
        "SELECT kind, result, reason, artifact_path FROM attempt WHERE finding_id = ? ORDER BY id",
        (finding["id"],),
    ):
        lines.append(f"\n## {row['kind'].title()}: {row['result']}\n{row['reason']}")
        if row["artifact_path"]:
            lines.append(f"artifact: {row['artifact_path']}")
    return "\n".join(lines)


def load(conn: sqlite3.Connection, finding_id: int) -> sqlite3.Row:
    row: sqlite3.Row | None = conn.execute(
        "SELECT f.*, p.name AS package, p.version FROM finding f JOIN package p ON p.id ="
        " f.package_id WHERE f.id = ?",
        (finding_id,),
    ).fetchone()
    if row is None:
        raise LookupError(f"No finding with id {finding_id}")
    return row


def decide(
    conn: sqlite3.Connection, finding_id: int, approve: bool, reviewer: str, note: str
) -> None:
    """Record the person's decision. The reviewer's name is required for the audit log."""
    if not reviewer.strip():
        raise ValueError("A reviewer name is required; a review is a person's decision")
    new = State.APPROVED if approve else State.REJECTED
    reason = f"review by {reviewer}: {note}" if note.strip() else f"review by {reviewer}"
    change_state(conn, finding_id, new, Actor(ActorKind.HUMAN, reviewer), reason)
