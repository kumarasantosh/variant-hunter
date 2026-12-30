"""Stage 8: write a private draft report for a finding a person has approved.

The draft is for the person to read and decide what to do with. It is written under the
findings folder, which is never committed, because it names an unfixed bug's location.
"""

import sqlite3
from pathlib import Path

from variant_hunter.corpus import canonical
from variant_hunter.db import change_state, now
from variant_hunter.review import dossier
from variant_hunter.states import Actor, ActorKind, State


class ReportError(Exception):
    """The finding is not ready for a report."""


def draft(conn: sqlite3.Connection, finding: sqlite3.Row, out_dir: Path, reviewer: str) -> Path:
    """Write the draft and, from approved, move the finding to reported."""
    state = State(finding["state"])
    if state not in (State.APPROVED, State.REPORTED):
        raise ReportError(f"Finding {finding['id']} is {state}; a person must approve it first")
    if not reviewer.strip():
        raise ValueError("A reviewer name is required to record who filed the report")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{canonical(finding['package'])}-{finding['version']}-{finding['id']}.md"
    header = (
        f"Private draft, not for distribution. Written {now()}.\n"
        f"Prepared from VariantHunter evidence; review before acting.\n"
    )
    path.write_text(header + "\n" + dossier(conn, finding) + "\n", encoding="utf-8")
    if state is State.APPROVED:
        change_state(
            conn, finding["id"], State.REPORTED, Actor(ActorKind.HUMAN, reviewer), "draft written"
        )
    return path
