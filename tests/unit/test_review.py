import json
import sqlite3
from pathlib import Path

import pytest

from variant_hunter import report, review
from variant_hunter.db import connect


def _db(tmp_path: Path) -> sqlite3.Connection:
    conn = connect(tmp_path / "vh.db")
    conn.execute(
        "INSERT INTO advisory (id, package, published_at, split) VALUES ('G','p','2026','dev')"
    )
    conn.execute(
        "INSERT INTO rule (id, advisory_id, pattern_json, rule_yaml, status, attempts)"
        " VALUES ('r','G','{}','','accepted',1)"
    )
    return conn


def _finding(
    conn: sqlite3.Connection,
    pid_name: str,
    version: str,
    state: str,
    triage: str | None = None,
    known: str | None = None,
) -> int:
    conn.execute(
        "INSERT INTO package (name, version, sha256) VALUES (?,?,?)", (pid_name, version, "x")
    )
    pid = conn.execute(
        "SELECT id FROM package WHERE name=? AND version=?", (pid_name, version)
    ).fetchone()[0]
    conn.execute(
        "INSERT INTO finding (fingerprint, rule_id, package_id, file, line, function, sink, state,"
        " triage_json, known_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (f"fp{pid}", "r", pid, "m.py", 10, "fn", "open(dest)", state, triage, known),
    )
    return int(conn.execute("SELECT MAX(id) FROM finding").fetchone()[0])


def test_queue_ranks_patched_then_proven_then_needs_human(tmp_path: Path) -> None:
    conn = _db(tmp_path)
    needs = json.dumps({"verdict": "needs_human", "reason": "unclear"})
    skip = json.dumps({"verdict": "likely", "reason": "x"})
    pid_proven = _finding(conn, "a", "1", "proven")
    pid_patched = _finding(conn, "b", "1", "patched")
    pid_needs = _finding(conn, "c", "1", "candidate", triage=needs)
    _finding(conn, "d", "1", "candidate", triage=skip)  # not needs_human -> excluded
    order = [item.finding["id"] for item in review.queue(conn)]
    assert order == [pid_patched, pid_proven, pid_needs]


def test_decide_requires_a_reviewer(tmp_path: Path) -> None:
    conn = _db(tmp_path)
    fid = _finding(conn, "a", "1", "proven")
    with pytest.raises(ValueError, match="reviewer name is required"):
        review.decide(conn, fid, approve=True, reviewer="  ", note="")


def test_decide_records_a_human_approval(tmp_path: Path) -> None:
    conn = _db(tmp_path)
    fid = _finding(conn, "a", "1", "proven")
    review.decide(conn, fid, approve=True, reviewer="sam", note="looks real")
    assert conn.execute("SELECT state FROM finding WHERE id=?", (fid,)).fetchone()[0] == "approved"
    log = conn.execute(
        "SELECT actor_kind, actor FROM state_log WHERE finding_id=? ORDER BY id DESC", (fid,)
    ).fetchone()
    assert log["actor_kind"] == "human" and log["actor"] == "sam"


def test_dossier_includes_triage_and_attempts(tmp_path: Path) -> None:
    conn = _db(tmp_path)
    triage = json.dumps(
        {
            "verdict": "likely",
            "reason": "controllable path",
            "result": {
                "attacker": "remote",
                "attacker_input": {"file": "m.py", "line": 3, "quote": "name = request.args"},
                "file_operation": {"file": "m.py", "line": 10, "quote": "open(dest)"},
                "missing_check": None,
                "boundary_crossed": None,
            },
        }
    )
    fid = _finding(conn, "a", "1", "proven", triage=triage)
    conn.execute(
        "INSERT INTO attempt (finding_id, kind, result, reason, created_at)"
        " VALUES (?, 'proof', 'proven', 'read outside base', '2026')",
        (fid,),
    )
    text = review.dossier(conn, review.load(conn, fid))
    assert "Triage: likely" in text and "request.args" in text and "Proof: proven" in text


def test_report_refuses_before_approval(tmp_path: Path) -> None:
    conn = _db(tmp_path)
    fid = _finding(conn, "a", "1", "proven")
    with pytest.raises(report.ReportError, match="must approve"):
        report.draft(conn, review.load(conn, fid), tmp_path / "findings", "sam")


def test_report_writes_a_draft_and_moves_to_reported(tmp_path: Path) -> None:
    conn = _db(tmp_path)
    fid = _finding(conn, "my-pkg", "1.2", "proven")
    review.decide(conn, fid, approve=True, reviewer="sam", note="")
    path = report.draft(conn, review.load(conn, fid), tmp_path / "findings", "sam")
    assert path.exists() and "my-pkg-1.2" in path.name
    assert "Private draft" in path.read_text()
    assert conn.execute("SELECT state FROM finding WHERE id=?", (fid,)).fetchone()[0] == "reported"
