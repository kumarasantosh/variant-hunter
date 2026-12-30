import json
from pathlib import Path
from typing import Any

import pytest

from variant_hunter.callers import context, load_units
from variant_hunter.config import LLMConfig
from variant_hunter.db import connect
from variant_hunter.llm import LLM
from variant_hunter.llm.fake import FakeProvider
from variant_hunter.models import TriageResult
from variant_hunter.triage import Decision, decide, save, triage_one, waiting

STORE = """import os


def load(root, name):
    return open(os.path.join(root, name)).read()
"""
WEB = """from store import load


def helper(name):
    return load("/srv", name)


@app.route("/<path:name>")
def view(name):
    return helper(name)


app.add_url_rule("/x", view_func=helper)
"""


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    root = tmp_path / "src"
    root.mkdir()
    (root / "store.py").write_text(STORE)
    (root / "web.py").write_text(WEB)
    (root / "broken.py").write_text("def (")
    return root


def answer(**changes: Any) -> dict[str, Any]:
    proof = {"file": "store.py", "line": 5, "quote": "open(os.path.join(root, name))"}
    source = {"file": "web.py", "line": 9, "quote": "def view(name):"}
    base = {
        "verdict": "likely", "attacker": "remote", "attacker_input": source,
        "file_operation": proof, "missing_check": proof, "boundary_crossed": proof,
        "entry_point": "view", "reason": "route parameter reaches open",
    }  # fmt: skip
    return base | changes


def judged(folder: Path, **changes: Any) -> Decision:
    return decide(folder, TriageResult.model_validate(answer(**changes)))


def test_context_has_two_levels_of_callers_and_registrations(folder: Path) -> None:
    sections = context(load_units(folder), "store.py", 5)
    assert "    5     return open" in sections["function"]
    assert "web.py helper" in sections["callers_level_1"]
    assert '@app.route("/<path:name>")' in sections["callers_level_2"]
    assert "add_url_rule" in sections["module_level_uses_2"]


def test_full_evidence_is_likely(folder: Path) -> None:
    assert judged(folder).verdict == "likely"


@pytest.mark.parametrize(
    "evidence",
    [
        {"file": "store.py", "line": 99, "quote": "open"},
        {"file": "store.py", "line": 1, "quote": "open(os.path.join(root, name))"},
        {"file": "missing.py", "line": 1, "quote": "open"},
        {"file": "../vh.db", "line": 1, "quote": "open"},
        {"file": "store.py", "line": 5, "quote": "   "},
    ],
)
def test_wrong_evidence_goes_to_a_person(folder: Path, evidence: dict[str, Any]) -> None:
    assert judged(folder, file_operation=evidence).verdict == "needs_human"
    assert judged(folder, verdict="unlikely", file_operation=evidence).verdict == "needs_human"


def test_likely_needs_every_part_and_an_outside_attacker(folder: Path) -> None:
    assert judged(folder, boundary_crossed=None).verdict == "needs_human"
    for attacker in ("local_user", "administrator", "unknown"):
        assert judged(folder, attacker=attacker).verdict == "needs_human"
    assert judged(folder, verdict="unlikely", attacker_input=None).verdict == "unlikely"


def test_triage_moves_states_and_keeps_uncertain_cases(tmp_path: Path, folder: Path) -> None:
    conn = connect(tmp_path / "vh.db")
    conn.execute(
        "INSERT INTO advisory (id, package, published_at, split) VALUES ('G', 'p', '2026', 'dev')"
    )
    conn.execute(
        "INSERT INTO rule (id, advisory_id, pattern_json, rule_yaml, status, attempts)"
        " VALUES ('r', 'G', '{}', '', 'accepted', 1)"
    )
    conn.execute("INSERT INTO package (name, version, sha256) VALUES ('p', '1', 'x')")
    for number, known in enumerate(["GHSA-1", None, None, None]):
        conn.execute(
            "INSERT INTO finding (fingerprint, rule_id, package_id, file, line, function, sink,"
            " known_id) VALUES (?, 'r', 1, ?, 5, 'load', 'open(x)', ?)",
            (str(number), "broken.py" if number == 3 else "store.py", known),
        )
    rows = waiting(conn, 10)
    assert [row["fingerprint"] for row in rows] == ["1", "2", "3", "0"]  # Known bugs come last.
    replies = [json.dumps(answer()), json.dumps(answer(verdict="unlikely"))]
    llm = LLM(FakeProvider(replies), LLMConfig(), tmp_path / "vh.db", tmp_path / "cache")
    units = load_units(folder)
    save(conn, rows[0]["id"], triage_one(llm, folder, units, rows[0]))
    llm.cache = tmp_path / "other"  # The same question again must reach the second reply.
    save(conn, rows[1]["id"], triage_one(llm, folder, units, rows[1]))
    save(conn, rows[2]["id"], triage_one(llm, folder, units, rows[2]))
    states = [row["state"] for row in conn.execute("SELECT state FROM finding ORDER BY id")]
    assert states == ["candidate", "likely", "rejected", "candidate"]
    assert [row["fingerprint"] for row in waiting(conn, 10)] == ["0"]
