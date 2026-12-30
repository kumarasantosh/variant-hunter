import json
from pathlib import Path

import pytest

from variant_hunter import proofs
from variant_hunter.callers import load_units
from variant_hunter.config import LLMConfig
from variant_hunter.db import connect
from variant_hunter.llm import LLM
from variant_hunter.llm.fake import FakeProvider
from variant_hunter.prove import ProofResult, Verdict
from variant_hunter.states import TOOL, State

SRC = """import os


def read(root, name):
    return open(os.path.join(root, name)).read()
"""

PLAN = json.dumps(
    {
        "effect": "read",
        "entry_point": "store.read",
        "normal_code": "from store import read\nread(BASE_DIR, 'hello.txt')\n",
        "attack_code": "from store import read\nread(BASE_DIR, '../secret/canary.txt')\n",
    }
)


@pytest.fixture
def conn(tmp_path: Path):  # type: ignore[no-untyped-def]
    db = connect(tmp_path / "vh.db")
    db.execute(
        "INSERT INTO advisory (id, package, published_at, split) VALUES ('G','p','2026','dev')"
    )
    db.execute(
        "INSERT INTO rule (id, advisory_id, pattern_json, rule_yaml, status, attempts)"
        " VALUES ('r','G','{}','','accepted',1)"
    )
    db.execute("INSERT INTO package (name, version, sha256) VALUES ('p','1','x')")
    db.execute(
        "INSERT INTO finding (fingerprint, rule_id, package_id, file, line, function, sink, state,"
        " triage_json) VALUES ('fp','r',1,'store.py',5,'read','open(...)','likely','{}')"
    )
    return db


def row(conn, finding_id: int):  # type: ignore[no-untyped-def]
    return conn.execute(
        "SELECT f.*, p.name AS package, p.version FROM finding f"
        " JOIN package p ON p.id = f.package_id WHERE f.id = ?",
        (finding_id,),
    ).fetchone()


def test_make_plan_uses_the_finding_context(tmp_path: Path, conn) -> None:  # type: ignore[no-untyped-def]
    folder = tmp_path / "src"
    folder.mkdir()
    (folder / "store.py").write_text(SRC)
    provider = FakeProvider([PLAN])
    llm = LLM(provider, LLMConfig(), tmp_path / "vh.db", tmp_path / "cache")
    plan = proofs.make_plan(llm, load_units(folder), row(conn, 1))
    assert plan.entry_point == "store.read"
    assert "candidate" in provider.requests[0].user and "store.py" in provider.requests[0].user


def test_record_moves_proven_and_inconclusive(conn) -> None:  # type: ignore[no-untyped-def]
    proofs.record(conn, row(conn, 1), ProofResult(Verdict.PROVEN, "did a read outside", ("c1",)))
    assert conn.execute("SELECT state FROM finding WHERE id=1").fetchone()[0] == "proven"
    attempt = conn.execute("SELECT kind, result, reason FROM attempt").fetchone()
    assert (attempt["kind"], attempt["result"]) == ("proof", "proven")


def test_record_keeps_state_when_not_proven(conn) -> None:  # type: ignore[no-untyped-def]
    proofs.record(conn, row(conn, 1), ProofResult(Verdict.NOT_PROVEN, "nothing leaked", ("c",)))
    assert conn.execute("SELECT state FROM finding WHERE id=1").fetchone()[0] == "likely"
    assert conn.execute("SELECT COUNT(*) FROM attempt").fetchone()[0] == 1


def test_record_inconclusive_only_from_likely(conn) -> None:  # type: ignore[no-untyped-def]
    from variant_hunter.db import change_state

    change_state(conn, 1, State.PROVEN, TOOL, "seed")
    proofs.record(conn, row(conn, 1), ProofResult(Verdict.INCONCLUSIVE, "untraceable", ()))
    assert conn.execute("SELECT state FROM finding WHERE id=1").fetchone()[0] == "proven"


def test_to_prove_selects_ready_findings(conn) -> None:  # type: ignore[no-untyped-def]
    assert [r["id"] for r in proofs.to_prove(conn, None)] == [1]
    assert proofs.to_prove(conn, 1)[0]["package"] == "p"
    with pytest.raises(LookupError):
        proofs.to_prove(conn, 99)
    from variant_hunter.db import change_state
    from variant_hunter.states import Actor, ActorKind

    change_state(conn, 1, State.REJECTED, Actor(ActorKind.HUMAN, "me"), "not a bug")
    with pytest.raises(PermissionError):
        proofs.to_prove(conn, 1)
