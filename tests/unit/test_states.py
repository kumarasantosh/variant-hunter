import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from variant_hunter.db import change_state, connect
from variant_hunter.states import (
    TOOL,
    Actor,
    ActorKind,
    InvalidTransition,
    State,
    allowed_moves,
    check_transition,
)

HUMAN = Actor(ActorKind.HUMAN, "reviewer")
HUMAN_ONLY = {State.APPROVED, State.REPORTED, State.FIXED}


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = connect(tmp_path / "test.db")
    connection.execute(
        "INSERT INTO advisory (id, package, published_at, split) VALUES ('A', 'p', '2020', 'dev')"
    )
    connection.execute(
        "INSERT INTO rule (id, advisory_id, pattern_json, rule_yaml, status, attempts)"
        " VALUES ('R', 'A', '{}', '', 'accepted', 1)"
    )
    connection.execute("INSERT INTO package (id, name, version, sha256) VALUES (1, 'p', '1', 'x')")
    connection.execute(
        "INSERT INTO finding (id, fingerprint, rule_id, package_id, file, line, function, sink)"
        " VALUES (1, 'f', 'R', 1, 'a.py', 1, 'f', 'open(p)')"
    )
    yield connection
    connection.close()


def state_of(conn: sqlite3.Connection) -> str:
    return str(conn.execute("SELECT state FROM finding WHERE id = 1").fetchone()[0])


@pytest.mark.parametrize("old", list(State))
def test_tool_can_never_reach_a_human_only_state(old: State) -> None:
    assert not allowed_moves(old, ActorKind.TOOL) & HUMAN_ONLY


@pytest.mark.parametrize(
    "old", [State.LIKELY, State.PROVEN, State.PATCHED, State.PATCH_FAILED, State.INCONCLUSIVE]
)
def test_human_can_reject_but_tool_cannot(old: State) -> None:
    check_transition(old, State.REJECTED, HUMAN, "false alarm")
    with pytest.raises(InvalidTransition):
        check_transition(old, State.REJECTED, TOOL, "false alarm")


def test_full_path_is_logged(conn: sqlite3.Connection) -> None:
    steps = [
        (State.LIKELY, TOOL),
        (State.PROVEN, TOOL),
        (State.PATCHED, TOOL),
        (State.APPROVED, HUMAN),
        (State.REPORTED, HUMAN),
        (State.FIXED, HUMAN),
    ]
    for new, actor in steps:
        change_state(conn, 1, new, actor, "because")
    rows = conn.execute("SELECT * FROM state_log ORDER BY id").fetchall()
    assert [row["new_state"] for row in rows] == [new for new, _ in steps]
    assert [row["actor_kind"] for row in rows] == ["tool"] * 3 + ["human"] * 3
    assert all(row["reason"] and row["created_at"] for row in rows)


@pytest.mark.parametrize(
    ("new", "actor", "reason"),
    [
        (State.PROVEN, TOOL, "skipped triage"),
        (State.APPROVED, HUMAN, "skipped proof"),
        (State.LIKELY, TOOL, "  "),
        (State.LIKELY, Actor(ActorKind.HUMAN, ""), "anonymous"),
    ],
)
def test_invalid_change_leaves_no_trace(
    conn: sqlite3.Connection, new: State, actor: Actor, reason: str
) -> None:
    with pytest.raises(InvalidTransition):
        change_state(conn, 1, new, actor, reason)
    assert state_of(conn) == "candidate"
    assert conn.execute("SELECT count(*) FROM state_log").fetchone()[0] == 0


def test_unknown_finding(conn: sqlite3.Connection) -> None:
    with pytest.raises(LookupError):
        change_state(conn, 99, State.LIKELY, TOOL, "x")
