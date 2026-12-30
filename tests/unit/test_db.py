import sqlite3
from pathlib import Path

import pytest

from variant_hunter.db import connect, transaction


def test_reopening_keeps_data(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "test.db"
    with connect(path) as conn:
        conn.execute("INSERT INTO package (name, version, sha256) VALUES ('p', '1', 'x')")
    conn.close()
    again = connect(path)
    assert again.execute("SELECT count(*) FROM package").fetchone()[0] == 1
    again.close()


def test_foreign_keys_and_state_values_are_enforced(tmp_path: Path) -> None:
    conn = connect(tmp_path / "test.db")
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        conn.execute(
            "INSERT INTO finding (fingerprint, rule_id, package_id, file, line, function, sink)"
            " VALUES ('f', 'missing', 1, 'a.py', 1, 'f', 'open(p)')"
        )
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        conn.execute(
            "INSERT INTO finding (fingerprint, rule_id, package_id, file, line, function, sink,"
            " state)"
            " VALUES ('f', 'missing', 1, 'a.py', 1, 'f', 'open(p)', 'nonsense')"
        )
    conn.close()


def test_state_log_is_append_only(tmp_path: Path) -> None:
    conn = connect(tmp_path / "test.db")
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute(
        "INSERT INTO state_log VALUES (1, 1, 'candidate', 'likely', 'tool', 't', 'r', 'n')"
    )
    for statement in ("UPDATE state_log SET reason = 'x'", "DELETE FROM state_log"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(statement)
    conn.close()


def test_transaction_rolls_back(tmp_path: Path) -> None:
    conn = connect(tmp_path / "test.db")
    with pytest.raises(ValueError, match="boom"), transaction(conn):
        conn.execute("INSERT INTO package (name, version, sha256) VALUES ('p', '1', 'x')")
        raise ValueError("boom")
    assert conn.execute("SELECT count(*) FROM package").fetchone()[0] == 0
    conn.close()


def test_unknown_schema_version_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "test.db"
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 99")
    raw.close()
    with pytest.raises(RuntimeError, match="schema 99"):
        connect(path)
