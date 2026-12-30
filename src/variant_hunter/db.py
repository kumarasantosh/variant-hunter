"""SQLite storage. State changes go through change_state so each one is checked and logged."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from variant_hunter.states import Actor, State, check_transition

SCHEMA_VERSION = 2

_STATES = ", ".join(f"'{state}'" for state in State)

SCHEMA = f"""
CREATE TABLE advisory (
  id TEXT PRIMARY KEY,
  cve_id TEXT,
  package TEXT NOT NULL,
  published_at TEXT NOT NULL,
  fix_commit_url TEXT,
  split TEXT NOT NULL CHECK (split IN ('dev', 'heldout')),
  skip_reason TEXT
);
CREATE TABLE rule (
  id TEXT PRIMARY KEY,
  advisory_id TEXT NOT NULL REFERENCES advisory(id),
  pattern_json TEXT NOT NULL,
  rule_yaml TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('accepted', 'rejected', 'noisy')),
  attempts INTEGER NOT NULL,
  reason TEXT
);
CREATE TABLE package (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  source_url TEXT,
  repo_url TEXT,
  UNIQUE (name, version)
);
CREATE TABLE scan (
  package_id INTEGER PRIMARY KEY REFERENCES package(id),
  files INTEGER NOT NULL,
  matches INTEGER NOT NULL,
  excluded INTEGER NOT NULL,  -- matches in tests, docs, examples and vendored code
  errors INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE finding (
  id INTEGER PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL REFERENCES rule(id),
  package_id INTEGER NOT NULL REFERENCES package(id),
  file TEXT NOT NULL,
  line INTEGER NOT NULL,
  function TEXT NOT NULL,
  sink TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'candidate' CHECK (state IN ({_STATES})),
  triage_json TEXT,
  known_id TEXT
);
CREATE TABLE attempt (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  kind TEXT NOT NULL CHECK (kind IN ('proof', 'patch')),
  result TEXT NOT NULL,
  reason TEXT NOT NULL,
  artifact_path TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE state_log (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  old_state TEXT NOT NULL,
  new_state TEXT NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('tool', 'human')),
  actor TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TRIGGER state_log_no_update BEFORE UPDATE ON state_log
BEGIN SELECT RAISE(ABORT, 'state_log is append-only'); END;
CREATE TRIGGER state_log_no_delete BEFORE DELETE ON state_log
BEGIN SELECT RAISE(ABORT, 'state_log is append-only'); END;
CREATE TABLE llm_call (
  id INTEGER PRIMARY KEY,
  stage TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  prompt_hash TEXT NOT NULL,
  input_tokens INTEGER,  -- NULL when the provider cannot measure them
  output_tokens INTEGER,
  created_at TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def connect(path: Path) -> sqlite3.Connection:
    """Open the database, creating the schema on first use."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    # SQLite leaves foreign keys off unless each connection asks for them.
    conn.execute("PRAGMA foreign_keys = ON")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version == 0:
        conn.executescript(f"BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;")
    elif version != SCHEMA_VERSION:
        conn.close()
        raise RuntimeError(f"Database {path} has schema {version}, expected {SCHEMA_VERSION}")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def change_state(
    conn: sqlite3.Connection, finding_id: int, new: State, actor: Actor, reason: str
) -> None:
    """Move a finding to a new state and log it, or change nothing."""
    with transaction(conn):
        row = conn.execute("SELECT state FROM finding WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise LookupError(f"No finding with id {finding_id}")
        old = State(row["state"])
        check_transition(old, new, actor, reason)
        conn.execute("UPDATE finding SET state = ? WHERE id = ?", (new, finding_id))
        conn.execute(
            "INSERT INTO state_log"
            " (finding_id, old_state, new_state, actor_kind, actor, reason, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (finding_id, old, new, actor.kind, actor.name, reason, now()),
        )
