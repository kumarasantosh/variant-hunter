"""Stage 3: run accepted rules on corpus packages and keep each distinct candidate once."""

import hashlib
import json
import sqlite3
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from variant_hunter.db import now, transaction
from variant_hunter.http import Client
from variant_hunter.paths import is_package_source, safe_join
from variant_hunter.semgrep import Match, merge_rules
from variant_hunter.semgrep import scan as run_semgrep
from variant_hunter.source import MODULE, Function, enclosing, functions, parse

CWE = "CWE-22"
# Weaknesses that describe the same mistake: path traversal, its variants and external paths.
PATH_CWES = {"CWE-22", "CWE-23", "CWE-24", "CWE-29", "CWE-35", "CWE-36", "CWE-73"}


@dataclass(frozen=True)
class Candidate:
    rule_id: str
    file: str
    line: int
    function: str
    sink: str
    fingerprint: str


@dataclass(frozen=True)
class PackageScan:
    files: int
    matches: int
    excluded: int
    errors: int
    candidates: list[Candidate]


def fingerprint(package: str, file: str, function: str, sink: str) -> str:
    """The version is left out, so a finding keeps its identity across releases."""
    parts = [package, file, function, CWE, "".join(sink.split())]
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def _describe(folder: Path, match: Match) -> tuple[str, str]:
    text = safe_join(folder, match.file).read_text(encoding="utf-8", errors="replace")
    sink = "\n".join(text.splitlines()[match.line - 1 : match.end_line])
    try:
        found: list[Function] = functions(parse(text))
    except SyntaxError:
        return MODULE, sink
    inside = enclosing(found, match.line)
    return (inside.name if inside else MODULE), sink


def scan_package(name: str, folder: Path, rules: str) -> PackageScan:
    result = run_semgrep(rules, folder, timeout=300, jobs=2)
    kept: dict[str, Candidate] = {}
    excluded = 0
    for match in sorted(result.matches, key=lambda m: (m.file, m.line, m.rule_id)):
        if not is_package_source(match.file):
            excluded += 1
            continue
        function, sink = _describe(folder, match)
        key = fingerprint(name, match.file, function, sink)
        candidate = Candidate(match.rule_id, match.file, match.line, function, sink, key)
        kept.setdefault(key, candidate)
    return PackageScan(
        result.files, len(result.matches), excluded, len(result.errors), list(kept.values())
    )


def known_ids(client: Client, name: str, version: str) -> list[str]:
    """Published path traversal advisories that affect this version, from OSV."""
    query: dict[str, object] = {
        "package": {"name": name, "ecosystem": "PyPI"},
        "version": version,
    }
    found: list[str] = []
    for _ in range(20):
        body = json.loads(
            client.post_json("https://api.osv.dev/v1/query", json.dumps(query).encode()).body
        )
        for item in body.get("vulns", []):
            cwes = (item.get("database_specific") or {}).get("cwe_ids") or []
            if PATH_CWES & set(cwes):
                found.append(item["id"])
        if not (token := body.get("next_page_token")):
            break
        query["page_token"] = token
    return sorted(set(found))


def accepted_rules(conn: sqlite3.Connection) -> str:
    rows = conn.execute("SELECT rule_yaml FROM rule WHERE status = 'accepted' ORDER BY id")
    rules = [row["rule_yaml"] for row in rows]
    if not rules:
        raise LookupError("There are no accepted rules. Run vh learn first")
    return merge_rules(rules)


def pending(conn: sqlite3.Connection, redo: bool = False) -> list[sqlite3.Row]:
    query = (
        "SELECT id, name, version FROM package"
        " WHERE ? OR id NOT IN (SELECT package_id FROM scan) ORDER BY id"
    )
    return list(conn.execute(query, (redo,)))


def save(conn: sqlite3.Connection, package_id: int, result: PackageScan, known: list[str]) -> int:
    """Store the scan and its new candidates together. Returns how many were new."""
    new = 0
    with transaction(conn):
        conn.execute(
            "INSERT OR REPLACE INTO scan"
            " (package_id, files, matches, excluded, errors, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (package_id, result.files, result.matches, result.excluded, result.errors, now()),
        )
        for item in result.candidates:
            new += conn.execute(
                "INSERT INTO finding (fingerprint, rule_id, package_id, file, line, function, sink,"
                " known_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (fingerprint) DO NOTHING",
                (
                    item.fingerprint,
                    item.rule_id,
                    package_id,
                    item.file,
                    item.line,
                    item.function,
                    item.sink,
                    ",".join(known) or None,
                ),
            ).rowcount
    return new


def by_rule(conn: sqlite3.Connection) -> Counter[str]:
    rows = conn.execute("SELECT rule_id, COUNT(*) AS n FROM finding GROUP BY rule_id")
    return Counter({row["rule_id"]: row["n"] for row in rows})
