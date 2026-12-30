import json
from pathlib import Path

import pytest

from variant_hunter import scan
from variant_hunter.corpus import Package
from variant_hunter.corpus import save as save_package
from variant_hunter.db import connect
from variant_hunter.http import Client, Response

RULE = """rules:
  - {id: vh-%s, languages: [python], severity: WARNING, message: m, pattern: "open(...)"}
"""


def add_rule(conn, name: str, status: str = "accepted") -> None:  # type: ignore[no-untyped-def]
    conn.execute(
        "INSERT INTO advisory (id, package, published_at, split) VALUES (?, 'p', '2026', 'dev')",
        (name,),
    )
    conn.execute(
        "INSERT INTO rule (id, advisory_id, pattern_json, rule_yaml, status, attempts)"
        " VALUES (?, ?, '{}', ?, ?, 1)",
        (f"vh-{name}", name, RULE % name, status),
    )


def test_scan_deduplicates_and_skips_code_that_is_not_shipped(tmp_path: Path) -> None:
    folder = tmp_path / "p" / "1"
    (folder / "pkg").mkdir(parents=True)
    (folder / "tests").mkdir()
    code = "class A:\n    def load(self, x):\n        return open(x)\n"
    (folder / "pkg" / "a.py").write_text(code)
    (folder / "tests" / "test_a.py").write_text(code)
    conn = connect(tmp_path / "vh.db")
    add_rule(conn, "one")
    add_rule(conn, "two")
    add_rule(conn, "bad", "noisy")
    package = save_package(conn, Package("p", "1", "0" * 64, "u", None))
    result = scan.scan_package("p", folder, scan.accepted_rules(conn))
    assert (result.matches, result.excluded, len(result.candidates)) == (4, 2, 1)
    only = result.candidates[0]
    assert (only.file, only.line, only.function) == ("pkg/a.py", 3, "A.load")
    assert [row["id"] for row in scan.pending(conn)] == [package]
    assert scan.save(conn, package, result, ["GHSA-1"]) == 1
    assert scan.save(conn, package, result, []) == 0  # A second scan adds nothing.
    assert scan.pending(conn) == []
    assert len(scan.pending(conn, redo=True)) == 1
    assert conn.execute("SELECT known_id FROM finding").fetchone()[0] == "GHSA-1"


def test_fingerprint_ignores_layout_but_not_place() -> None:
    first = scan.fingerprint("p", "a.py", "f", "open(x,  'r')")
    assert first == scan.fingerprint("p", "a.py", "f", "open(x,\n    'r')")
    assert first != scan.fingerprint("p", "b.py", "f", "open(x, 'r')")


def test_scanning_needs_accepted_rules(tmp_path: Path) -> None:
    conn = connect(tmp_path / "vh.db")
    add_rule(conn, "one", "rejected")
    with pytest.raises(LookupError):
        scan.accepted_rules(conn)


class Osv(Client):
    def __init__(self) -> None:
        self.bodies: list[dict[str, object]] = []

    def post_json(self, url: str, body: bytes) -> Response:
        self.bodies.append(json.loads(body))
        if len(self.bodies) == 1:
            vulns = [
                {"id": "GHSA-path", "database_specific": {"cwe_ids": ["CWE-22"]}},
                {"id": "GHSA-xss", "database_specific": {"cwe_ids": ["CWE-79"]}},
                {"id": "PYSEC-1"},
            ]
            return Response(json.dumps({"vulns": vulns, "next_page_token": "t"}).encode())
        item = {"id": "GHSA-more", "database_specific": {"cwe_ids": ["CWE-23"]}}
        return Response(json.dumps({"vulns": [item]}).encode())


def test_known_path_bugs_come_from_every_osv_page() -> None:
    client = Osv()
    assert scan.known_ids(client, "p", "1") == ["GHSA-more", "GHSA-path"]
    assert client.bodies[1]["page_token"] == "t"
