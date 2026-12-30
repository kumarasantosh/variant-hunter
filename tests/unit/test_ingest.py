import json
from pathlib import Path
from typing import Any

import pytest

from variant_hunter.db import connect
from variant_hunter.diffs import parse_diff
from variant_hunter.http import Client, FetchError, Response, check_url
from variant_hunter.ingest import (
    URL,
    Skip,
    assign_splits,
    ingest,
    load_fix,
    parse_advisory,
    usable_files,
    write_manifest,
)
from variant_hunter.paths import UnsafePath, is_package_source, safe_join

DIFF = """diff --git a/pkg/a.py b/pkg/a.py
index 1..2 100644
--- a/pkg/a.py
+++ b/pkg/a.py
@@ -1,3 +1,4 @@
 def f(p):
-    return open(p)
+    check(p)
+    return open(p)
 x = 1
diff --git a/tests/test_a.py b/tests/test_a.py
--- a/tests/test_a.py
+++ b/tests/test_a.py
@@ -0,0 +1 @@
+--- not a header
"""


def raw(ghsa: str, package: str, date: str, *urls: str) -> dict[str, Any]:
    vulnerable = {"package": {"ecosystem": "pip", "name": package}}
    return {
        "ghsa_id": ghsa,
        "summary": "s",
        "published_at": date,
        "vulnerabilities": [vulnerable],
        "references": list(urls),
    }


class FakeClient(Client):
    def __init__(self, pages: dict[str, bytes]) -> None:
        self.pages = pages

    def get(self, url: str, fresh: bool = False) -> Response:
        if url not in self.pages:
            raise FetchError("missing", 404)
        return Response(self.pages[url])


@pytest.mark.parametrize(
    "path", ["../x", "a/../../x", "/etc/passwd", "", ".", "a\\..\\b", "a\0b", ".."]
)
def test_safe_join_refuses_escapes(tmp_path: Path, path: str) -> None:
    with pytest.raises(UnsafePath):
        safe_join(tmp_path, path)


def test_safe_join_refuses_links_out(tmp_path: Path) -> None:
    base = tmp_path / "base"
    base.mkdir()
    (base / "link").symlink_to(tmp_path)
    with pytest.raises(UnsafePath):
        safe_join(base, "link/base-evil")
    assert safe_join(base, "a/b.py") == base.resolve() / "a/b.py"


def test_package_source_filter() -> None:
    assert is_package_source("pkg/files.py")
    for path in ("tests/a.py", "pkg/tests/a.py", "pkg/test_a.py", "docs/conf.py", "a.md"):
        assert not is_package_source(path)


def test_diff_lines() -> None:
    first, second = parse_diff(DIFF)
    assert (first.path, first.removed, first.added) == ("pkg/a.py", [2], [2, 3])
    assert (second.path, second.added) == ("tests/test_a.py", [1])


def test_fix_filters() -> None:
    assert [item.path for item in usable_files(parse_diff(DIFF))] == ["pkg/a.py"]
    with pytest.raises(Skip, match="no_python_source_change"):
        usable_files(parse_diff(DIFF)[1:])
    with pytest.raises(Skip, match="large_refactor"):
        usable_files(parse_diff(DIFF)[:1] * 9)


def test_split_keeps_a_package_together() -> None:
    items = [
        parse_advisory(raw("old", "a", "2026-01-01")),
        parse_advisory(raw("new-same", "A", "2026-12-01")),
        parse_advisory(raw("new-other", "b", "2026-12-01")),
    ]
    splits = assign_splits(items, "2026-11-01")
    assert splits == {"old": "dev", "new-same": "dev", "new-other": "heldout"}


def test_manifest_does_not_change_existing_splits(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json"
    write_manifest(path, "2026-11-01", {"a": "heldout"})
    assert write_manifest(path, "2026-11-01", {"a": "dev", "b": "dev"}) == {
        "a": "heldout",
        "b": "dev",
    }
    with pytest.raises(ValueError, match="cutoff"):
        write_manifest(path, "2026-12-01", {})


@pytest.mark.parametrize(
    "url",
    ["http://github.com/x", "https://evil.example/x", "https://github.com@evil.example/",
     "https://github.com:444/x", "file:///etc/passwd"],
)  # fmt: skip
def test_only_known_hosts(url: str) -> None:
    with pytest.raises(FetchError):
        check_url(url)


def test_ingest_saves_code_and_records_every_skip(tmp_path: Path) -> None:
    commit = "https://github.com/o/r/commit/abcdef1"
    code = "https://raw.githubusercontent.com/o/r/abcdef1"
    evil = DIFF.replace("pkg/a.py", "../../evil.py")
    pages = [
        raw("GHSA-1", "a", "2026-01-01", commit),
        raw("GHSA-2", "b", "2026-12-01"),
        raw("GHSA-3", "c", "2026-01-01", "https://github.com/o/r/commit/bbbbbbb"),
        raw("GHSA-4", "d", "2026-01-01", "https://github.com/o/r/commit/ccccccc"),
    ]
    client = FakeClient(
        {
            URL: json.dumps(pages).encode(),
            f"{commit}.diff": DIFF.encode(),
            f"{code}~1/pkg/a.py": b"old",
            f"{code}/pkg/a.py": b"new",
            "https://github.com/o/r/commit/ccccccc.diff": evil.encode(),
        }
    )
    conn = connect(tmp_path / "db")
    root = tmp_path / "advisories"
    counts = ingest(conn, client, root, tmp_path / "manifest.json", 10, "2026-11-01")
    assert counts == {"saved_dev": 1, "no_fix_commit": 1, "fetch_failed_404": 1, "unsafe_path": 1}
    fix = load_fix(root, "GHSA-1")
    assert (root / "GHSA-1/before/pkg/a.py").read_bytes() == b"old"
    assert (root / "GHSA-1/after/pkg/a.py").read_bytes() == b"new"
    assert fix.files[0].old_lines == [2]
    rows = conn.execute("SELECT skip_reason, fix_commit_url FROM advisory").fetchall()
    assert all((row["skip_reason"] is None) != (row["fix_commit_url"] is None) for row in rows)
    assert not (tmp_path / "evil.py").exists()
    conn.close()
