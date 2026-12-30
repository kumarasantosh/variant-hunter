"""Stage 1: download reviewed path traversal advisories and the code before and after each fix."""

import json
import logging
import re
import sqlite3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from variant_hunter.db import transaction
from variant_hunter.diffs import FileDiff, parse_diff
from variant_hunter.http import Client, FetchError
from variant_hunter.paths import UnsafePath, is_package_source, safe_join

log = logging.getLogger(__name__)

URL = (
    "https://api.github.com/advisories"
    "?ecosystem=pip&cwes=22&type=reviewed&sort=published&direction=desc&per_page=100"
)
COMMIT = re.compile(r"^https://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})(?:[?#].*)?$")
MAX_FILES = 8
MAX_CHANGED_LINES = 600
MAX_COMMITS = 3
Split = Literal["dev", "heldout"]


class Affected(BaseModel):
    package: str
    vulnerable_range: str | None
    first_patched: str | None


class Advisory(BaseModel):
    id: str
    cve_id: str | None
    summary: str
    description: str
    published_at: str
    affected: list[Affected]
    commits: list[tuple[str, str]]  # (owner/repo, sha)


class ChangedFile(BaseModel):
    path: str
    old_lines: list[int]  # lines of the old file that the fix changed or sits next to
    new_lines: list[int]


class Fix(BaseModel):
    advisory: Advisory
    repo: str
    sha: str
    files: list[ChangedFile]


@dataclass(frozen=True)
class Outcome:
    advisory: Advisory
    fix: Fix | None
    skip_reason: str | None


class Skip(Exception):
    """This fix cannot be used. The message is the recorded reason."""


def parse_advisory(raw: dict[str, Any]) -> Advisory:
    affected = [
        Affected(
            package=item["package"]["name"].lower(),
            vulnerable_range=item.get("vulnerable_version_range"),
            first_patched=item.get("first_patched_version"),
        )
        for item in raw["vulnerabilities"]
        if item["package"]["ecosystem"] == "pip"
    ]
    links = [match for url in raw["references"] if (match := COMMIT.match(url))]
    return Advisory(
        id=raw["ghsa_id"],
        cve_id=raw.get("cve_id"),
        summary=raw["summary"],
        description=raw.get("description") or "",
        published_at=raw["published_at"],
        affected=affected,
        commits=list(dict.fromkeys((match[1], match[2]) for match in links)),
    )


def list_advisories(client: Client, limit: int, fresh: bool = False) -> list[Advisory]:
    found: list[Advisory] = []
    url: str | None = URL
    while url and len(found) < limit:
        page = client.get(url, fresh=fresh)
        items = json.loads(page.body)
        found += [parse_advisory(raw) for raw in items if not raw.get("withdrawn_at")]
        url = page.next_url
    return [item for item in found[:limit] if item.affected]


def assign_splits(advisories: list[Advisory], cutoff: str) -> dict[str, Split]:
    """Hold out advisories from the cutoff on, unless the package also has an older one."""
    seen_before = {
        entry.package
        for item in advisories
        if item.published_at < cutoff
        for entry in item.affected
    }
    return {
        item.id: "heldout"
        if item.published_at >= cutoff
        and not any(entry.package in seen_before for entry in item.affected)
        else "dev"
        for item in advisories
    }


def usable_files(diff: list[FileDiff]) -> list[FileDiff]:
    """The changed shipped Python files, or Skip with the reason there are none to use."""
    files = [item for item in diff if item.old_path and is_package_source(item.path)]
    if not files:
        raise Skip("no_python_source_change")
    if len(files) > MAX_FILES or sum(item.size for item in files) > MAX_CHANGED_LINES:
        raise Skip("large_refactor")
    return files


def _load_fix(client: Client, advisory: Advisory, repo: str, sha: str, folder: Path) -> Fix:
    text = client.get(f"https://github.com/{repo}/commit/{sha}.diff").body.decode(errors="replace")
    files = usable_files(parse_diff(text))
    raw = f"https://raw.githubusercontent.com/{repo}"
    changed: list[ChangedFile] = []
    contents: list[tuple[Path, bytes]] = []
    for item in files:
        assert item.old_path  # noqa: S101 - usable_files requires it
        contents.append(
            (
                safe_join(folder / "before", item.path),
                client.get(f"{raw}/{sha}~1/{item.old_path}").body,
            )
        )
        if item.new_path:
            contents.append(
                (
                    safe_join(folder / "after", item.path),
                    client.get(f"{raw}/{sha}/{item.path}").body,
                )
            )
        old_lines = sorted({*item.removed, *item.anchors})
        changed.append(ChangedFile(path=item.path, old_lines=old_lines, new_lines=item.added))
    for path, body in contents:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    (folder / "fix.diff").write_text(text, encoding="utf-8")
    fix = Fix(advisory=advisory, repo=repo, sha=sha, files=changed)
    (folder / "fix.json").write_text(fix.model_dump_json(indent=2), encoding="utf-8")
    return fix


def ingest_one(client: Client, advisory: Advisory, root: Path) -> Outcome:
    reason = "no_fix_commit"
    for repo, sha in advisory.commits[:MAX_COMMITS]:
        try:
            fix = _load_fix(client, advisory, repo, sha, safe_join(root, advisory.id))
            return Outcome(advisory, fix, None)
        except Skip as skip:
            reason = str(skip)
        except FetchError as error:
            reason = f"fetch_failed_{error.status or 'network'}"
        except UnsafePath:
            reason = "unsafe_path"
    return Outcome(advisory, None, reason)


def write_manifest(path: Path, cutoff: str, splits: dict[str, Split]) -> dict[str, Split]:
    """Record the split. An advisory that already has one keeps it, so the test set stays fixed."""
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
        if existing["cutoff"] != cutoff:
            raise ValueError(f"The manifest was fixed with cutoff {existing['cutoff']}")
        splits = {**splits, **existing["splits"]}
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {"cutoff": cutoff, "splits": dict(sorted(splits.items()))}
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    return splits


def ingest(
    conn: sqlite3.Connection, client: Client, root: Path, manifest: Path, limit: int, cutoff: str
) -> Counter[str]:
    advisories = list_advisories(client, limit)
    splits = write_manifest(manifest, cutoff, assign_splits(advisories, cutoff))
    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(lambda item: ingest_one(client, item, root), advisories))
    counts: Counter[str] = Counter()
    with transaction(conn):
        for item in outcomes:
            advisory = item.advisory
            url = f"https://github.com/{item.fix.repo}/commit/{item.fix.sha}" if item.fix else None
            conn.execute(
                "INSERT INTO advisory (id, cve_id, package, published_at, fix_commit_url, split,"
                " skip_reason) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET"
                " fix_commit_url = excluded.fix_commit_url, skip_reason = excluded.skip_reason",
                (
                    advisory.id,
                    advisory.cve_id,
                    advisory.affected[0].package,
                    advisory.published_at,
                    url,
                    splits[advisory.id],
                    item.skip_reason,
                ),
            )
            counts[item.skip_reason or f"saved_{splits[advisory.id]}"] += 1
    return counts


def load_fix(root: Path, advisory_id: str) -> Fix:
    path = safe_join(root, advisory_id) / "fix.json"
    return Fix.model_validate_json(path.read_text(encoding="utf-8"))
