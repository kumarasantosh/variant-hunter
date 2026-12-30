"""Stage 7: the held-out evaluation of the rule layer. It needs no model.

For each held-out advisory, both the vulnerable and the fixed release are scanned. A match counts
only when it is inside a function that the real fix changed. A match elsewhere in the package says
nothing about this bug, so it is reported on its own and never counted as a detection.
"""

import json
import math
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from variant_hunter import corpus, scan
from variant_hunter.http import Client, FetchError
from variant_hunter.ingest import load_fix
from variant_hunter.learn import changed_functions

BASELINE = Path(__file__).resolve().parents[2] / "benchmark" / "baseline-path-traversal.yml"


@dataclass(frozen=True)
class Target:
    advisory_id: str
    package: str
    vulnerable: str
    fixed: str


@dataclass(frozen=True)
class Band:
    rate: float
    low: float
    high: float
    hits: int
    total: int


def wilson(hits: int, total: int, z: float = 1.96) -> Band:
    """A Wilson score interval, so small held-out counts report honest uncertainty."""
    if total == 0:
        return Band(0.0, 0.0, 0.0, 0, 0)
    phat = hits / total
    denom = 1 + z * z / total
    centre = (phat + z * z / (2 * total)) / denom
    margin = z * math.sqrt(phat * (1 - phat) / total + z * z / (4 * total * total)) / denom
    return Band(phat, max(0.0, centre - margin), min(1.0, centre + margin), hits, total)


def _best_vulnerable(versions: list[str], vulnerable_range: str, fixed: str) -> str | None:
    """The highest real release that the advisory's range marks vulnerable."""
    try:
        spec = SpecifierSet(vulnerable_range.replace(" ", ""))
    except InvalidSpecifier:
        return None
    usable: list[Version] = []
    for raw in versions:
        try:
            parsed = Version(raw)
        except InvalidVersion:
            continue
        if parsed.is_prerelease or str(parsed) == fixed:
            continue
        if parsed in spec:
            usable.append(parsed)
    return str(max(usable)) if usable else None


def targets(client: Client, conn, data_dir: Path) -> tuple[list[Target], list[str]]:  # type: ignore[no-untyped-def]
    """Resolve each held-out advisory to a vulnerable and a fixed version that exist on PyPI."""
    ready: list[Target] = []
    skipped: list[str] = []
    rows = conn.execute("SELECT id, package FROM advisory WHERE split = 'heldout' ORDER BY id")
    for row in rows:
        gid, name = row["id"], row["package"]
        fix = data_dir / "advisories" / gid / "fix.json"
        if not fix.exists():
            skipped.append(f"{name} ({gid}): no ingested fix data")
            continue
        affected = json.loads(fix.read_text())["advisory"]["affected"][0]
        try:
            body = json.loads(client.get(f"https://pypi.org/pypi/{name}/json").body)
        except FetchError:
            skipped.append(f"{name} ({gid}): not on PyPI")
            continue
        fixed = affected["first_patched"]
        vulnerable = _best_vulnerable(list(body["releases"]), affected["vulnerable_range"], fixed)
        if vulnerable is None or fixed not in body["releases"]:
            skipped.append(f"{name} ({gid}): no resolvable vulnerable/fixed pair on PyPI")
            continue
        ready.append(Target(gid, name, vulnerable, fixed))
    return ready, skipped


@dataclass(frozen=True)
class Flags:
    advisory_id: str
    package: str
    vulnerable_hit: bool  # a match in a changed function of the vulnerable release
    fixed_hit: bool  # the same, in the fixed release
    elsewhere: int = 0  # matches in the vulnerable release that are not at this bug

    @property
    def separates(self) -> bool:
        return self.vulnerable_hit and not self.fixed_hit


def same_file(released: str, repo: str) -> bool:
    """A source archive may drop or add leading folders compared with the repository."""
    return released == repo or released.endswith(f"/{repo}") or repo.endswith(f"/{released}")


def at_bug(candidate: scan.Candidate, places: set[tuple[str, str]]) -> bool:
    return any(
        candidate.function == function and same_file(candidate.file, file)
        for file, function in places
    )


def rule_eval(client: Client, data_dir: Path, rules: str, target: Target) -> Flags:
    """Scan both releases with one rule set and look at the functions the fix changed."""
    advisories = data_dir / "advisories"
    fix = load_fix(advisories, target.advisory_id)
    changed = changed_functions(advisories / target.advisory_id, fix)
    if not changed:
        raise corpus.CorpusError("the fix changed no existing function")
    places = {(item.file, item.name) for item in changed}
    counts: list[tuple[int, int]] = []
    for version in (target.vulnerable, target.fixed):
        package = corpus.fetch(client, data_dir / "corpus", f"{target.package}=={version}")
        folder = corpus.package_folder(data_dir / "corpus", package.name, package.version)
        found = scan.scan_package(target.package, folder, rules).candidates
        counts.append((sum(at_bug(item, places) for item in found), len(found)))
    (old_hits, old_all), (new_hits, _) = counts
    return Flags(target.advisory_id, target.package, old_hits > 0, new_hits > 0, old_all - old_hits)


Pair = tuple[Flags, Flags]


def evaluate_all(
    run: Callable[[str, Target], Flags], learned: str, baseline: str, chosen: list[Target]
) -> tuple[list[Flags], list[Flags], list[str]]:
    """Run both rule sets over every target. A target that fails counts for neither."""

    def one(target: Target) -> Pair | str:
        try:
            return run(learned, target), run(baseline, target)
        except (corpus.CorpusError, FetchError) as error:
            return f"{target.package} ({target.advisory_id}): {error}"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(one, chosen))
    pairs = [item for item in results if not isinstance(item, str)]
    skips = [item for item in results if isinstance(item, str)]
    return [pair[0] for pair in pairs], [pair[1] for pair in pairs], skips


@dataclass(frozen=True)
class Scorecard:
    name: str
    detection: Band  # vulnerable releases flagged at the bug
    still_flagged: Band  # fixed releases flagged at the same place
    separated: Band  # flagged before the fix and silent after it


def score(name: str, flags: list[Flags]) -> Scorecard:
    total = len(flags)
    return Scorecard(
        name,
        wilson(sum(f.vulnerable_hit for f in flags), total),
        wilson(sum(f.fixed_hit for f in flags), total),
        wilson(sum(f.separates for f in flags), total),
    )
