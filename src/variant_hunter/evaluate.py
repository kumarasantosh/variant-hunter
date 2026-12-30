"""Stage 7: the held-out evaluation.

The rule-level eval needs no model: for each held-out advisory it scans the vulnerable version
and the fixed version and asks whether a rule fires. A good rule set fires on the vulnerable
version (a true positive) and stays silent on the fixed one (no false positive). The learned
rules are compared against a plain hand-written baseline rule on the same packages. The held-out
split and the pass target are fixed before any measurement and are not changed here.
"""

import json
import math
from dataclasses import dataclass
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from variant_hunter import corpus, scan
from variant_hunter.http import Client, FetchError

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
    vulnerable_hit: bool
    fixed_hit: bool


def rule_eval(client: Client, root: Path, rules: str, target: Target) -> Flags:
    """Scan both versions with one rule set and record whether each is flagged."""
    hits: dict[str, bool] = {}
    for version in (target.vulnerable, target.fixed):
        corpus.fetch(client, root, f"{target.package}=={version}")
        folder = corpus.package_folder(root, target.package, version)
        result = scan.scan_package(target.package, folder, rules)
        hits[version] = bool(result.candidates)
    return Flags(target.advisory_id, target.package, hits[target.vulnerable], hits[target.fixed])


def evaluate_all(
    client: Client, root: Path, learned: str, baseline: str, chosen: list[Target]
) -> tuple[list[Flags], list[Flags], list[str]]:
    """Run both rule sets over every target, skipping any whose versions cannot be fetched."""
    learned_flags: list[Flags] = []
    baseline_flags: list[Flags] = []
    skips: list[str] = []
    for target in chosen:
        try:
            learned_flags.append(rule_eval(client, root, learned, target))
            baseline_flags.append(rule_eval(client, root, baseline, target))
        except (corpus.CorpusError, FetchError) as error:
            learned_flags = [f for f in learned_flags if f.advisory_id != target.advisory_id]
            skips.append(f"{target.package} ({target.advisory_id}): {error}")
    return learned_flags, baseline_flags, skips


@dataclass(frozen=True)
class Scorecard:
    name: str
    detection: Band  # vulnerable versions flagged
    false_positive: Band  # fixed versions flagged
    flags: list[Flags]


def score(name: str, flags: list[Flags]) -> Scorecard:
    detected = sum(f.vulnerable_hit for f in flags)
    false_pos = sum(f.fixed_hit for f in flags)
    return Scorecard(
        name,
        wilson(detected, len(flags)),
        wilson(false_pos, len(flags)),
        flags,
    )
