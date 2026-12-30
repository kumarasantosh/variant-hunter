"""Stage 2: turn a fixed bug into a Semgrep rule, and accept it only if it passes every gate."""

import importlib.util
import json
import logging
import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from variant_hunter.db import transaction
from variant_hunter.ingest import Fix, load_fix
from variant_hunter.llm import LLM, InvalidAnswer, load_prompt
from variant_hunter.models import RuleDraft
from variant_hunter.paths import safe_join
from variant_hunter.semgrep import RuleError, normalize_rule, scan
from variant_hunter.source import Function, enclosing, functions, numbered, parse

log = logging.getLogger(__name__)

MAX_ATTEMPTS = 3
MAX_NOISE_PER_10K_LINES = 2.0
MAX_TEXT = 60_000


@dataclass(frozen=True)
class Changed:
    """A function that the fix changed, before and after."""

    file: str
    name: str
    before: Function
    after: Function | None


@dataclass(frozen=True)
class Outcome:
    advisory_id: str
    status: str
    attempts: int
    reason: str


@dataclass(frozen=True)
class SafeCode:
    folder: Path
    lines: int


# Ordinary code for the noise check: this tool's own dependencies, pinned by uv.lock.
SAFE_PACKAGES = ("click", "rich", "typer", "pydantic", "yaml", "pygments", "_pytest")


def safe_code(folder: Path) -> SafeCode:
    if not folder.exists():
        partial = folder.with_suffix(".part")
        shutil.rmtree(partial, ignore_errors=True)
        for name in SAFE_PACKAGES:
            spec = importlib.util.find_spec(name)
            if spec and spec.origin:
                shutil.copytree(Path(spec.origin).parent, partial / name)
        partial.rename(folder)
    lines = sum(len(path.read_bytes().splitlines()) for path in folder.rglob("*.py"))
    return SafeCode(folder, lines)


def _read(path: Path) -> str | None:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else None


def changed_functions(folder: Path, fix: Fix) -> list[Changed]:
    """Find the functions the fix touched. Code outside any function is left out."""
    found: dict[tuple[str, str], Changed] = {}
    for item in fix.files:
        old = _read(safe_join(folder / "before", item.path))
        new = _read(safe_join(folder / "after", item.path))
        if old is None:
            continue
        old_functions = functions(parse(old))
        new_functions = functions(parse(new)) if new is not None else []
        by_name = {function.name: function for function in new_functions}
        for line in item.old_lines:
            before = enclosing(old_functions, line)
            if before is None:
                continue
            found[item.path, before.name] = Changed(
                item.path, before.name, before, by_name.get(before.name)
            )
    return list(found.values())


def _sections(folder: Path, fix: Fix, changed: list[Changed]) -> dict[str, str]:
    advisory = fix.advisory
    sections = {
        "advisory": f"{advisory.id}\n{advisory.summary}\n\n{advisory.description}"[:8000],
        "diff": (folder / "fix.diff").read_text(encoding="utf-8")[:MAX_TEXT],
    }
    for side in ("before", "after"):
        parts = []
        for item in changed:
            span = item.before if side == "before" else item.after
            text = _read(safe_join(folder / side, item.file))
            if span is not None and text is not None:
                parts.append(f"## {item.file} {item.name}\n{numbered(text, span.start, span.end)}")
        sections[f"functions_{side}"] = "\n\n".join(parts)[:MAX_TEXT]
    return sections


def check_rule(rule: str, folder: Path, changed: list[Changed]) -> str | None:
    """Return why the rule fails, or None when it separates the old code from the fix."""
    matches = scan(rule, folder, timeout=90).matches

    def hits(side: str) -> list[str]:
        found = []
        for match in matches:
            for item in changed:
                span = item.before if side == "before" else item.after
                same_file = match.file == f"{side}/{item.file}"
                if span and same_file and span.start <= match.line <= span.end:
                    found.append(f"{item.file}:{match.line} in {item.name}")
        return found

    if not hits("before"):
        return "The rule does not match any function that the fix changed, in the old code"
    if after := hits("after"):
        return f"The rule still matches after the fix: {'; '.join(sorted(set(after))[:5])}"
    return None


def noise(rule: str, safe: SafeCode) -> float:
    """Matches per 10,000 lines of ordinary code."""
    return len(scan(rule, safe.folder, timeout=180).matches) * 10_000 / max(safe.lines, 1)


def learn_one(llm: LLM, root: Path, advisory_id: str, safe: SafeCode) -> tuple[Outcome, str, str]:
    """Returns the outcome, the pattern as JSON, and the rule."""
    folder = safe_join(root, advisory_id)
    fix = load_fix(root, advisory_id)
    try:
        changed = changed_functions(folder, fix)
    except SyntaxError as error:
        return Outcome(advisory_id, "rejected", 0, f"unparsable_source: {error}"), "", ""
    if not changed:
        reason = "no_changed_function: the fix only changed code outside existing functions"
        return Outcome(advisory_id, "rejected", 0, reason), "", ""
    sections = _sections(folder, fix, changed)
    pattern = rule = ""
    problem = ""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        data = {**sections, "rejected_rule": rule, "rejection": problem} if problem else sections
        try:
            draft = llm.ask("learn", RuleDraft, load_prompt("learn"), data)
        except InvalidAnswer as error:
            return Outcome(advisory_id, "rejected", attempt, f"invalid_answer: {error}"), "", ""
        pattern = draft.pattern.model_dump_json()
        if draft.rule_yaml is None:
            reason = f"declined: {draft.decline_reason}"
            return Outcome(advisory_id, "rejected", attempt, reason), pattern, rule
        rule = draft.rule_yaml
        try:
            clean = normalize_rule(rule, f"vh-{advisory_id.lower()}")
            problem = check_rule(clean, folder, changed) or ""
        except RuleError as error:
            problem = str(error)
        if not problem:
            rate = noise(clean, safe)
            noisy = rate > MAX_NOISE_PER_10K_LINES
            reason = f"{rate:.2f} matches per 10,000 lines of safe code"
            status = "noisy" if noisy else "accepted"
            return Outcome(advisory_id, status, attempt, reason), pattern, clean
        log.info("%s attempt %d: %s", advisory_id, attempt, problem)
    return Outcome(advisory_id, "rejected", MAX_ATTEMPTS, f"gate: {problem}"), pattern, rule


def save(conn: sqlite3.Connection, outcome: Outcome, pattern: str, rule: str) -> None:
    with transaction(conn):
        conn.execute(
            "INSERT INTO rule (id, advisory_id, pattern_json, rule_yaml, status, attempts, reason)"
            " VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET"
            " pattern_json = excluded.pattern_json, rule_yaml = excluded.rule_yaml,"
            " status = excluded.status, attempts = excluded.attempts, reason = excluded.reason",
            (
                f"vh-{outcome.advisory_id.lower()}",
                outcome.advisory_id,
                pattern or json.dumps(None),
                rule,
                outcome.status,
                outcome.attempts,
                outcome.reason,
            ),
        )


def learnable(conn: sqlite3.Connection, redo: bool = False) -> list[str]:
    """Development advisories with a saved fix and, unless redo is set, no result yet.

    Held-out advisories are never used here.
    """
    query = (
        "SELECT id FROM advisory WHERE split = 'dev' AND skip_reason IS NULL"
        " AND (? OR id NOT IN (SELECT advisory_id FROM rule)) ORDER BY id"
    )
    return [row["id"] for row in conn.execute(query, (redo,))]


def require_dev(conn: sqlite3.Connection, advisory_id: str) -> None:
    row = conn.execute(
        "SELECT split, skip_reason FROM advisory WHERE id = ?", (advisory_id,)
    ).fetchone()
    if row is None:
        raise LookupError(f"{advisory_id} has not been ingested")
    if row["split"] != "dev":
        raise PermissionError(f"{advisory_id} is held out, so rules may not be learned from it")
    if row["skip_reason"]:
        raise LookupError(f"{advisory_id} has no usable fix: {row['skip_reason']}")
