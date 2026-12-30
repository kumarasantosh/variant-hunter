"""Runs Semgrep on untrusted code. Semgrep only parses the code; it never runs it."""

import json
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

RULE_KEYS = {
    "id", "languages", "severity", "message", "mode", "options", "metadata", "pattern", "patterns",
    "pattern-either", "pattern-regex", "pattern-sources", "pattern-sinks", "pattern-sanitizers",
    "pattern-propagators",
}  # fmt: skip


class RuleError(Exception):
    """The rule is not one this tool will run. The message says why."""


class SemgrepError(Exception):
    """Semgrep itself failed."""


@dataclass(frozen=True)
class Match:
    rule_id: str
    file: str  # relative to the scanned folder
    line: int
    end_line: int
    message: str


@dataclass(frozen=True)
class ScanResult:
    matches: list[Match]
    errors: list[str]
    files: int


def normalize_rule(text: str, rule_id: str) -> str:
    """Check the shape of an untrusted rule and give it our own id."""
    try:
        body = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise RuleError(f"The rule is not valid YAML: {error}") from error
    rules = body.get("rules") if isinstance(body, dict) else None
    if not isinstance(rules, list) or len(rules) != 1 or not isinstance(rules[0], dict):
        raise RuleError("Expected a top-level 'rules' list with exactly one rule")
    rule = rules[0]
    if extra := set(rule) - RULE_KEYS:
        raise RuleError(f"These rule keys are not allowed: {', '.join(sorted(map(str, extra)))}")
    if rule.get("languages") != ["python"]:
        raise RuleError("The rule must have languages: [python]")
    rule["id"] = rule_id
    return yaml.safe_dump({"rules": [rule]}, sort_keys=False, allow_unicode=True)


def merge_rules(rules: Sequence[str]) -> str:
    merged = [rule for text in rules for rule in yaml.safe_load(text)["rules"]]
    return yaml.safe_dump({"rules": merged}, sort_keys=False, allow_unicode=True)


def _command(config: Path, target: Path, jobs: int, extra: Sequence[str]) -> list[str]:
    return [
        "semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
        # Target code must not be able to hide itself with a comment or an ignore file.
        "--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files",
        "--no-rewrite-rule-ids", "--timeout=10", "--timeout-threshold=0", f"--jobs={jobs}",
        "--include=*.py", *extra, f"--config={config}", str(target),
    ]  # fmt: skip


def scan(
    rules: str, target: Path, timeout: float = 300, jobs: int = 2, extra: Sequence[str] = ()
) -> ScanResult:
    """Run rules on a folder. Raises RuleError when Semgrep rejects the rules."""
    root = target.resolve()
    with tempfile.TemporaryDirectory(prefix="vh-semgrep-") as folder:
        config = Path(folder) / "rules.yaml"
        config.write_text(rules, encoding="utf-8")
        try:
            done = subprocess.run(
                _command(config, root, jobs, extra),
                capture_output=True,
                timeout=timeout,
                cwd=folder,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SemgrepError(f"Semgrep did not finish: {error}") from error
    try:
        body = json.loads(done.stdout)
    except ValueError as error:
        tail = done.stderr.decode(errors="replace")[-500:]
        raise SemgrepError(f"Semgrep exited with {done.returncode}: {tail}") from error
    problems = [
        (str(e.get("type")), str(e.get("message") or e.get("long_msg") or e.get("type")))
        for e in body["errors"]
    ]
    bad_rule = [text for kind, text in problems if "Rule" in kind or "PatternParse" in kind]
    if bad_rule:
        raise RuleError(f"Semgrep rejected the rule: {bad_rule[0][:800]}")
    if done.returncode not in (0, 1) and not body["paths"]["scanned"]:
        raise SemgrepError(f"Semgrep exited with {done.returncode}: {problems[:1]}")
    matches = [
        Match(
            rule_id=item["check_id"],
            file=Path(item["path"]).resolve().relative_to(root).as_posix(),
            line=item["start"]["line"],
            end_line=item["end"]["line"],
            message=item["extra"]["message"],
        )
        for item in body["results"]
    ]
    return ScanResult(matches, [text for _, text in problems], len(body["paths"]["scanned"]))
