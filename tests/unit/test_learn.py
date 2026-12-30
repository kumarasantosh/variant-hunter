import json
from pathlib import Path

import pytest

from variant_hunter.config import LLMConfig
from variant_hunter.db import connect
from variant_hunter.ingest import Advisory, Affected, ChangedFile, Fix
from variant_hunter.learn import (
    Outcome,
    SafeCode,
    changed_functions,
    learn_one,
    learnable,
    require_dev,
    save,
)
from variant_hunter.llm import LLM
from variant_hunter.llm.fake import FakeProvider
from variant_hunter.semgrep import RuleError, normalize_rule, scan
from variant_hunter.source import enclosing, functions, parse

OLD = """import os


def load(root, name):
    with open(os.path.join(root, name)) as f:
        return f.read()


def other(root, name):
    return open(os.path.join(root, name)).read()
"""
NEW = OLD.replace(
    "    with open",
    "    if os.path.basename(name) != name:\n        raise ValueError(name)\n    with open",
)
GOOD = """rules:
  - id: anything
    languages: [python]
    severity: WARNING
    message: joined path is opened
    patterns:
      - pattern: open(os.path.join($A, $B), ...)
      - pattern-not-inside: |
          def $F(...):
              ...
              if <... os.path.basename(...) ...>:
                  ...
              ...
"""
TOO_WIDE = GOOD[: GOOD.index("    patterns:")] + "    pattern: open(...)\n"
NO_MATCH = GOOD[: GOOD.index("    patterns:")] + "    pattern: nothing_like_this(...)\n"
PATTERN = {
    "root_cause": "r", "sources": [], "sinks": [], "missing_check": "m", "safe_patterns": [],
}  # fmt: skip


def draft(rule: str | None, reason: str | None = None) -> str:
    return json.dumps({"pattern": PATTERN, "rule_yaml": rule, "decline_reason": reason})


@pytest.fixture
def root(tmp_path: Path) -> Path:
    folder = tmp_path / "advisories" / "GHSA-1"
    for side, text in (("before", OLD), ("after", NEW)):
        (folder / side / "pkg").mkdir(parents=True)
        (folder / side / "pkg" / "a.py").write_text(text)
    (folder / "fix.diff").write_text("diff")
    advisory = Advisory(
        id="GHSA-1", cve_id=None, summary="s", description="d", published_at="2026-01-01",
        affected=[Affected(package="p", vulnerable_range=None, first_patched=None)], commits=[],
    )  # fmt: skip
    files = [ChangedFile(path="pkg/a.py", old_lines=[4], new_lines=[5, 6])]
    fix = Fix(advisory=advisory, repo="o/r", sha="abc", files=files)
    (folder / "fix.json").write_text(fix.model_dump_json())
    return folder.parent


@pytest.fixture
def safe(tmp_path: Path) -> SafeCode:
    (tmp_path / "safe").mkdir()
    (tmp_path / "safe" / "a.py").write_text("x = open('fixed')\n")
    return SafeCode(tmp_path / "safe", 10_000)


def llm(tmp_path: Path, *answers: str) -> tuple[LLM, FakeProvider]:
    provider = FakeProvider(answers)
    return LLM(provider, LLMConfig(), tmp_path / "db", tmp_path / "cache"), provider


def test_functions_use_dotted_names_and_innermost_match() -> None:
    found = functions(parse("class A:\n  @d\n  def f(self):\n    def g():\n      pass\n"))
    assert [(item.name, item.start) for item in found] == [("A.f", 2), ("A.f.g", 4)]
    inner = enclosing(found, 5)
    assert inner is not None
    assert inner.name == "A.f.g"
    assert enclosing(found, 1) is None


def test_changed_functions(root: Path) -> None:
    fix = Fix.model_validate_json((root / "GHSA-1" / "fix.json").read_text())
    assert [item.name for item in changed_functions(root / "GHSA-1", fix)] == ["load"]


def test_good_rule_is_accepted(root: Path, safe: SafeCode, tmp_path: Path) -> None:
    client, _ = llm(tmp_path, draft(GOOD))
    outcome, _, rule = learn_one(client, root, "GHSA-1", safe)
    assert (outcome.status, outcome.attempts) == ("accepted", 1)
    assert "id: vh-ghsa-1" in rule


def test_failures_are_sent_back_and_then_fixed(root: Path, safe: SafeCode, tmp_path: Path) -> None:
    client, provider = llm(tmp_path, draft(TOO_WIDE), draft(NO_MATCH), draft(GOOD))
    outcome, _, _ = learn_one(client, root, "GHSA-1", safe)
    assert (outcome.status, outcome.attempts) == ("accepted", 3)
    assert "still matches after the fix" in provider.requests[1].user
    assert "does not match any function" in provider.requests[2].user


def test_three_failures_are_rejected_with_the_reason(
    root: Path, safe: SafeCode, tmp_path: Path
) -> None:
    client, _ = llm(tmp_path, *[draft(TOO_WIDE + f"    metadata: {{n: {n}}}\n") for n in range(3)])
    outcome, _, _ = learn_one(client, root, "GHSA-1", safe)
    assert (outcome.status, outcome.attempts) == ("rejected", 3)
    assert "still matches" in outcome.reason


def test_a_match_elsewhere_in_the_file_does_not_count(
    root: Path, safe: SafeCode, tmp_path: Path
) -> None:
    only_other = GOOD[: GOOD.index("    patterns:")] + "    pattern: open(...).read()\n"
    client, _ = llm(
        tmp_path, *[draft(only_other + f"    metadata: {{n: {n}}}\n") for n in range(3)]
    )
    assert "does not match any function" in learn_one(client, root, "GHSA-1", safe)[0].reason


def test_decline_keeps_its_reason(root: Path, safe: SafeCode, tmp_path: Path) -> None:
    client, _ = llm(tmp_path, draft(None, "crosses functions"))
    outcome, _, _ = learn_one(client, root, "GHSA-1", safe)
    assert (outcome.status, outcome.reason) == ("rejected", "declined: crosses functions")


def test_wide_rule_is_marked_noisy(root: Path, safe: SafeCode, tmp_path: Path) -> None:
    (safe.folder / "b.py").write_text("import os\nopen(os.path.join(a, b))\n" * 5)
    client, _ = llm(tmp_path, draft(GOOD))
    assert learn_one(client, root, "GHSA-1", safe)[0].status == "noisy"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("rules: [", "not valid YAML"),
        ("rules: []", "exactly one rule"),
        (GOOD + "    fix: x\n", "not allowed"),
        (GOOD.replace("[python]", "[generic]"), "languages"),
        ("rules: [!!python/object/apply:os.system ['id']]", "not valid YAML"),
    ],
)
def test_unsafe_or_odd_rules_are_refused(text: str, message: str) -> None:
    with pytest.raises(RuleError, match=message):
        normalize_rule(text, "x")


def test_semgrep_errors_become_rule_errors(tmp_path: Path) -> None:
    broken = normalize_rule(GOOD.replace("open(os.path.join($A, $B), ...)", "'def ('"), "x")
    with pytest.raises(RuleError, match="Semgrep rejected"):
        scan(broken, tmp_path)


def test_target_cannot_hide_from_the_scan(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / ".semgrepignore").write_text("*\n")
    (tmp_path / "tests" / "a.py").write_text("import os\nopen(os.path.join(a, b))  # nosemgrep\n")
    assert len(scan(GOOD, tmp_path).matches) == 1


def test_held_out_advisories_are_refused(tmp_path: Path) -> None:
    conn = connect(tmp_path / "db")
    conn.execute(
        "INSERT INTO advisory (id, package, published_at, split) VALUES ('H', 'p', 'd', 'heldout')"
    )
    with pytest.raises(PermissionError, match="held out"):
        require_dev(conn, "H")
    with pytest.raises(LookupError):
        require_dev(conn, "missing")
    conn.close()


def test_finished_advisories_are_skipped_unless_asked(tmp_path: Path) -> None:
    conn = connect(tmp_path / "vh.db")
    for name, split in (("A", "dev"), ("B", "dev"), ("C", "heldout")):
        conn.execute(
            "INSERT INTO advisory (id, package, published_at, split) VALUES (?, 'p', '2026', ?)",
            (name, split),
        )
    save(conn, Outcome("A", "rejected", 1, "declined: x"), "", "")
    assert learnable(conn) == ["B"]
    assert learnable(conn, redo=True) == ["A", "B"]
