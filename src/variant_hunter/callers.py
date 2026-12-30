"""Collects the code around a candidate: its function, callers, and where it is registered.

Semgrep Community Edition stops at function borders. Callers are matched by name only, so this
gives a reader or a model useful context, not proof that a call happens.
"""

import ast
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from variant_hunter.paths import is_package_source
from variant_hunter.source import Function, enclosing, functions, numbered, parse

MAX_FILE_BYTES = 1_000_000
MAX_FUNCTION_LINES = 160
PER_LEVEL = 5


@dataclass(frozen=True)
class Unit:
    file: str
    text: str
    tree: ast.Module
    functions: list[Function]


def load_units(folder: Path) -> dict[str, Unit]:
    units = {}
    for path in sorted(folder.rglob("*.py")):
        file = path.relative_to(folder).as_posix()
        if not is_package_source(file) or path.is_symlink():
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = parse(text)
            units[file] = Unit(file, text, tree, functions(tree))
        except SyntaxError:
            continue
    return units


def _short(name: str) -> str:
    """The name a caller would use. A constructor is called by its class name."""
    parts = name.split(".")
    return parts[-2] if parts[-1] == "__init__" and len(parts) > 1 else parts[-1]


def _last_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else None


def _uses(unit: Unit, name: str) -> Iterator[int]:
    for node in ast.walk(unit.tree):
        if _last_name(node) == name and isinstance(node, (ast.Name, ast.Attribute)):
            yield node.lineno


def _code(unit: Unit, function: Function, focus: int) -> str:
    start, end = function.start, function.end
    head = ""
    if end - start > MAX_FUNCTION_LINES:
        head = numbered(unit.text, start, start + 12) + "\n      ...\n"
        start = max(start + 13, focus - MAX_FUNCTION_LINES // 2)
        end = min(end, focus + MAX_FUNCTION_LINES // 4)
    return f"## {unit.file} {function.name}\n{head}{numbered(unit.text, start, end)}"


def _imports(unit: Unit) -> str:
    nodes = [n for n in unit.tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    return "\n".join(numbered(unit.text, n.lineno, n.end_lineno or n.lineno) for n in nodes)


def context(units: dict[str, Unit], file: str, line: int, levels: int = 2) -> dict[str, str]:
    """Return named sections of source text, all with real line numbers."""
    unit = units.get(file)
    if unit is None:
        raise LookupError(f"{file} could not be parsed")
    function = enclosing(unit.functions, line)
    if function is None:
        near = numbered(unit.text, line - 25, line + 10)
        return {"function": f"## {file} <module>\n{near}", "imports": _imports(unit)}
    sections = {"function": _code(unit, function, line), "imports": _imports(unit)}
    seen = {(file, function.name)}
    wanted = [_short(function.name)]
    for level in range(1, levels + 1):
        found: list[str] = []
        following: list[str] = []
        mentions: list[str] = []
        for name in wanted:
            # Look in the same file first: it is the most likely caller.
            for other in sorted(units.values(), key=lambda u: (u.file != file, u.file)):
                for used in _uses(other, name):
                    caller = enclosing(other.functions, used)
                    if caller is None:
                        if len(mentions) < PER_LEVEL * 2:
                            mentions.append(f"{other.file}\n{numbered(other.text, used, used)}")
                        continue
                    if (other.file, caller.name) in seen or len(found) >= PER_LEVEL:
                        continue
                    seen.add((other.file, caller.name))
                    found.append(_code(other, caller, used))
                    following.append(_short(caller.name))
        if found:
            sections[f"callers_level_{level}"] = "\n\n".join(found)
        if mentions:
            sections[f"module_level_uses_{level}"] = "\n".join(mentions)
        wanted = following
        if not wanted:
            break
    return sections
