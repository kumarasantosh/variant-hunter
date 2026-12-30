"""Reads Python source with ast. Nothing here imports or runs the code."""

import ast
import warnings
from dataclasses import dataclass

MODULE = "<module>"
_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class Function:
    name: str  # dotted, such as Class.method
    start: int  # the first decorator, if there is one
    end: int


def parse(text: str) -> ast.Module:
    """Parse untrusted source. Raises SyntaxError for anything Python cannot read."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # Target code may contain invalid escapes.
        try:
            return ast.parse(text)
        except (ValueError, RecursionError, MemoryError) as error:
            raise SyntaxError(f"Could not parse the file: {error}") from error


def functions(tree: ast.Module) -> list[Function]:
    found: list[Function] = []
    pending: list[tuple[ast.AST, str]] = [(tree, "")]
    while pending:
        node, prefix = pending.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (*_FUNCTION, ast.ClassDef)):
                name = f"{prefix}{child.name}"
                if isinstance(child, _FUNCTION):
                    lines = [child.lineno, *(item.lineno for item in child.decorator_list)]
                    found.append(Function(name, min(lines), child.end_lineno or child.lineno))
                pending.append((child, f"{name}."))
            else:
                pending.append((child, prefix))
    return sorted(found, key=lambda item: (item.start, -item.end))


def enclosing(found: list[Function], line: int) -> Function | None:
    """The innermost function that contains the line."""
    inside = [item for item in found if item.start <= line <= item.end]
    return max(inside, key=lambda item: (item.start, -item.end), default=None)


def numbered(text: str, start: int, end: int) -> str:
    lines = text.splitlines()
    return "\n".join(
        f"{n:5} {lines[n - 1]}" for n in range(max(start, 1), min(end, len(lines)) + 1)
    )
