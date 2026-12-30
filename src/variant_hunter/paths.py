"""Path rules shared by every stage. This tool must not contain the bug it hunts."""

from pathlib import Path, PurePosixPath

_NOT_SOURCE = {
    "test", "tests", "testing", "doc", "docs", "example", "examples", "sample", "samples",
    "benchmark", "benchmarks", "vendor", "vendored", "_vendor", "third_party", "extern",
    "node_modules", "site-packages", "demo", "demos", "tutorial", "tutorials", "e2e",
}  # fmt: skip


class UnsafePath(ValueError):
    """An untrusted path would leave its folder."""


def safe_join(base: Path, untrusted: str) -> Path:
    """Join an untrusted relative path, refusing anything that leaves base."""
    parts = PurePosixPath(untrusted).parts
    if not parts or "\0" in untrusted or "\\" in untrusted or ".." in parts or parts[0] == "/":
        raise UnsafePath(f"Unsafe path: {untrusted!r}")
    root = base.resolve()
    target = root.joinpath(*parts).resolve()
    if target == root or not target.is_relative_to(root):
        raise UnsafePath(f"Path leaves its folder: {untrusted!r}")
    return target


def is_package_source(path: str) -> bool:
    """True for shipped Python code, false for tests, docs, examples and vendored copies."""
    pure = PurePosixPath(path)
    if pure.suffix != ".py" or any(part.lower() in _NOT_SOURCE for part in pure.parts[:-1]):
        return False
    name = pure.name
    return not (name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py")
