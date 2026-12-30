"""Reads unified diffs."""

import re
from dataclasses import dataclass, field

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class FileDiff:
    old_path: str | None = None
    new_path: str | None = None
    removed: list[int] = field(default_factory=list)  # line numbers in the old file
    added: list[int] = field(default_factory=list)  # line numbers in the new file
    anchors: list[int] = field(default_factory=list)  # old lines next to pure additions

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""

    @property
    def size(self) -> int:
        return len(self.removed) + len(self.added)


def _name(text: str) -> str | None:
    name = text.split("\t")[0].strip()
    return None if name == "/dev/null" else name[2:] if name[:2] in ("a/", "b/") else name


def parse_diff(text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    current: FileDiff | None = None
    old = new = old_left = new_left = 0
    for line in text.splitlines():
        if old_left > 0 or new_left > 0:
            assert current is not None  # noqa: S101 - a hunk always follows a file header
            if line.startswith("-"):
                current.removed.append(old)
                old, old_left = old + 1, old_left - 1
            elif line.startswith("+"):
                current.added.append(new)
                current.anchors.append(max(old - 1, 1))
                new, new_left = new + 1, new_left - 1
            elif not line.startswith("\\"):
                old, new, old_left, new_left = old + 1, new + 1, old_left - 1, new_left - 1
        elif line.startswith("diff --git "):
            current = FileDiff()
            files.append(current)
        elif line.startswith("--- "):
            if current is None or current.old_path or current.new_path:
                current = FileDiff()
                files.append(current)
            current.old_path = _name(line[4:])
        elif line.startswith("+++ ") and current is not None:
            current.new_path = _name(line[4:])
        elif (match := _HUNK.match(line)) and current is not None:
            old, new = int(match[1]), int(match[3])
            old_left = int(match[2]) if match[2] is not None else 1
            new_left = int(match[4]) if match[4] is not None else 1
    return [item for item in files if item.path]
