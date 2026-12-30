"""Downloads source packages from PyPI and unpacks them without trusting their contents."""

import gzip
import hashlib
import io
import json
import re
import shutil
import sqlite3
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from variant_hunter.db import transaction
from variant_hunter.http import Client, FetchError
from variant_hunter.paths import UnsafePath, safe_join

MAX_FILES = 20_000
MAX_BYTES = 200_000_000
NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.!+_-]*$")
_REPO = re.compile(r"^https?://(?:www\.)?(github\.com|gitlab\.com)/([\w.-]+)/([\w.-]+)")


class CorpusError(Exception):
    """The package cannot be used. The message is the recorded reason."""


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    sha256: str
    source_url: str
    repo_url: str | None


def canonical(name: str) -> str:
    if not NAME.match(name):
        raise CorpusError(f"invalid_name: {name!r}")
    return re.sub(r"[-_.]+", "-", name).lower()


def split_spec(spec: str) -> tuple[str, str | None]:
    """Read 'name' or 'name==version'."""
    name, found, version = spec.strip().partition("==")
    if found and not VERSION.match(version):
        raise CorpusError(f"invalid_version: {version!r}")
    return canonical(name), version or None


def package_folder(root: Path, name: str, version: str) -> Path:
    return safe_join(root, f"{canonical(name)}/{version}")


def _repo_url(info: dict[str, Any]) -> str | None:
    links = [*(info.get("project_urls") or {}).values(), info.get("home_page")]
    for link in links:
        if match := _REPO.match(link or ""):
            repo = match[3].removesuffix(".git")
            return f"https://{match[1]}/{match[2]}/{repo}"
    return None


def choose_source(body: dict[str, Any]) -> tuple[Package, int]:
    """Pick the source archive. Returns the package and its download size."""
    files = [item for item in body["urls"] if item["packagetype"] == "sdist"]
    usable = [f for f in files if f["filename"].endswith((".tar.gz", ".tgz", ".zip"))]
    if not usable:
        raise CorpusError("no_source_archive")
    chosen = min(usable, key=lambda item: item["filename"].endswith(".zip"))
    info = body["info"]
    if not VERSION.match(info["version"]):
        raise CorpusError(f"invalid_version: {info['version']!r}")
    package = Package(
        name=canonical(info["name"]),
        version=info["version"],
        sha256=chosen["digests"]["sha256"],
        source_url=chosen["url"],
        repo_url=_repo_url(info),
    )
    return package, int(chosen["size"])


class _Limited(io.RawIOBase):
    """Stops a small archive from expanding into a huge one."""

    def __init__(self, stream: gzip.GzipFile, limit: int) -> None:
        self.stream = stream
        self.left = limit

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size < 0 or size > self.left:
            raise CorpusError("archive_too_large")
        data = self.stream.read(size)
        self.left -= len(data)
        return data


def _extract_tar(data: bytes, target: Path) -> None:
    # Headers and padding count too, so allow some room above the file limit.
    count = total = 0
    with (
        gzip.GzipFile(fileobj=io.BytesIO(data)) as unpacked,
        tarfile.open(fileobj=_Limited(unpacked, MAX_BYTES * 2), mode="r|") as archive,
    ):
        for member in archive:
            count += 1
            total += member.size
            if count > MAX_FILES or total > MAX_BYTES:
                raise CorpusError("archive_too_large")
            # The filter refuses absolute paths, "..", devices and links that leave the folder.
            checked = tarfile.data_filter(member, str(target))
            if checked.isdir() or checked.isreg():
                archive.extract(member, target, filter="data")


def _extract_zip(data: bytes, target: Path) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        if len(members) > MAX_FILES or sum(item.file_size for item in members) > MAX_BYTES:
            raise CorpusError("archive_too_large")
        left = MAX_BYTES
        for item in members:
            if item.is_dir():
                continue
            path = safe_join(target, item.filename)
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(item) as source:
                content = source.read(left + 1)  # The declared size may be a lie.
            left -= len(content)
            if left < 0:
                raise CorpusError("archive_too_large")
            path.write_bytes(content)


def extract(data: bytes, filename: str, target: Path) -> None:
    """Unpack into a new folder, all or nothing. A single top folder is removed."""
    partial = target.with_name(target.name + ".part")
    shutil.rmtree(partial, ignore_errors=True)
    partial.mkdir(parents=True)
    try:
        if filename.endswith(".zip"):
            _extract_zip(data, partial)
        else:
            _extract_tar(data, partial)
        items = list(partial.iterdir())
        top = items[0] if len(items) == 1 and items[0].is_dir() else partial
        shutil.rmtree(target, ignore_errors=True)
        top.rename(target)
    except (
        UnsafePath, tarfile.TarError, zipfile.BadZipFile, OSError, EOFError, RuntimeError,
        NotImplementedError,
    ) as error:  # fmt: skip
        raise CorpusError(f"unsafe_or_broken_archive: {error}") from error
    finally:
        shutil.rmtree(partial, ignore_errors=True)


def fetch(client: Client, root: Path, spec: str) -> Package:
    """Download one package, check its hash and unpack it."""
    name, version = split_spec(spec)
    path = f"{name}/{version}" if version else name
    try:
        body = json.loads(client.get(f"https://pypi.org/pypi/{path}/json").body)
        package, size = choose_source(body)
        folder = package_folder(root, package.name, package.version)
        if folder.exists():
            return package
        if size > client.max_bytes:
            raise CorpusError("download_too_large")
        data = client.get(package.source_url).body
    except FetchError as error:
        raise CorpusError(f"download_failed: {error}") from error
    if hashlib.sha256(data).hexdigest() != package.sha256:
        raise CorpusError("hash_mismatch")
    extract(data, package.source_url, folder)
    return package


def save(conn: sqlite3.Connection, package: Package) -> int:
    with transaction(conn):
        conn.execute(
            "INSERT INTO package (name, version, sha256, source_url, repo_url)"
            " VALUES (?, ?, ?, ?, ?) ON CONFLICT (name, version) DO NOTHING",
            (package.name, package.version, package.sha256, package.source_url, package.repo_url),
        )
    row = conn.execute(
        "SELECT id FROM package WHERE name = ? AND version = ?", (package.name, package.version)
    ).fetchone()
    return int(row["id"])
