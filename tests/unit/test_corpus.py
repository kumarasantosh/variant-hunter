import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from variant_hunter import corpus
from variant_hunter.corpus import CorpusError, extract, fetch, split_spec
from variant_hunter.http import Client, Response


def tar(*members: tuple[str, bytes | str]) -> bytes:
    """Bytes are a file. Text is the target of a symbolic link."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in members:
            info = tarfile.TarInfo(name)
            if isinstance(content, str):
                info.type, info.linkname = tarfile.SYMTYPE, content
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def make_zip(name: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, b"x")
    return buffer.getvalue()


def test_extract_removes_the_top_folder(tmp_path: Path) -> None:
    extract(tar(("pkg-1/pkg/a.py", b"x = 1\n")), "pkg-1.tar.gz", tmp_path / "out")
    assert (tmp_path / "out" / "pkg" / "a.py").read_text() == "x = 1\n"
    assert [path.name for path in tmp_path.iterdir()] == ["out"]


@pytest.mark.parametrize("name", ["../evil.py", "/tmp/evil.py", "a/../../evil.py"])
def test_escaping_names_are_refused(tmp_path: Path, name: str) -> None:
    root = tmp_path / "corpus"
    for data, file in ((tar((name, b"x")), "p.tar.gz"), (make_zip(name), "p.zip")):
        if name.startswith("/") and file.endswith("gz"):
            continue  # Covered below: tarfile makes absolute names relative.
        with pytest.raises(CorpusError):
            extract(data, file, root / "out")
    assert not list(tmp_path.rglob("evil.py"))


def test_absolute_tar_name_stays_inside(tmp_path: Path) -> None:
    extract(tar(("/abs/evil.py", b"x")), "p.tar.gz", tmp_path / "out")
    assert [p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("evil.py")] == [
        "out/evil.py"
    ]


def test_links_out_of_the_folder_are_refused_and_others_are_skipped(tmp_path: Path) -> None:
    with pytest.raises(CorpusError):
        extract(tar(("p/link", "../../../etc/passwd")), "p.tar.gz", tmp_path / "bad")
    extract(tar(("p/a.py", b"x"), ("p/link.py", "a.py")), "p.tar.gz", tmp_path / "good")
    assert [path.name for path in (tmp_path / "good").iterdir()] == ["a.py"]


def test_size_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(corpus, "MAX_BYTES", 20_000)
    with pytest.raises(CorpusError, match="too_large"):
        extract(tar(("p/a", b"0" * 30_000)), "p.tar.gz", tmp_path / "a")
    # A long-name header is read into memory before any member is seen.
    header = tarfile.TarInfo("x")
    header.type, header.size = tarfile.GNUTYPE_LONGNAME, 10_000_000
    bomb = gzip.compress(header.tobuf(tarfile.GNU_FORMAT) + b"a" * 10_000_000)
    with pytest.raises(CorpusError, match="too_large"):
        extract(bomb, "p.tar.gz", tmp_path / "b")
    monkeypatch.setattr(corpus, "MAX_FILES", 1)
    with pytest.raises(CorpusError, match="too_large"):
        extract(tar(("p/a", b"1"), ("p/b", b"2")), "p.tar.gz", tmp_path / "c")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("spec", ["../x", "a/b", "", "x==../1", "x==/1"])
def test_unsafe_specs_are_refused(spec: str) -> None:
    with pytest.raises(CorpusError):
        split_spec(spec)


def test_names_are_normalized() -> None:
    assert split_spec("My_Pkg.Name==1.0") == ("my-pkg-name", "1.0")


class FakeClient(Client):
    def __init__(self, folder: Path, data: bytes, sha256: str) -> None:
        super().__init__(folder)
        self.data = data
        source = {
            "packagetype": "sdist", "filename": "p-1.tar.gz", "size": len(data),
            "url": "https://files.pythonhosted.org/p-1.tar.gz", "digests": {"sha256": sha256},
        }  # fmt: skip
        links = {"Source": "https://github.com/o/p.git"}
        info = {"name": "P", "version": "1", "project_urls": links}
        self.meta = json.dumps({"info": info, "urls": [source]}).encode()

    def get(self, url: str, fresh: bool = False) -> Response:
        return Response(self.meta if url.endswith("/json") else self.data)


def test_fetch_checks_the_hash(tmp_path: Path) -> None:
    data = tar(("p-1/p.py", b"x"))
    good = FakeClient(tmp_path, data, hashlib.sha256(data).hexdigest())
    package = fetch(good, tmp_path / "corpus", "p")
    assert (package.name, package.repo_url) == ("p", "https://github.com/o/p")
    assert (tmp_path / "corpus" / "p" / "1" / "p.py").exists()
    with pytest.raises(CorpusError, match="hash_mismatch"):
        fetch(FakeClient(tmp_path, data, "0" * 64), tmp_path / "other", "p")
    assert not (tmp_path / "other").exists()
