import os
import tarfile
import tempfile
import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock

import pytest

from conftest import MODULE, Member, clean, finding, tar_bytes, wheel, zip_bytes, zip_names
from unpackguard import AuditPolicy, Severity, audit_archive, audit_path, safe_extract
from unpackguard.cli import main
from unpackguard.engine import _publish
from unpackguard.models import ArchiveEntry, ArchiveFormatError, DestinationError, Scan, ScanPlan


@pytest.fixture
def root(tmp_path: Path) -> Path:
    # macOS may place the system temporary directory below a symlink.
    return tmp_path.resolve()


def make_link(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
            pytest.skip("Creating Windows symlinks requires Developer Mode or privilege")
        raise


@pytest.mark.parametrize(
    ("data", "name", "expected"),
    [
        (
            tar_bytes(Member("dir", kind=tarfile.DIRTYPE), Member("dir/file", b"tar")),
            "dir/file",
            b"tar",
        ),
        (zip_bytes([("dir/", b""), ("dir/file", b"zip")], streamed=True), "dir/file", b"zip"),
        (wheel(), MODULE, b"value = 1\n"),
    ],
    ids=["tar", "zip", "wheel"],
)
def test_atomic_publication(
    root: Path, monkeypatch: pytest.MonkeyPatch, data: bytes, name: str, expected: bytes
) -> None:
    dest = root / "dest"
    rename = os.rename
    calls: list[Path] = []

    def observe(stage: Path, target: Path) -> None:
        assert target == dest
        assert not dest.exists()
        assert stage.parent == root
        assert (stage / name).read_bytes() == expected
        calls.append(stage)
        rename(stage, target)

    monkeypatch.setattr(os, "rename", observe)
    report = safe_extract(BytesIO(data), dest)
    clean(report)
    assert report.published
    assert len(calls) == 1
    assert list(root.iterdir()) == [dest]
    assert (dest / name).read_bytes() == expected


@pytest.mark.parametrize(
    ("data", "rule"),
    [
        (tar_bytes(Member("first"), Member("../outside", b"changed")), "TAR-001"),
        (zip_bytes([("first", b"ok"), ("../outside", b"changed")]), "ZIP-001"),
        (tar_bytes(Member("link", kind=tarfile.SYMTYPE, link=".")), "TAR-002"),
        (tar_bytes(Member("hard", kind=tarfile.LNKTYPE, link="../outside")), "TAR-004"),
        (tar_bytes(Member("pipe", kind=tarfile.FIFOTYPE)), "TAR-005"),
        (zip_bytes([("link", b"../outside")], symlinks=("link",)), "ZIP-004"),
        (zip_names(b"name", b"file"), "ZIP-002"),
        (zip_bytes([("a", b""), ("A", b"")]), "FS-002"),
        (zip_bytes([("a", b""), ("a", b"")]), "ZIP-003"),
        (zip_bytes([("CON", b"")]), "FS-001"),
    ],
    ids=[
        "tar",
        "zip",
        "internal-link",
        "hard-link",
        "fifo",
        "zip-link",
        "headers",
        "alias",
        "duplicate",
        "device",
    ],
)
@pytest.mark.parametrize("threshold", [Severity.HIGH, Severity.CRITICAL])
def test_refuse_before_staging(
    root: Path, monkeypatch: pytest.MonkeyPatch, data: bytes, rule: str, threshold: Severity
) -> None:
    outside = root / "outside"
    outside.write_bytes(b"unchanged")
    dest = root / "dest"
    stage = Mock(side_effect=AssertionError("attempted staging"))
    monkeypatch.setattr(tempfile, "mkdtemp", stage)
    policy = AuditPolicy(fail_on=threshold, severity_overrides=((rule, Severity.INFO),))
    report = safe_extract(BytesIO(data), dest, policy=policy)
    assert finding(report, rule).severity == Severity.CRITICAL
    assert not report.passed
    assert not report.published
    stage.assert_not_called()
    assert not dest.exists()
    assert list(root.iterdir()) == [outside]
    assert outside.read_bytes() == b"unchanged"


def test_incomplete_scan_never_published(root: Path) -> None:
    policy = AuditPolicy(max_entry_count=0, fail_on=Severity.CRITICAL)
    data = zip_bytes([("file", b"x")])
    report = audit_archive(BytesIO(data), policy=policy)
    assert report.max_severity == Severity.HIGH
    assert not report.passed
    assert not safe_extract(BytesIO(data), root / "dest", policy=policy).published
    assert not list(root.iterdir())


def test_existing_destination(root: Path) -> None:
    dest = root / "dest"
    dest.mkdir()
    sentinel = dest / "file"
    sentinel.write_bytes(b"original")
    with pytest.raises(DestinationError, match="exists"):
        safe_extract(BytesIO(tar_bytes(Member("file", b"changed"))), dest)
    assert sentinel.read_bytes() == b"original"


def test_symlink_parent(root: Path) -> None:
    real = root / "real"
    real.mkdir()
    make_link(root / "alias", real)
    with pytest.raises(DestinationError, match="Unsafe directory"):
        safe_extract(BytesIO(wheel()), root / "alias" / "dest")
    assert not list(real.iterdir())


def test_rename_failure(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(stage: Path, target: Path) -> None:
        assert (stage / MODULE).is_file()
        raise OSError("publication failed")

    monkeypatch.setattr(os, "rename", fail)
    with pytest.raises(DestinationError, match="publication failed"):
        safe_extract(BytesIO(wheel()), root / "dest")
    assert not list(root.iterdir())


@pytest.mark.parametrize("fmt", ["tar", "zip"])
def test_source_swap(root: Path, monkeypatch: pytest.MonkeyPatch, fmt: str) -> None:
    def archive(payload: bytes) -> bytes:
        return (
            tar_bytes(Member("file", payload)) if fmt == "tar" else zip_bytes([("file", payload)])
        )

    source = root / ("archive." + fmt)
    source.write_bytes(archive(b"before"))
    replacement = root / "replacement"
    replacement.write_bytes(archive(b"after!"))
    mkdtemp = tempfile.mkdtemp

    def swap(*, dir: Path, prefix: str) -> str:
        replacement.replace(source)
        return mkdtemp(dir=dir, prefix=prefix)

    monkeypatch.setattr(tempfile, "mkdtemp", swap)
    dest = root / "dest"
    assert safe_extract(source, dest).published
    assert not replacement.exists()
    assert (dest / "file").read_bytes() == b"before"


def test_discovery(root: Path) -> None:
    sub = root / "nested"
    sub.mkdir()
    (root / "ignore.txt").write_bytes(b"garbage")
    (root / "z.ZIP").write_bytes(zip_bytes([]))
    (sub / "a.tar").write_bytes(tar_bytes(Member("a")))
    assert [r.source for r in audit_path(root)] == [str(sub / "a.tar"), str(root / "z.ZIP")]
    assert audit_path(root, recursive=False) == audit_path(root / "z.ZIP")


def test_skip_symlinks(root: Path) -> None:
    archives = root / "archives"
    archives.mkdir()
    target = root / "file.tar"
    target.write_bytes(tar_bytes(Member("x")))
    make_link(archives / "alias.tar", target)
    make_link(archives / "dir", root)
    assert audit_path(archives) == ()
    for path in (archives / "alias.tar", archives / "dir", root / "missing"):
        with pytest.raises(ArchiveFormatError):
            audit_path(path)
        assert main(["audit", str(path)]) == 2


def test_walk_error(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocked = root / "private"
    blocked.mkdir()
    scandir = os.scandir

    def deny_access(path: str) -> object:
        if Path(path) == blocked:
            raise PermissionError("unreadable directory")
        return scandir(path)

    monkeypatch.setattr(os, "scandir", deny_access)
    assert audit_path(root, recursive=False) == ()
    with pytest.raises(ArchiveFormatError, match="unreadable directory"):
        audit_path(root)
    assert main(["audit", str(root)]) == 2


@pytest.mark.parametrize("data", [b"invalid", tar_bytes(Member("a"))])
def test_malformed_or_incompatible(root: Path, data: bytes) -> None:
    path = root / "broken.zip"
    path.write_bytes(data)
    with pytest.raises(ArchiveFormatError, match=r"broken\.zip"):
        safe_extract(path, root / "dest")
    assert list(root.iterdir()) == [path]


def test_invalid_sources() -> None:
    with pytest.raises(ArchiveFormatError, match="binary"):
        audit_archive(Mock(read=Mock(return_value="text")))
    with pytest.raises(ArchiveFormatError, match="compression"):
        audit_archive(BytesIO(tar_bytes(Member("file"))), format_hint="tar.gz")
    buf = BytesIO(tar_bytes(Member("file")))
    with zipfile.ZipFile(buf, "a") as archive:
        archive.writestr("file", b"")
    with pytest.raises(ArchiveFormatError, match="Ambiguous"):
        audit_archive(BytesIO(buf.getvalue()))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires FIFO support")
def test_special_input(root: Path) -> None:
    fifo = root / "pipe.zip"
    os.mkfifo(fifo)
    with pytest.raises(ArchiveFormatError, match="file or directory"):
        audit_path(fifo)
    assert not audit_path(root)


@pytest.mark.parametrize(
    ("kind", "data", "message"),
    [
        ("symlink", b"", "Invalid extraction"),
        ("file", b"", "Incomplete file"),
        ("file", b"ab", "copy length"),
        ("file", b"a", "Output limit"),
    ],
)
def test_inconsistent_plan_cleanup(root: Path, kind: str, data: bytes, message: str) -> None:
    entry = ArchiveEntry(0, "file", "file", kind, 1, 1, 0, 0, 0)
    plan = ScanPlan((entry,), lambda _: iter([data]))
    scan = Scan(AuditPolicy(max_total_bytes=0), "test", True)
    with pytest.raises(DestinationError, match=message):
        _publish(root / "dest", plan, scan)
    assert not list(root.iterdir())
