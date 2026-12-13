import tarfile
from io import BytesIO

import pytest

from conftest import Member, clean, finding, tar_bytes, zip_bytes, zip_names
from unpackguard import AuditPolicy, audit_archive, paths


@pytest.mark.parametrize(
    "name",
    [
        "bad\nline",
        "tab\there",
        "x\x7f",
        "CON",
        "dir/NUL.txt",
        "COM1",
        "lpt2.ini",
        "file.",
        "dir /file",
        "file:ads",
        "dir/a?b",
    ],
)
@pytest.mark.parametrize("fmt", ["zip", "tar"])
def test_illegal_spelling(name: str, fmt: str) -> None:
    data = zip_bytes([(name, b"")]) if fmt == "zip" else tar_bytes(Member(name))
    report = audit_archive(BytesIO(data))
    assert finding(report, "FS-001").member == name
    assert not report.passed


def test_embedded_nul() -> None:
    name = b"file\0.txt"
    report = audit_archive(BytesIO(zip_names(name, name)))
    assert finding(report, "FS-001").member == name.decode()


@pytest.mark.parametrize("fmt", ["zip", "tar"])
def test_depth(fmt: str) -> None:
    data = zip_bytes([("a/b/c", b"")]) if fmt == "zip" else tar_bytes(Member("a/b/c"))
    clean(audit_archive(BytesIO(data), policy=AuditPolicy(max_path_depth=3)))
    report = audit_archive(BytesIO(data), policy=AuditPolicy(max_path_depth=2))
    assert finding(report, "FS-001").member == "a/b/c"
    finding(report, "ZIP-005" if fmt == "zip" else "TAR-008")
    assert not report.complete
    assert not report.passed


@pytest.mark.parametrize(
    ("first", "second", "platform"),
    [
        ("Doc", "doc", "windows"),
        ("Dir/a", "dir/b", "windows"),
        ("café", "cafe\u0301", "macos"),
        ("a/b", r"a\b", "exact"),
        ("a", "a/b", "exact"),
        ("a/b", "a", "exact"),
        ("a", "a/", "exact"),
        ("file", "./file", "exact"),
    ],
)
def test_alias(first: str, second: str, platform: str) -> None:
    report = audit_archive(BytesIO(zip_bytes([(first, b""), (second, b"")])))
    issue = finding(report, "FS-002")
    assert (issue.ordinal, issue.member) == (1, second)
    assert dict(issue.evidence) == {"platform": platform, "other": first}


def test_duplicate_tar() -> None:
    data = tar_bytes(Member("same", b"x"), Member("same", b"y"))
    assert finding(audit_archive(BytesIO(data)), "FS-002").ordinal == 1


def test_implicit_then_explicit_directory() -> None:
    clean(
        audit_archive(BytesIO(zip_bytes([("dir/COM10", b""), ("dir/", b""), ("dir/console", b"")])))
    )


def test_path_index_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paths, "_MAX_PATH_NODES", 3)
    report = audit_archive(BytesIO(zip_bytes([("a", b""), ("b", b"")])))
    assert not report.complete
    assert "Path index" in finding(report, "ZIP-005").message


@pytest.mark.parametrize("target", ["a/b", "a/b/c"])
def test_link_depth_limits(target: str) -> None:
    data = tar_bytes(Member("dir/link", kind=tarfile.SYMTYPE, link=target))
    report = audit_archive(BytesIO(data), policy=AuditPolicy(max_path_depth=2))
    assert not report.complete
    assert "depth" in finding(report, "TAR-008").message
