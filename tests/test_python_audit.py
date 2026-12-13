from io import BytesIO
from pathlib import Path

import pytest

from conftest import (
    DIST,
    METADATA,
    MODULE,
    RECORD,
    Member,
    clean,
    finding,
    record_bytes,
    sdist,
    tar_bytes,
    wheel,
    wheel_files,
    zip_bytes,
)
from unpackguard import AuditPolicy, Severity, audit_archive


def test_wheel(tmp_path: Path) -> None:
    path = tmp_path / "demo-1.0-py3-none-any.whl"
    files = wheel_files()
    record = record_bytes(files)
    assert b'"demo/a,b.txt",sha256=' in record
    assert record.endswith(RECORD.encode() + b",,\r\n")
    assert b".jws" not in record
    path.write_bytes(wheel(files))
    report = audit_archive(path)
    clean(report)
    assert report.entry_count == len(files) + 2


def test_sdist(tmp_path: Path) -> None:
    path = tmp_path / "demo-1.0.tar.gz"
    path.write_bytes(sdist())
    clean(audit_archive(path))


@pytest.mark.parametrize(
    ("fault", "message"),
    [
        ("hash", "Incorrect RECORD digest"),
        ("size", "Incorrect RECORD size"),
        ("ghost", "row for absent file"),
        ("missing", "File missing from RECORD"),
        ("duplicate", "Duplicate RECORD row"),
        ("csv", "Invalid UTF-8 CSV"),
        ("columns", "three RECORD columns"),
        ("self", "self-row"),
        ("signature", "Signature file listed"),
        ("algorithm", "unsupported hash algorithm"),
    ],
)
def test_record(fault: str, message: str) -> None:
    files = wheel_files()
    record = record_bytes(files)
    first, rest = record.split(b"\r\n", 1)
    match fault:
        case "hash":
            files[MODULE] = b"value = 2\n"
        case "size":
            record = first.rsplit(b",", 1)[0] + b",999\r\n" + rest
        case "ghost":
            record += b"ghost.py,,\r\n"
        case "missing":
            record = rest
        case "duplicate":
            record += first + b"\r\n"
        case "csv":
            record += b'"unterminated'
        case "columns":
            record += b"one,two\r\n"
        case "self":
            record = record.removesuffix(b",,\r\n") + b",,1\r\n"
        case "signature":
            record += RECORD.encode() + b".jws,,\r\n"
        case "algorithm":
            record = record.replace(b"sha256=", b"md5=", 1)
    report = audit_archive(BytesIO(wheel(files, record=record)))
    issue = finding(report, "PY-001")
    assert message in issue.message
    assert not report.passed
    if fault in ("hash", "size", "missing", "algorithm"):
        assert issue.member == MODULE
    if fault == "ghost":
        assert dict(issue.evidence)["path"] == "ghost.py"


@pytest.mark.parametrize("minor", [11, 12, 13, 14, 15, 16])
@pytest.mark.parametrize(
    "name", ["root.pth", "demo-1.0.data/purelib/start.pth", "demo-1.0.data/platlib/start.pth"]
)
def test_pth(minor: int, name: str) -> None:
    files = wheel_files()
    files[name] = b"# comment\r\nimport demo\n  import demo\rimport\tdemo\nimportant\n"
    files["demo/nested.pth"] = b"import demo"
    report = audit_archive(BytesIO(wheel(files)), policy=AuditPolicy(target_python_minor=minor))
    assert [f.line for f in report.findings] == ([2, 4] if minor < 15 else [2, 3, 4])
    for issue in report.findings:
        assert (issue.rule_id, issue.member) == ("PY-002", name)
        assert dict(issue.evidence)["target_python"] == f"3.{minor}"


@pytest.mark.parametrize("prefix", ["", "demo-1.0.data/purelib/", "demo-1.0.data/platlib/"])
@pytest.mark.parametrize(
    "module",
    [
        "sitecustomize.py",
        "usercustomize.py",
        "sitecustomize/__init__.py",
        "usercustomize/helper.py",
        "sitecustomize.pyc",
        "usercustomize.cpython-312.so",
        "sitecustomize.cp312-win_amd64.pyd",
        "usercustomize.so",
    ],
)
def test_customization(prefix: str, module: str) -> None:
    name = prefix + module
    files = wheel_files()
    files[name] = b""
    assert finding(audit_archive(BytesIO(wheel(files))), "PY-003").member == name


@pytest.mark.parametrize("leaf", ["METADATA", "WHEEL", "RECORD"])
def test_missing_metadata(leaf: str) -> None:
    files = wheel_files()
    if leaf == "RECORD":
        data = zip_bytes(files.items())
    else:
        del files[DIST + "/" + leaf]
        data = wheel(files)
    report = audit_archive(BytesIO(data), format_hint="whl")
    assert finding(report, "PY-004").message == "Missing " + leaf
    if leaf == "RECORD":
        finding(report, "PY-001")


@pytest.mark.parametrize(
    ("path", "payload"),
    [
        (DIST + "/METADATA", b"Name: other\nVersion: 1.0\n"),
        (DIST + "/WHEEL", b"Wheel-Version: 2.0"),
        (DIST + "/WHEEL", b"Wheel-Version: 1.\xff\n"),
        (DIST + "/WHEEL", b"Wheel-Version: 1.=?utf-8?Q?=FF?=\n"),
        (DIST + "/METADATA", b"Name: demo\xff\nVersion: 1.0\n"),
        (DIST + "/METADATA", b"Name: demo\nVersion: =?utf-8?Q?=FF?=\n"),
        ("other.dist-info/WHEEL", b""),
    ],
)
def test_bad_dist_info(path: str, payload: bytes) -> None:
    files = wheel_files()
    files[path] = payload
    report = audit_archive(BytesIO(wheel(files)), policy=AuditPolicy(fail_on=Severity.MEDIUM))
    assert finding(report, "PY-004").severity == Severity.MEDIUM
    assert not report.passed


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (sdist(pkg_info=False), "Missing regular PKG-INFO"),
        (sdist(Member("second/README")), "single sdist"),
        (sdist(project=b"["), "Invalid pyproject"),
        (sdist(project=b'[project]\nname="other"'), "disagrees with root"),
    ],
    ids=["missing", "multi-root", "toml", "identity"],
)
def test_invalid_sdist(data: bytes, message: str) -> None:
    assert message in finding(audit_archive(BytesIO(data)), "PY-004").message


def test_mismatched_wheel_filename(tmp_path: Path) -> None:
    path = tmp_path / "other-1.0-py3-none-any.whl"
    path.write_bytes(wheel())
    assert "filename" in finding(audit_archive(path), "PY-004").message


def test_legacy_sdist() -> None:
    clean(audit_archive(BytesIO(sdist_legacy("setup.py"))))
    report = audit_archive(BytesIO(sdist_legacy("README")))
    assert "legacy setup.py" in finding(report, "PY-004").message


def sdist_legacy(leaf: str) -> bytes:
    return tar_bytes(Member("demo-1.0/PKG-INFO", METADATA), Member("demo-1.0/" + leaf), mode="w:gz")


def test_python_metadata_limit() -> None:
    data = zip_bytes([("demo.pth", bytes((8 << 20) + 1))])
    report = audit_archive(BytesIO(data), format_hint="whl")
    assert not report.complete
    assert "metadata size" in finding(report, "ZIP-005").message


def test_duplicate_wheel_entries() -> None:
    data = zip_bytes([*wheel_files().items(), (MODULE, b""), (".", b"")])
    report = audit_archive(BytesIO(data))
    assert any("Duplicate wheel file" in f.message for f in report.findings)
    assert not any(f.rule_id == "PY-003" for f in report.findings)


def test_misplaced_wheel() -> None:
    report = audit_archive(BytesIO(tar_bytes(Member(DIST + "/WHEEL"))))
    assert any("outside a ZIP" in f.message for f in report.findings)


def test_sdist_constraints(tmp_path: Path) -> None:
    path = tmp_path / "other.tar.gz"
    path.write_bytes(sdist(project=b"project = 1"))
    report = audit_archive(path)
    assert any("Invalid pyproject" in f.message for f in report.findings)
    assert any("filename" in f.message for f in report.findings)
    data = tar_bytes(Member("demo-1.0/PKG-INFO", METADATA), Member("demo-1.0/pyproject.toml"))
    assert "requires gzip" in finding(audit_archive(BytesIO(data)), "PY-004").message
