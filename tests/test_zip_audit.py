import stat
import struct
import zipfile
from io import BytesIO

import pytest

from conftest import clean, finding, zip_bytes, zip_names, zip_uint
from unpackguard import AuditPolicy, audit_archive, zip_audit
from unpackguard.models import ArchiveEntry, ArchiveFormatError, Scan


@pytest.mark.parametrize(
    "method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA]
)
def test_compression_and_utf8(method: int) -> None:
    payload = bytes(range(256)) * 300
    data = zip_bytes([("dir/", b""), ("dir/東京.txt", payload), ("empty", b"")], method=method)
    report = audit_archive(BytesIO(data))
    clean(report)
    assert report.archive_format == "zip"
    assert (report.entry_count, report.uncompressed_bytes, report.compressed_bytes) == (
        3,
        len(payload),
        len(data),
    )


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("streamed", [False, True])
def test_zip64_and_descriptors(wide: bool, streamed: bool) -> None:
    data = zip_bytes([("one", b"abc"), ("two", b"def")], wide=wide, streamed=streamed)
    assert bool(data[6] & 8) == streamed
    assert (b"PK\x07\x08" in data) == streamed
    assert (b"PK\x06\x06" in data) == wide
    assert (data[18:26] == b"\xff" * 8) == wide
    clean(audit_archive(BytesIO(data)))


def test_unsigned_descriptor() -> None:
    data = zip_bytes([("a", b"xyz")], streamed=True)
    data = data.replace(b"PK\x07\x08", b"", 1)
    data = zip_uint(data, len(data) - 6, data.index(b"PK\x01\x02"))
    clean(audit_archive(BytesIO(data)))


def test_bad_descriptor() -> None:
    data = zip_bytes([("a", b"xyz")], streamed=True)
    offset = data.index(b"PK\x07\x08")
    report = audit_archive(BytesIO(zip_uint(data, offset + 4, 0)))
    assert finding(report, "ZIP-002").offset == offset


@pytest.mark.parametrize("alternate", [None, "café"])
def test_cp437(alternate: str | None) -> None:
    raw = "café".encode("cp437")
    clean(audit_archive(BytesIO(zip_names(raw, raw, unicode_path=alternate))))


def test_conflicting_unicode_extra() -> None:
    data = zip_names(b"file", b"file", unicode_path="../out")
    report = audit_archive(BytesIO(data))
    assert {"ZIP-001", "ZIP-002"} <= {f.rule_id for f in report.findings}
    assert any(dict(f.evidence).get("alternate") == "../out" for f in report.findings)


@pytest.mark.parametrize("name", ["../escape", "/root", r"..\escape", r"D:\file"])
def test_zip_slip(name: str) -> None:
    report = audit_archive(BytesIO(zip_bytes([(name, b"x")])))
    assert finding(report, "ZIP-001").member == name
    assert not report.passed


def test_local_name() -> None:
    report = audit_archive(BytesIO(zip_names(b"../x", b"safe")))
    issue = finding(report, "ZIP-002")
    assert issue.member == "safe"
    assert issue.offset == 0
    assert dict(issue.evidence)["local"] == "../x"
    assert dict(finding(report, "ZIP-001").evidence)["path"] == "../x"


@pytest.mark.parametrize(("offset", "field"), [(14, "CRC"), (18, "compressed size"), (22, "size")])
def test_local_numbers(offset: int, field: str) -> None:
    data = zip_bytes([("file", b"abc")])
    report = audit_archive(BytesIO(zip_uint(data, offset, 9)))
    assert finding(report, "ZIP-002").message == f"Local {field} differs"
    assert report.complete
    assert not report.passed


def test_duplicate() -> None:
    data = zip_bytes([("file", b"first"), ("file", b"second")])
    report = audit_archive(BytesIO(data))
    assert (report.entry_count, report.uncompressed_bytes) == (2, 11)
    assert finding(report, "ZIP-003").ordinal == 1
    assert len(report.findings) == 1


def test_unix_symlink() -> None:
    report = audit_archive(BytesIO(zip_bytes([("alias", b"../out")], symlinks=("alias",))))
    assert finding(report, "ZIP-004").member == "alias"


def test_overlap() -> None:
    data = zip_bytes([("a", b"abc"), ("b", b"def")])
    # Extend both stored lengths through the second header into its payload.
    for offset in (18, data.index(b"PK\x01\x02") + 20):
        data = zip_uint(zip_uint(data, offset, 35), offset + 4, 35)
    report = audit_archive(BytesIO(data))
    issue = finding(report, "ZIP-005")
    assert issue.member == "a"
    assert "Overlapping" in issue.message
    assert not report.complete
    assert not report.passed


def test_corrupt_payload() -> None:
    data = zip_bytes([("a", b"original")]).replace(b"original", b"modified")
    report = audit_archive(BytesIO(data))
    assert "CRC" in finding(report, "ZIP-005").message
    assert not report.complete


@pytest.mark.parametrize("understate", [False, True])
def test_zip_expansion(understate: bool) -> None:
    data = zip_bytes([("zeros", bytes(131072))], method=zipfile.ZIP_DEFLATED)
    if understate:
        data = zip_uint(zip_uint(data, 22, 1), data.index(b"PK\x01\x02") + 24, 1)
    report = audit_archive(BytesIO(data), policy=AuditPolicy(max_compression_ratio=10))
    assert "expansion" in finding(report, "ZIP-005").message
    assert not report.complete
    assert not report.passed


def test_truncated_extra() -> None:
    data = zip_bytes([("entry", b"")], extra=struct.pack("<HH", 1, 100))
    with pytest.raises(ArchiveFormatError, match="extra"):
        audit_archive(BytesIO(data))


def test_zip64_conflicting_end_count() -> None:
    data = zip_bytes([("entry", b"data")], wide=True)
    offset = data.index(b"PK\x06\x06")
    with pytest.raises(ArchiveFormatError):
        audit_archive(BytesIO(zip_uint(data, offset + 24, 2)))


@pytest.mark.parametrize(("offset", "value"), [(0, 0), (6, 1), (8, 99)])
def test_invalid_zip_records(offset: int, value: int) -> None:
    data = bytearray(zip_bytes([("file", b"contents")]))
    if offset == 0:
        data[0] = value
    else:
        cd = data.index(b"PK\x01\x02")
        struct.pack_into("<H", data, offset, value)
        struct.pack_into("<H", data, cd + offset + 2, value)
    with pytest.raises(ArchiveFormatError):
        audit_archive(BytesIO(data))


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_incomplete_compressed_stream(method: int) -> None:
    data = zip_bytes([("a", b"hello")], method=method)
    packed = struct.unpack_from("<I", data, 18)[0]
    for offset in (18, data.index(b"PK\x01\x02") + 20):
        data = zip_uint(data, offset, packed - 1)
    report = audit_archive(BytesIO(data))
    assert "Incomplete" in finding(report, "ZIP-005").message
    assert not report.complete


@pytest.mark.parametrize(
    ("region", "field", "value"),
    [
        ("local", 22, 0xFFFFFFFF),
        ("central", 0, 0),
        ("central", 24, 0xFFFFFFFF),
        ("central", 34, 1),
        ("end", 4, 1),
        ("end", 8, 0),
        ("end", 16, 0),
    ],
)
def test_invalid_zip_fields(region: str, field: int, value: int) -> None:
    data = zip_bytes([("x", b"value")])
    offsets = {"local": 0, "central": data.index(b"PK\x01\x02"), "end": len(data) - 22}
    with pytest.raises(ArchiveFormatError):
        audit_archive(BytesIO(zip_uint(data, offsets[region] + field, value)))


def test_local_zip64_sizes() -> None:
    data = zip_bytes([("x", b"x")], extra=struct.pack("<HHQ", 1, 8, 1))
    with pytest.raises(ArchiveFormatError, match="size pair"):
        audit_archive(BytesIO(data))
    data = zip_uint(zip_bytes([("x", b"x")], wide=True), 22, 2)
    assert "Conflicting" in finding(audit_archive(BytesIO(data)), "ZIP-002").message


def test_bad_lzma_properties() -> None:
    data = zip_bytes([("x", b"hello")], method=zipfile.ZIP_LZMA)
    with pytest.raises(ArchiveFormatError, match="LZMA"):
        audit_archive(BytesIO(zip_uint(data, 31 + 5, 0xFFFFFFFF)))


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2])
def test_zip_trailing_compressed_data(method: int) -> None:
    data = zip_bytes([("x", b"hello")], method=method, streamed=True)
    central = data.index(b"PK\x01\x02")
    packed = struct.unpack_from("<I", data, central + 20)[0]
    report = audit_archive(BytesIO(zip_uint(data, central + 20, packed + 1)))
    assert "Trailing" in finding(report, "ZIP-005").message
    assert not report.complete


def test_zip_modes() -> None:
    data = zip_bytes([("file", b"")])
    mode = data.index(b"PK\x01\x02") + 38
    for kind, rule in [(stat.S_IFIFO, "ZIP-004"), (stat.S_IFDIR, "ZIP-002")]:
        assert finding(audit_archive(BytesIO(zip_uint(data, mode, kind << 16))), rule)


def test_zip_length_and_link_limits() -> None:
    data = zip_bytes([("file", b"hello")])
    report = audit_archive(BytesIO(zip_uint(data, data.index(b"PK\x01\x02") + 24, 1)))
    assert "exceeds directory" in finding(report, "ZIP-005").message
    data = zip_bytes([("link", bytes(65537))], symlinks=("link",))
    assert "link payload" in finding(audit_archive(BytesIO(data)), "ZIP-005").message


def test_zipinfo_disagreement(monkeypatch: pytest.MonkeyPatch) -> None:
    data = zip_bytes([("file", b""), ("other", b"")])
    monkeypatch.setattr(zipfile.ZipFile, "infolist", lambda self: self.filelist[::-1])
    issues = audit_archive(BytesIO(data)).findings
    assert len(issues) == 2
    assert all("ZipInfo" in issue.message for issue in issues)


def test_zip_read_bounds() -> None:
    for offset in (-1, 0):
        with pytest.raises(ArchiveFormatError):
            zip_audit._at(BytesIO(), offset, 1)
    entry = ArchiveEntry(0, "x", "x", "file", 1 << 32, 1, 0, 0, 0)
    with pytest.raises(ValueError, match="Truncated compressed"):
        list(zip_audit._chunks(BytesIO(), entry))
    scan = Scan(AuditPolicy(), "x.zip", False, fmt="zip")
    descriptor = struct.pack("<IQQ", 0, 1, 1 << 32)
    zip_audit._descriptor(BytesIO(descriptor), scan, entry, 0, len(descriptor))
    assert not scan.findings
