import bz2
import gzip
import lzma
import random
import tarfile
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from conftest import Member, TarMode, clean, finding, pax_tar, tar_bytes
from unpackguard import AuditPolicy, Severity, audit_archive, tar_audit
from unpackguard.models import ArchiveFormatError, Scan


@pytest.mark.parametrize(
    ("mode", "suffix"),
    [("w", ".tar"), ("w:gz", ".tar.gz"), ("w:bz2", ".tar.bz2"), ("w:xz", ".tar.xz")],
)
def test_portable_tar(tmp_path: Path, mode: TarMode, suffix: str) -> None:
    path = tmp_path / ("bundle" + suffix)
    data = tar_bytes(
        Member("docs/", kind=tarfile.DIRTYPE),
        Member("docs/" + "x" * 130, b"abc"),
        Member("docs/café-東京", b"xyz"),
        mode=mode,
    )
    path.write_bytes(data)
    report = audit_archive(path)
    clean(report)
    assert report.archive_format == "tar"
    assert (report.entry_count, report.compressed_bytes, report.uncompressed_bytes) == (
        3,
        len(data),
        6,
    )


@pytest.mark.parametrize("fmt", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT])
def test_long_link(fmt: int) -> None:
    name = "package/" + "a" * 125
    clean(
        audit_archive(
            BytesIO(
                tar_bytes(Member(name), Member("alias", kind=tarfile.SYMTYPE, link=name), fmt=fmt)
            )
        )
    )


@pytest.mark.parametrize("name", ["../out", "/absolute", "dir/../out", r"C:\out", r"\\host\share"])
def test_tar_traversal(name: str) -> None:
    report = audit_archive(BytesIO(tar_bytes(Member(name))))
    assert finding(report, "TAR-001").member == name
    assert not report.passed


@pytest.mark.parametrize("target", ["../../out", "/out", "C:out"])
def test_escaping_symlink(target: str) -> None:
    report = audit_archive(
        BytesIO(tar_bytes(Member("dir/link", kind=tarfile.SYMTYPE, link=target)))
    )
    issue = finding(report, "TAR-002")
    assert issue.severity == Severity.CRITICAL
    assert dict(issue.evidence)["target"] == target


@pytest.mark.parametrize("reverse", [False, True])
def test_cve_2025_4517_linked_ancestor(reverse: bool) -> None:
    # pypa/build#1265. Each self component resolves back to the same directory.
    nested = "self/" * 32 + "fsroot"
    members = [
        Member("self", kind=tarfile.SYMTYPE, link="."),
        Member(nested, kind=tarfile.SYMTYPE, link="../.."),
        Member("fsroot/outside", b"sentinel"),
    ]
    if reverse:
        members.reverse()
    report = audit_archive(BytesIO(tar_bytes(*members)))
    assert report.complete
    assert not report.passed
    assert finding(report, "TAR-003").member == nested


def test_resolve_before_parent_components() -> None:
    data = tar_bytes(
        Member("ref", kind=tarfile.SYMTYPE, link="alias/../out"),
        Member("alias", kind=tarfile.SYMTYPE, link="."),
    )
    report = audit_archive(BytesIO(data))
    assert finding(report, "TAR-003").member == "ref"
    assert finding(report, "TAR-002").member == "ref"


def test_cycle() -> None:
    data = tar_bytes(
        Member("a", kind=tarfile.SYMTYPE, link="b"), Member("b", kind=tarfile.SYMTYPE, link="a")
    )
    report = audit_archive(BytesIO(data))
    assert [(f.member, f.message) for f in report.findings if f.rule_id == "TAR-003"] == [
        ("a", "link cycle"),
        ("b", "link cycle"),
    ]


@pytest.mark.parametrize(
    ("link", "safety"), [("file", "inside archive"), ("../file", "target escapes archive root")]
)
def test_hardlink(link: str, safety: str) -> None:
    report = audit_archive(
        BytesIO(tar_bytes(Member("file"), Member("dir/alias", kind=tarfile.LNKTYPE, link=link)))
    )
    assert dict(finding(report, "TAR-004").evidence) == {"target": link, "safety": safety}


@pytest.mark.parametrize("kind", [tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE])
def test_special(kind: bytes) -> None:
    assert (
        finding(audit_archive(BytesIO(tar_bytes(Member("special", kind=kind)))), "TAR-005").member
        == "special"
    )


@pytest.mark.parametrize("mode", [0o4755, 0o2755])
def test_privileged_mode(mode: int) -> None:
    report = audit_archive(BytesIO(tar_bytes(Member("tool", mode=mode))))
    assert finding(report, "TAR-006").severity == Severity.HIGH


@pytest.mark.parametrize("link", [False, True])
@pytest.mark.parametrize(("raw", "effective"), [("../out", "ok"), ("ok", "../out")])
def test_pax_smuggling(raw: str, effective: str, link: bool) -> None:
    report = audit_archive(BytesIO(pax_tar(raw, effective, link=link)))
    issue = finding(report, "TAR-007")
    assert issue.offset == 1024
    assert dict(issue.evidence) == {
        "raw": raw,
        "effective": effective,
        "extension_offset": "0",
        "header_offset": "1024",
    }
    finding(report, "TAR-002" if link else "TAR-001")


def test_invalid_pax_length() -> None:
    data = pax_tar("file", "other")
    with pytest.raises(ArchiveFormatError, match="PAX"):
        audit_archive(BytesIO(data[:512] + b"x" + data[513:]))


@pytest.mark.parametrize(
    "policy",
    [
        AuditPolicy(max_compression_ratio=10),
        AuditPolicy(max_total_bytes=4096),
        AuditPolicy(max_member_bytes=4096),
        AuditPolicy(max_archive_bytes=20),
        AuditPolicy(max_entry_count=0),
    ],
)
def test_tar_limits(policy: AuditPolicy) -> None:
    data = tar_bytes(Member("zeros", bytes(128 * 1024)), mode="w:gz")
    report = audit_archive(BytesIO(data), policy=policy)
    assert not report.complete
    assert not report.passed
    finding(report, "TAR-008")


def test_link_hop_budget() -> None:
    data = tar_bytes(
        Member("a", kind=tarfile.SYMTYPE, link="b"),
        Member("b", kind=tarfile.SYMTYPE, link="file"),
        Member("file"),
    )
    clean(audit_archive(BytesIO(data), policy=AuditPolicy(max_link_hops=2)))
    report = audit_archive(BytesIO(data), policy=AuditPolicy(max_link_hops=1))
    assert not report.complete
    assert finding(report, "TAR-003").member == "a"
    assert finding(report, "TAR-008").member == "a"


def test_duplicate_link_target_is_ambiguous() -> None:
    data = tar_bytes(
        Member("a", kind=tarfile.SYMTYPE, link="b"),
        Member("b", kind=tarfile.SYMTYPE, link="one"),
        Member("b", kind=tarfile.SYMTYPE, link="two"),
    )
    report = audit_archive(BytesIO(data))
    assert finding(report, "TAR-003").message == "ambiguous link target"


def test_xz_padding_and_truncation() -> None:
    data = tar_bytes(Member("file"), mode="w:xz")
    clean(audit_archive(BytesIO(data + bytes(4))))
    with pytest.raises(ArchiveFormatError, match="padding"):
        audit_archive(BytesIO(data + bytes(3)))
    with pytest.raises(ArchiveFormatError, match="Truncated"):
        audit_archive(BytesIO(data[:-8]))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (tar_bytes(Member("file"))[:512], "Missing tar end"),
        (tar_bytes(Member("file"))[:1024], "Incomplete tar end"),
        (tar_bytes(Member("file")) + b"x" * 512, "Data after tar end"),
        (
            pax_tar("short", "other")[:600] + b"x" + pax_tar("short", "other")[601:],
            "extension padding",
        ),
    ],
)
def test_bad_tar_framing(data: bytes, message: str) -> None:
    with pytest.raises(ArchiveFormatError, match=message):
        audit_archive(BytesIO(data))


@pytest.mark.parametrize("compress", [gzip.compress, bz2.compress, lzma.compress])
def test_compressed_members(compress: Callable[[bytes], bytes]) -> None:
    tar = tar_bytes(Member("demo", random.Random(42).randbytes(100_000) + bytes(100_000)))
    data = compress(tar[:123]) + compress(tar[123:])
    clean(audit_archive(BytesIO(data)))
    for malformed in (data + b"junk", data + b"\0", data[:-1]):
        with pytest.raises(ArchiveFormatError):
            audit_archive(BytesIO(malformed))


def extension(kind: bytes, payload: bytes) -> bytes:
    info = tarfile.TarInfo("extension")
    info.type = kind
    info.size = len(payload)
    return info.tobuf(tarfile.USTAR_FORMAT) + payload + bytes(-len(payload) % 512)


@pytest.mark.parametrize(
    ("kind", "payload", "message"),
    [
        (b"x", b"9 path=x!", "Malformed PAX"),
        (b"x", b"16 GNU.sparse=x\n", "sparse"),
        (b"x", b"9 path=x\n" * 2, "Duplicate"),
        (b"x", b"11 size=-1\n", "Negative PAX"),
        (b"L", b"x\0y", "GNU name"),
        (b"S", b"", "sparse"),
    ],
)
def test_invalid_extension(kind: bytes, payload: bytes, message: str) -> None:
    data = extension(kind, payload) + tar_bytes(Member("x"))
    with pytest.raises(ArchiveFormatError, match=message):
        audit_archive(BytesIO(data))


def test_tar_metadata_budgets(monkeypatch: pytest.MonkeyPatch) -> None:
    fields = b"9 path=x\n" + b"".join(f"10 k{i:03}=v\n".encode() for i in range(256))
    data = extension(b"g", fields) + tar_bytes(Member("x"))
    assert "Global PAX" in finding(audit_archive(BytesIO(data)), "TAR-008").message
    monkeypatch.setattr(tar_audit, "META", 10)
    assert "extension" in finding(audit_archive(BytesIO(data)), "TAR-008").message
    monkeypatch.setattr(tar_audit, "_MAX_TOTAL_METADATA", 10)
    assert "Aggregate" in finding(audit_archive(BytesIO(data)), "TAR-008").message


def test_root_directory_spelling() -> None:
    data = tar_bytes(Member("/", kind=tarfile.DIRTYPE))
    assert any(f.rule_id == "TAR-001" for f in audit_archive(BytesIO(data)).findings)


@pytest.mark.parametrize(
    ("offset", "names", "message"),
    [
        (0, ["a"], "framing disagreement"),
        (512, ["b"], "records disagree"),
        (512, ["a", "b"], "Unexpected logical"),
    ],
)
def test_tar_reader_disagreement(
    monkeypatch: pytest.MonkeyPatch, offset: int, names: list[str], message: str
) -> None:
    data = tar_bytes(Member("a"))
    archive = MagicMock()
    archive.offset = offset
    members = [tarfile.TarInfo(name) for name in names]
    for member in members:
        member.offset_data = 512
    archive.next.side_effect = members
    monkeypatch.setattr(tarfile, "open", MagicMock(return_value=archive))
    archive.__enter__.return_value = archive
    with pytest.raises(ArchiveFormatError, match=message):
        audit_archive(BytesIO(data))


def test_short_tar_read() -> None:
    data = tar_bytes(Member("a", b"x"))
    scan = Scan(AuditPolicy(), "a.tar", False, compressed=len(data))
    with ExitStack() as stack:
        plan = tar_audit.read_tar(BytesIO(data), scan, stack, "")
        missing = replace(plan.entries[0], data_offset=len(data))
        with pytest.raises(ArchiveFormatError, match="Truncated tar payload"):
            list(plan.read(missing))
