"""Small in-memory archives. No archive contents are installed or executed."""

import base64
import csv
import hashlib
import io
import stat
import struct
import tarfile
import warnings
import zipfile
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal
from unittest.mock import patch

from unpackguard import AuditReport, Finding

TarMode = Literal["w", "w:gz", "w:bz2", "w:xz"]


def clean(report: AuditReport) -> None:
    assert report.findings == ()
    assert report.complete
    assert report.passed
    assert report.max_severity is None


def finding(report: AuditReport, rule: str) -> Finding:
    matches = [f for f in report.findings if f.rule_id == rule]
    assert len(matches) == 1, report.findings
    return matches[0]


@dataclass(frozen=True)
class Member:
    name: str
    data: bytes = b""
    kind: bytes = tarfile.REGTYPE
    link: str = ""
    mode: int = 0o644


def tar_bytes(*members: Member, mode: TarMode = "w", fmt: int = tarfile.PAX_FORMAT) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode, format=fmt) as archive:
        for member in members:
            info = tarfile.TarInfo(member.name)
            info.type = member.kind
            info.linkname = member.link
            info.size = len(member.data)
            info.mode = member.mode
            archive.addfile(info, io.BytesIO(member.data))
    return buf.getvalue()


def pax_tar(raw: str, effective: str, *, link: bool = False) -> bytes:
    """Write separate checksummed ustar headers so neither spelling is normalized."""
    key = "linkpath" if link else "path"
    body = f" {key}={effective}\n".encode()
    length = len(body) + 1
    while length != len(str(length)) + len(body):
        length = len(str(length)) + len(body)
    record = str(length).encode() + body
    extension = tarfile.TarInfo("PaxHeader")
    extension.type = tarfile.XHDTYPE
    extension.size = length
    member = tarfile.TarInfo("alias" if link else raw)
    if link:
        member.type = tarfile.SYMTYPE
        member.linkname = raw
    return (
        extension.tobuf(tarfile.USTAR_FORMAT)
        + record
        + bytes(-length % 512)
        + member.tobuf(tarfile.USTAR_FORMAT)
        + bytes(1024)
    )


class Stream(io.BytesIO):
    """Force zipfile to emit bit 3 and a trailing data descriptor."""

    def seek(self, offset: int, whence: int = 0) -> int:
        raise io.UnsupportedOperation("stream")


def zip_bytes(
    entries: Iterable[tuple[str, bytes]],
    *,
    method: int = zipfile.ZIP_STORED,
    streamed: bool = False,
    wide: bool = False,
    symlinks: tuple[str, ...] = (),
    extra: bytes = b"",
) -> bytes:
    buf = Stream() if streamed else io.BytesIO()
    # Lower the writer threshold to include ZIP64 central and end records too.
    limit = 0 if wide else zipfile.ZIP64_LIMIT
    with (
        patch.object(zipfile, "ZIP64_LIMIT", limit),
        warnings.catch_warnings(),
        zipfile.ZipFile(buf, "w") as archive,
    ):
        warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
        for name, data in entries:
            info = zipfile.ZipInfo(name)
            # ZipInfo replaces backslashes on Windows. Preserve the archive spelling.
            info.filename = name
            info.compress_type = method
            info.create_system = 3
            info.extra = extra
            if name in symlinks:
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, data)
    return buf.getvalue()


def zip_names(local: bytes, central: bytes, *, unicode_path: str | None = None) -> bytes:
    """Substitute equal-width filename bytes without zipfile's NUL or UTF-8 handling."""
    assert len(local) == len(central)
    extra = b""
    if unicode_path is not None:
        value = struct.pack("<BI", 1, zlib.crc32(central)) + unicode_path.encode()
        extra = struct.pack("<HH", 0x7075, len(value)) + value
    data = bytearray(zip_bytes([("x" * len(local), b"file")], extra=extra))
    cd = data.index(b"PK\x01\x02") + 46
    data[30 : 30 + len(local)] = local
    data[cd : cd + len(central)] = central
    return bytes(data)


def zip_uint(data: bytes, offset: int, value: int) -> bytes:
    buf = bytearray(data)
    struct.pack_into("<I", buf, offset, value)
    return bytes(buf)


DIST = "demo-1.0.dist-info"
RECORD = DIST + "/RECORD"
MODULE = "demo/__init__.py"
METADATA = b"Metadata-Version: 2.2\nName: demo\nVersion: 1.0\n\n"


def wheel_files() -> dict[str, bytes]:
    return {
        MODULE: b"value = 1\n",
        "demo/a,b.txt": b"quoted path",
        "demo.pth": b"# relative path\ndemo\n",
        DIST + "/METADATA": METADATA,
        DIST + "/WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: tests\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        ),
    }


def record_bytes(files: Mapping[str, bytes]) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    for path, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
        writer.writerow([path, "sha256=" + digest.decode(), len(data)])
    writer.writerow([RECORD, "", ""])
    return output.getvalue().encode()


def wheel(files: Mapping[str, bytes] | None = None, *, record: bytes | None = None) -> bytes:
    contents = wheel_files() if files is None else dict(files)
    contents[RECORD] = record_bytes(contents) if record is None else record
    contents[RECORD + ".jws"] = b'{"signatures":[]}'
    return zip_bytes(contents.items(), method=zipfile.ZIP_DEFLATED)


def sdist(
    *extra: Member,
    pkg_info: bool = True,
    project: bytes = b'[project]\nname="demo"\nversion="1.0"\n',
) -> bytes:
    members = [Member("demo-1.0/pyproject.toml", project), Member("demo-1.0/" + MODULE)]
    if pkg_info:
        members.append(Member("demo-1.0/PKG-INFO", METADATA))
    return tar_bytes(*members, *extra, mode="w:gz")
