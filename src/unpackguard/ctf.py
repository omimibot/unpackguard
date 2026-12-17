"""Read archive forensics clues without writing member data to disk."""

import base64
import binascii
import bz2
import gzip
import io
import lzma
import re
import stat
import struct
import tarfile
import zipfile
import zlib
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .models import ArchiveFormatError

_LIMIT = 64 << 20
_DEFAULT = b"flag|ctf|picoctf|htb|thm|ductf|seccon"
_EOCD = b"PK\x05\x06"


@dataclass(frozen=True)
class Artifact:
    kind: str
    member: str | None
    ordinal: int | None
    offset: int
    preview: str
    flags: list[str]


@dataclass(frozen=True)
class CtfReport:
    source: str
    archive_format: str
    artifacts: list[Artifact]


def _flags(data: bytes, pattern: re.Pattern[bytes]) -> list[str]:
    found: dict[str, None] = {}

    def scan(raw: bytes) -> None:
        for match in pattern.finditer(raw):
            found[match.group().decode("utf8", "replace")] = None

    scan(data)
    for token in re.finditer(rb"[A-Za-z0-9+/_-]{6,}={0,2}", data):
        with suppress(binascii.Error):
            scan(base64.b64decode(token.group() + b"==", altchars=b"-_"))
    for token in re.finditer(rb"[a-fA-F0-9]{8,}", data):
        with suppress(binascii.Error):
            scan(binascii.unhexlify(token.group()))
    return list(found)


class _Inspector:
    def __init__(self, prefix: str | None, limit: int) -> None:
        prefixes = _DEFAULT if prefix is None else re.escape(prefix.removesuffix("{").encode())
        if not prefixes or limit < 0:
            raise ValueError("Expected a nonempty flag prefix and nonnegative member limit")
        self.pattern = re.compile(rb"(?:" + prefixes + rb")\{[^{}\x00-\x1f]{1,4096}\}", re.I)
        self.limit = limit
        self.artifacts: list[Artifact] = []
        self.seen: dict[str, int] = {}
        self.remaining = _LIMIT

    def add(
        self,
        kind: str,
        data: bytes,
        offset: int,
        name: str | None = None,
        ordinal: int | None = None,
    ) -> None:
        if not data:
            return
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("CTF scan exceeds 64 MiB")
        if kind == "member" and b"\0" in data:
            return
        flags = _flags(data, self.pattern)
        if kind == "member" and not flags:
            return
        preview = data[:160].decode("utf8", "backslashreplace")
        self.artifacts.append(Artifact(kind, name, ordinal, offset, preview, flags))

    def member(self, name: str, ordinal: int, offset: int) -> None:
        if name in self.seen:
            self.add("duplicate", f"shadows #{self.seen[name]}".encode(), offset, name, ordinal)
        self.seen[name] = ordinal

    def read_zip(self, data: bytes, end: int) -> None:
        start = end + 22
        stop = start + struct.unpack_from("<H", data, end + 20)[0]
        if stop > len(data):
            raise ValueError("Truncated ZIP comment")
        with zipfile.ZipFile(io.BytesIO(data[:stop])) as archive:
            entries = archive.infolist()
            first = min((i.header_offset for i in entries), default=end)
            self.add("zip_prepended", data[:first], 0)
            self.add("zip_comment", archive.comment, start)
            for n, info in enumerate(entries, 1):
                name, pos = info.filename, info.header_offset
                self.member(name, n, pos)
                self.add("zip_entry_comment", info.comment, pos, name, n)
                self.add("zip_extra", info.extra, pos, name, n)
                # Local headers can carry extra bytes absent from the central directory.
                size, length = struct.unpack_from("<HH", data, pos + 26)
                offset = pos + 30 + size
                local = data[offset : offset + length]
                if local != info.extra:
                    self.add("zip_local_extra", local, offset, name, n)
                mode = stat.S_IFMT(info.external_attr >> 16)
                if (
                    not info.is_dir()
                    and mode in (0, stat.S_IFREG)
                    and info.file_size <= self.limit
                    and not info.flag_bits & 1
                ):
                    with archive.open(info) as stream:
                        self.add(
                            "member", _read(stream, min(self.remaining, self.limit)), pos, name, n
                        )
            self.add("zip_trailing", data[stop:], stop)

    def read_tar(self, data: bytes) -> None:
        for magic, opener in (
            (b"\x1f\x8b", gzip.open),
            (b"BZh", bz2.open),
            (b"\xfd7zXZ\0", lzma.open),
        ):
            if data.startswith(magic):
                with opener(io.BytesIO(data), "rb") as compressed:
                    data = _read(compressed, _LIMIT)
                break
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for n, entry in enumerate(archive, 1):
                name, pos = entry.name, entry.offset
                self.member(name, n, pos)
                for key, value in entry.pax_headers.items():
                    self.add(
                        "tar_pax", f"{key}={value}".encode("utf8", "surrogateescape"), pos, name, n
                    )
                if entry.isfile() and entry.size <= self.limit:
                    member = archive.extractfile(entry)
                    assert member is not None
                    with member:
                        self.add(
                            "member",
                            _read(member, min(self.remaining, self.limit)),
                            entry.offset_data,
                            name,
                            n,
                        )
            tail = data[archive.offset :].lstrip(b"\0")
            self.add("tar_trailing", tail, len(data) - len(tail))


class _Reader(Protocol):
    def read(self, size: int, /) -> bytes: ...


def _read(stream: _Reader, limit: int) -> bytes:
    result = bytearray()
    while chunk := stream.read(min(65536, limit + 1 - len(result))):
        result.extend(chunk)
        if len(result) > limit:
            raise ValueError("CTF byte limit exceeded")
    return bytes(result)


def inspect_ctf(
    path: str | Path, *, flag_prefix: str | None = None, max_member_bytes: int = 65536
) -> CtfReport:
    """Return clues in archive order. Member ordinals start at one."""
    inspector = _Inspector(flag_prefix, max_member_bytes)
    source = Path(path)
    if not stat.S_ISREG(source.lstat().st_mode):
        raise ArchiveFormatError(f"Expected regular file: {source}")
    try:
        with source.open("rb") as stream:
            data = _read(stream, _LIMIT)
        end = data.rfind(_EOCD, 0, -18)
        if end >= 0 and zipfile.is_zipfile(io.BytesIO(data[: end + 22])):
            inspector.read_zip(data, end)
            fmt = "zip"
        else:
            inspector.read_tar(data)
            fmt = "tar"
    except (
        ValueError,
        TypeError,
        IndexError,
        OSError,
        EOFError,
        struct.error,
        tarfile.TarError,
        zipfile.BadZipFile,
        RuntimeError,
        zlib.error,
        lzma.LZMAError,
        OverflowError,
    ) as exc:
        raise ArchiveFormatError(f"{source}: {exc}") from exc
    return CtfReport(str(source), fmt, inspector.artifacts)
