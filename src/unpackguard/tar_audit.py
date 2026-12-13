"""Frame the physical tar stream before letting tarfile interpret extensions."""

import bz2
import lzma
import tarfile
import zlib
from collections.abc import Iterator
from contextlib import ExitStack
from tempfile import TemporaryFile
from typing import BinaryIO

from .models import ArchiveEntry, ArchiveFormatError, Scan, ScanPlan
from .paths import _unsafe, check_name

BLOCK = 512
META = 8 << 20
_MAX_TOTAL_METADATA = 64 << 20


def _gzip_chunks(src: BinaryIO) -> Iterator[bytes]:
    data = src.read(65536)
    while data:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        while not inflater.eof:
            yield inflater.decompress(data, 65536)
            data = inflater.unconsumed_tail
            if not data and not inflater.eof:
                data = src.read(65536)
                if not data:
                    raise ArchiveFormatError("Truncated gzip stream")
        data = inflater.unused_data or src.read(65536)


def _compressed_chunks(src: BinaryIO, compression: str) -> Iterator[bytes]:
    # LZMAFile has no decoder memory limit. Bound the dictionary independently
    # of output bytes, including for concatenated streams.
    data = src.read(65536)
    while data:
        decoder = (
            bz2.BZ2Decompressor()
            if compression == "bz2"
            else lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=128 << 20)
        )
        while not decoder.eof:
            if decoder.needs_input and not data:
                data = src.read(65536)
                if not data:
                    raise ArchiveFormatError(f"Truncated {compression} stream")
            yield decoder.decompress(data, max_length=65536)
            data = b""
        data = decoder.unused_data or src.read(65536)
        if compression != "xz":
            continue
        padding = 0
        while data and data.startswith(b"\0"):
            tail = data.lstrip(b"\0")
            padding += len(data) - len(tail)
            data = tail or src.read(65536)
        if padding % 4:
            raise ArchiveFormatError("Invalid XZ padding")


def _expand(src: BinaryIO, scan: Scan, stack: ExitStack, compression: str) -> BinaryIO:
    if compression == "gz":
        chunks = _gzip_chunks(src)
    elif compression:
        chunks = _compressed_chunks(src, compression)
    else:
        chunks = iter(lambda: src.read(65536), b"")
    out = stack.enter_context(TemporaryFile())  # noqa: SIM115 - ExitStack
    for chunk in chunks:
        size = out.tell() + len(chunk)
        if (
            size > scan.policy.max_total_bytes
            or size > scan.compressed * scan.policy.max_compression_ratio
        ):
            scan.limit("Expanded tar size or compression ratio limit exceeded")
        out.write(chunk)
    return out


def _pax(data: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    pos = 0
    while pos < len(data):
        sep = data.find(b" ", pos, pos + 12)
        if sep < 0 or not data[pos:sep].isdigit():
            raise ArchiveFormatError("Invalid PAX length")
        end = pos + int(data[pos:sep])
        key, eq, value = data[sep + 1 : end - 1].partition(b"=")
        if not key or not eq or end > len(data) or end <= sep + 1 or data[end - 1] != 10:
            raise ArchiveFormatError("Malformed PAX record")
        name = key.decode()
        if name.startswith("GNU.sparse") or name == "SCHILY.realsize":
            raise ArchiveFormatError("Unsupported sparse tar layout")
        if name in ("path", "linkpath", "size") and name in fields:
            raise ArchiveFormatError("Duplicate PAX field")
        fields[name] = value.decode("utf8", "surrogateescape")
        pos = end
    return fields


def _consistent(raw: str, effective: str) -> bool:
    if raw == effective:
        return True
    for encoding in ("utf8", "ascii"):
        data = effective.encode(encoding, "replace")
        if raw.encode("utf8", "surrogateescape") == data[:100]:
            return True
    return (
        raw in ("././@LongLink", "././@PaxHeader", "PaxHeader")
        and len(effective.encode("utf8", "replace")) > 100
    )


def _walk(fp: BinaryIO, scan: Scan) -> None:
    length = fp.tell()
    pos = 0
    global_fields: dict[str, str] = {}
    global_offsets: dict[str, int] = {}
    cumulative_metadata = 0
    while pos < length:
        fields = global_fields.copy()
        extensions = 0
        metadata = 0
        offsets = global_offsets.copy()
        while True:
            fp.seek(pos)
            block = fp.read(BLOCK)
            if block == bytes(BLOCK):
                if extensions or pos + 1024 > length or length % BLOCK:
                    raise ArchiveFormatError("Incomplete tar end framing")
                while tail := fp.read(65536):
                    if tail.strip(b"\0"):
                        raise ArchiveFormatError("Data after tar end marker")
                return
            raw = tarfile.TarInfo.frombuf(block, "utf8", "surrogateescape")
            if raw.size < 0 or raw.type == b"S":
                raise ArchiveFormatError("Negative size or sparse tar")
            if raw.type not in (b"g", b"x", b"L", b"K", b"X"):
                break
            extensions += 1
            metadata += raw.size
            cumulative_metadata += raw.size
            if cumulative_metadata > _MAX_TOTAL_METADATA:
                scan.limit("Aggregate tar metadata limit exceeded")
            if metadata > META or extensions > 32:
                scan.limit("Tar extension metadata limit exceeded")
            padded = ((raw.size + 511) // 512) * BLOCK
            payload = fp.read(padded)
            if len(payload) != padded or payload[raw.size :].strip(b"\0"):
                raise ArchiveFormatError("Invalid tar extension padding or length")
            data = payload[: raw.size]
            if raw.type in (b"K", b"L"):
                key = "linkpath" if raw.type == b"K" else "path"
                value, _, tail = data.partition(b"\0")
                if tail.strip(b"\0"):
                    raise ArchiveFormatError("Unexpected data in GNU name record")
                fields[key] = value.decode("utf8", "surrogateescape")
                offsets[key] = pos
            else:
                update = _pax(data)
                for key in ("path", "linkpath"):
                    if key in update:
                        offsets[key] = pos
                        if raw.type == b"g":
                            global_offsets[key] = pos
                if raw.type == b"g":
                    global_fields.update(update)
                    if len(global_fields) > 256:
                        scan.limit("Global PAX metadata limit exceeded")
                fields.update(update)
            pos += BLOCK + padded
        name = fields.get("path", raw.name)
        link = fields.get("linkpath", raw.linkname)
        size = int(fields.get("size", str(raw.size)))
        if size < 0:
            raise ArchiveFormatError("Negative PAX size")
        kind = "special"
        if raw.isdir():
            kind = "dir"
            name = name.rstrip("/")
        elif raw.issym():
            kind = "symlink"
        elif raw.islnk():
            kind = "hardlink"
        elif raw.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
            kind = "file"
        entry = ArchiveEntry(
            len(scan.entries), raw.name, name, kind, size, size, raw.mode, pos, pos + BLOCK, link
        )
        scan.add(entry)
        if not name and raw.isdir() and block.startswith(b"/"):
            check_name(scan, entry, "/")
        if not _consistent(raw.name, name):
            check_name(scan, entry, raw.name)
        for field, original, effective in (
            ("path", raw.name, name),
            ("linkpath", raw.linkname, link),
        ):
            if not _consistent(original, effective):
                scan.issue(
                    "TAR-007",
                    f"Conflicting {field} in tar headers",
                    entry,
                    raw=original,
                    effective=effective,
                    extension_offset=str(offsets.get(field, pos)),
                    header_offset=str(pos),
                )
        if (
            not _consistent(raw.linkname, link)
            and kind in ("symlink", "hardlink")
            and _unsafe(raw.linkname)
        ):
            scan.issue(
                "TAR-002" if kind == "symlink" else "TAR-004",
                "Unsafe raw link",
                entry,
                target=raw.linkname,
            )
        if kind == "special" or (kind != "file" and size):
            scan.issue("TAR-005", "Unsupported type or non-file payload", entry)
        if raw.mode & 0o6000:
            scan.issue("TAR-006", "Setuid or setgid mode", entry)
        pos += BLOCK + ((size + 511) // 512) * BLOCK
    raise ArchiveFormatError("Missing tar end marker")


def read_tar(src: BinaryIO, scan: Scan, stack: ExitStack, compression: str) -> ScanPlan:
    fp = _expand(src, scan, stack, compression)
    _walk(fp, scan)
    fp.seek(0)
    with tarfile.open(fileobj=fp, mode="r:", encoding="utf8") as archive:
        for e in scan.entries:
            member = archive.next()
            if archive.offset != e.data_offset + ((e.size + 511) // 512) * BLOCK:
                raise ArchiveFormatError("Tar payload framing disagreement")
            if member is None or (
                member.name,
                member.linkname,
                member.size,
                member.offset_data,
            ) != (e.name, e.link, e.size, e.data_offset):
                raise ArchiveFormatError("Tar logical and physical records disagree")
        if archive.next() is not None:
            raise ArchiveFormatError("Unexpected logical tar entry")

    def read(e: ArchiveEntry) -> Iterator[bytes]:
        fp.seek(e.data_offset)
        left = e.size
        while left:
            chunk = fp.read(min(left, 65536))
            if not chunk:
                raise ArchiveFormatError("Truncated tar payload")
            yield chunk
            left -= len(chunk)

    return ScanPlan(tuple(scan.entries), read)
