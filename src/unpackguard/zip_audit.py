"""ZIP records are addressed by physical offset and central directory ordinal."""

import bz2
import lzma
import stat
import struct
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import replace
from typing import BinaryIO

from .models import ArchiveEntry, ArchiveFormatError, Scan, ScanPlan
from .paths import check_name

U32 = 0xFFFFFFFF
U16 = 65535
CD = struct.Struct("<4s6H3I5H2I")
LFH = struct.Struct("<4s5H3I2H")


def _at(fp: BinaryIO, pos: int, n: int) -> bytes:
    if pos < 0 or n < 0:
        raise ArchiveFormatError("Invalid ZIP range")
    fp.seek(pos)
    data = fp.read(n)
    if len(data) != n:
        raise ArchiveFormatError("Truncated ZIP record")
    return data


def directory(fp: BinaryIO, length: int) -> tuple[int, int, int]:
    base = max(0, length - 65557)
    tail = _at(fp, base, length - base)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or i + 22 > len(tail):
        raise ArchiveFormatError("Missing ZIP end record")
    disk, start, n, count, size, offset, comment = struct.unpack_from("<4H2IH", tail, i + 4)
    pos = base + i
    if i + 22 + comment != len(tail) or disk or start or n != count:
        raise ArchiveFormatError("Invalid or multipart ZIP")
    if pos >= 20 and _at(fp, pos - 20, 4) == b"PK\x06\x07":
        disk, location, disks = struct.unpack("<IQI", _at(fp, pos - 16, 16))
        sig, width, _, _, d, s, a, b, c, f = struct.unpack("<4sQ2H2I4Q", _at(fp, location, 56))
        if (
            disk
            or disks != 1
            or sig != b"PK\x06\x06"
            or width < 44
            or location + 12 + width != pos - 20
            or d
            or s
            or a != b
            or count not in (U16, b)
            or size not in (U32, c)
            or offset not in (U32, f)
        ):
            raise ArchiveFormatError("Conflicting ZIP64 end records")
        count, size, offset, pos = b, c, f, location
    if offset + size != pos:
        raise ArchiveFormatError("Invalid ZIP directory extent")
    return offset, size, count


def _extras(data: bytes) -> dict[int, bytes]:
    result: dict[int, bytes] = {}
    pos = 0
    while pos < len(data):
        tag, n = struct.unpack_from("<HH", data, pos)
        pos += 4
        if pos + n > len(data) or (tag in (1, 0x7075) and tag in result):
            raise ArchiveFormatError("Malformed ZIP extra field")
        result[tag] = data[pos : pos + n]
        pos += n
    return result


def _resolve(extra: dict[int, bytes], *values: int) -> list[int]:
    data = extra.get(1, b"")
    result = []
    for i, value in enumerate(values):
        if value == (U16 if i == 3 else U32):
            width = 4 if i == 3 else 8
            if len(data) < width:
                raise ArchiveFormatError("Missing ZIP64 value")
            value = int.from_bytes(data[:width], "little")
            data = data[width:]
        result.append(value)
    return result


def _name(raw: bytes, flags: int) -> str:
    if flags & 0x2041:
        raise ArchiveFormatError("Encrypted ZIP entry")
    return raw.decode("utf8" if flags & 0x800 else "cp437")


def _unicode(scan: Scan, e: ArchiveEntry, extra: dict[int, bytes], raw: bytes) -> None:
    if 0x7075 in extra:
        data = extra[0x7075]
        alt = data[5:].decode()
        if data[:5] != struct.pack("<BI", 1, zlib.crc32(raw)) or alt != e.name:
            scan.issue("ZIP-002", "Conflicting Unicode Path extra field", e, alternate=alt)
            check_name(scan, e, alt)


def _descriptor(fp: BinaryIO, scan: Scan, e: ArchiveEntry, pos: int, end: int) -> None:
    data = _at(fp, pos, min(24, end - pos))
    matches = []
    for signature in (b"", b"PK\x07\x08"):
        for fmt in ("<III", "<IQQ"):
            if fmt == "<III" and max(e.size, e.compressed_size) > U32:
                continue
            expected = signature + struct.pack(fmt, e.crc, e.compressed_size, e.size)
            if data.startswith(expected):
                matches.append(pos + len(expected))
    if end not in matches and len(matches) != 1:
        scan.issue("ZIP-002", "Invalid or ambiguous data descriptor", e, offset=pos)


def _local(
    fp: BinaryIO, scan: Scan, e: ArchiveEntry, raw: bytes, flags: int, end: int
) -> ArchiveEntry:
    sig, _, bits, method, _, _, crc, packed, size, n, x = LFH.unpack(_at(fp, e.offset, 30))
    if sig != b"PK\x03\x04":
        raise ArchiveFormatError("Missing local header")
    name = _at(fp, e.offset + 30, n)
    local = _name(name, bits)
    extra = _extras(_at(fp, e.offset + 30 + n, x))
    _unicode(scan, e, extra, name)
    if name != raw or bits != flags or method != e.method or local != e.name:
        scan.issue("ZIP-002", "Local name, flags or method differs", e, local=local)
        check_name(scan, e, local)
    descriptor = bool(flags & 8)
    if 1 in extra:
        # Local ZIP64 fields come as a pair, even for a small streamed file.
        if len(extra[1]) != 16:
            raise ArchiveFormatError("Invalid local ZIP64 size pair")
        wide_size, wide_packed = struct.unpack("<QQ", extra[1])
        for small, wide in ((size, wide_size), (packed, wide_packed)):
            if small not in (U32, wide) and not (descriptor and (small == 0 or wide == 0)):
                scan.issue("ZIP-002", "Conflicting local ZIP64 sizes", e)
        size, packed = wide_size, wide_packed
    elif not descriptor and U32 in (size, packed):
        raise ArchiveFormatError("Missing local ZIP64 extra field")
    for label, value, want in (
        ("CRC", crc, e.crc),
        ("size", size, e.size),
        ("compressed size", packed, e.compressed_size),
    ):
        if value != want and not (
            descriptor and (value == 0 or (label != "CRC" and value in (U32, 2**64 - 1)))
        ):
            scan.issue("ZIP-002", f"Local {label} differs", e)
    start = e.offset + 30 + n + x
    stop = start + e.compressed_size
    if stop > end:
        scan.issue("ZIP-005", "Overlapping ZIP entry or directory", e)
    elif descriptor:
        _descriptor(fp, scan, e, stop, end)
    return replace(e, raw_name=local, data_offset=start)


def _chunks(fp: BinaryIO, e: ArchiveEntry) -> Iterator[bytes]:
    fp.seek(e.data_offset)
    left = e.compressed_size
    decoder: bz2.BZ2Decompressor | lzma.LZMADecompressor
    if e.method == 12:
        decoder = bz2.BZ2Decompressor()
    elif e.method == 14:
        # ZIP LZMA stores the five LZMA1 properties after a version and length.
        header = _at(fp, e.data_offset, 9)
        prop = header[4]
        dictionary = int.from_bytes(header[5:], "little")
        if header[2:4] != b"\x05\x00" or dictionary > 64 << 20 or left < 9:
            raise ArchiveFormatError("Unsupported LZMA properties")
        decoder = lzma.LZMADecompressor(
            lzma.FORMAT_RAW,
            filters=[
                {
                    "id": lzma.FILTER_LZMA1,
                    "lc": prop % 9,
                    "lp": prop // 9 % 5,
                    "pb": prop // 45,
                    "dict_size": dictionary,
                }
            ],
        )
        left -= 9
    elif e.method == 8:
        inflater = zlib.decompressobj(-15)
    elif e.method != 0:
        raise ArchiveFormatError("Unsupported ZIP method")
    while left:
        data = fp.read(min(left, 65536))
        if not data:
            raise ValueError("Truncated compressed data")
        left -= len(data)
        if e.method == 0:
            yield data
        elif e.method == 8:
            while True:
                chunk = inflater.decompress(data, 65536)
                yield chunk
                if inflater.unused_data:
                    raise ValueError("Trailing deflate data")
                data = inflater.unconsumed_tail
                if not data and len(chunk) < 65536:
                    break
        else:
            while True:
                yield decoder.decompress(data, 65536)
                if decoder.eof or decoder.needs_input:
                    break
                data = b""
            if decoder.unused_data:
                raise ValueError("Trailing compressed data")
    if (e.method == 8 and not inflater.eof) or (e.method in (12, 14) and not decoder.eof):
        raise ValueError("Incomplete compressed stream")


def read_zip(fp: BinaryIO, scan: Scan) -> ScanPlan:
    pos, length, count = directory(fp, scan.compressed)
    if count > scan.policy.max_entry_count or length > 64 << 20:
        scan.limit("ZIP entry count or directory size limit exceeded")
    end = pos + length
    records: list[tuple[bytes, int]] = []
    while pos < end:
        (
            sig,
            creator,
            _,
            flags,
            method,
            _,
            _,
            crc,
            packed,
            size,
            n,
            x,
            c,
            disk,
            _,
            attrs,
            offset,
        ) = CD.unpack(_at(fp, pos, 46))
        if sig != b"PK\x01\x02":
            raise ArchiveFormatError("Invalid central record")
        raw = _at(fp, pos + 46, n)
        extra = _extras(_at(fp, pos + 46 + n, x))
        pos += 46 + n + x + c
        size, packed, offset, disk = _resolve(extra, size, packed, offset, disk)
        if disk:
            raise ArchiveFormatError("Multipart ZIP")
        name = _name(raw, flags)
        mode = attrs >> 16 if creator >> 8 in (3, 19) else 0
        kind = "dir" if name.endswith("/") or stat.S_ISDIR(mode) else "file"
        if stat.S_ISLNK(mode):
            kind = "symlink"
        elif stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
            kind = "special"
        e = ArchiveEntry(
            len(records), name, name, kind, size, packed, mode, offset, 0, method=method, crc=crc
        )
        scan.add(e)
        if (name.endswith("/") and stat.S_ISREG(mode)) or (
            stat.S_ISDIR(mode) and not name.endswith("/")
        ):
            scan.issue("ZIP-002", "Unix mode and directory spelling disagree", e)
        records.append((raw, flags))
        _unicode(scan, e, extra, raw)
        if kind in ("symlink", "special") or (kind == "dir" and size):
            scan.issue("ZIP-004", "Link, special file or directory payload", e)
        if size > packed * scan.policy.max_compression_ratio:
            scan.limit("ZIP expansion ratio limit exceeded", e)
    if pos != end or count != len(records):
        raise ArchiveFormatError("ZIP directory count or length mismatch")
    boundary = end - length
    for e in sorted(scan.entries, key=lambda e: e.offset, reverse=True):
        scan.entries[e.ordinal] = _local(fp, scan, e, *records[e.ordinal], boundary)
        boundary = e.offset
    with zipfile.ZipFile(fp) as archive:
        for e, info in zip(scan.entries, archive.infolist(), strict=True):
            if (
                info.orig_filename,
                info.header_offset,
                info.file_size,
                info.compress_size,
                info.CRC,
                info.compress_type,
                info.flag_bits,
            ) != (
                e.name,
                e.offset,
                e.size,
                e.compressed_size,
                e.crc,
                e.method,
                records[e.ordinal][1],
            ):
                scan.issue("ZIP-002", "ZipInfo disagrees with central record", e)

    def read(e: ArchiveEntry) -> Iterator[bytes]:
        size = crc = 0
        for chunk in _chunks(fp, e):
            size += len(chunk)
            if (
                size > scan.policy.max_member_bytes
                or size > e.compressed_size * scan.policy.max_compression_ratio
                or scan.total - e.size + size > scan.policy.max_total_bytes
            ):
                scan.limit("Streamed ZIP expansion limit exceeded", e)
            if size > e.size:
                raise ValueError("Uncompressed size exceeds directory size")
            crc = zlib.crc32(chunk, crc)
            yield chunk
        if size != e.size or crc != e.crc:
            raise ValueError("ZIP length or CRC mismatch")

    # Do not repeatedly decompress overlapping ranges.
    if any(f.rule_id == "ZIP-005" for f in scan.findings):
        return ScanPlan(tuple(scan.entries), read)
    for e in scan.entries:
        try:
            if e.kind == "symlink":
                if e.size > 65536:
                    scan.limit("ZIP link payload too large", e)
                target = b"".join(read(e)).decode("utf8", "replace")
                scan.entries[e.ordinal] = replace(e, link=target)
            else:
                for _ in read(e):
                    pass
        except (ValueError, zlib.error, EOFError, OSError, lzma.LZMAError) as exc:
            scan.issue("ZIP-005", str(exc), e)
            break
    return ScanPlan(tuple(scan.entries), read)
