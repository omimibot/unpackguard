"""Snapshot, audit and optionally publish an archive in one operation."""

import lzma
import os
import shutil
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import BinaryIO

from .models import (
    ArchiveEntry,
    ArchiveFormatError,
    AuditPolicy,
    AuditReport,
    DestinationError,
    IncompleteScan,
    Scan,
    ScanPlan,
)
from .paths import check_paths, components
from .python_audit import audit_python
from .tar_audit import read_tar
from .zip_audit import directory, read_zip

PathLike = str | os.PathLike[str]
Source = PathLike | BinaryIO
_SUFFIXES = (".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar", ".zip", ".whl")
_MAGIC = {b"\x1f\x8b": "gz", b"BZh": "bz2", b"\xfd7zXZ\0": "xz"}


def _snapshot(stream: BinaryIO, fp: BinaryIO, scan: Scan) -> None:
    limit = scan.policy.max_archive_bytes
    while True:
        chunk = stream.read(min(65536, limit + 1 - scan.compressed))
        if not isinstance(chunk, bytes):
            raise ArchiveFormatError("Expected binary stream")
        if not chunk:
            break
        if not scan.compressed and chunk.startswith(b"PK"):
            scan.fmt = "zip"
        scan.compressed += len(chunk)
        if scan.compressed > limit:
            scan.limit("Archive input byte limit exceeded")
        fp.write(chunk)
    fp.seek(0)


def _inspect(fp: BinaryIO, scan: Scan, stack: ExitStack, hint: str | None) -> ScanPlan:
    header = fp.read(512)
    compression = next((v for k, v in _MAGIC.items() if header.startswith(k)), "")
    tar = bool(compression) or header == bytes(512)
    if not tar:
        try:
            tarfile.TarInfo.frombuf(header, "utf8", "surrogateescape")
            tar = True
        except tarfile.HeaderError:
            pass
    try:
        directory(fp, scan.compressed)
    except ArchiveFormatError:
        if not tar:
            raise ArchiveFormatError("Unrecognized or malformed archive") from None
    else:
        if tar:
            raise ArchiveFormatError("Ambiguous ZIP and tar container")
    scan.fmt = "tar" if tar else "zip"
    suffix = next((s[1:] for s in _SUFFIXES if scan.source.lower().endswith(s)), "")
    for declared in (suffix, (hint or "").lower().lstrip(".")):
        if not declared:
            continue
        if declared not in {s[1:] for s in _SUFFIXES} or (declared in ("zip", "whl")) == tar:
            raise ArchiveFormatError(f"Incompatible format {declared}")
        if (declared.startswith("tar.") or declared == "tgz") and compression != (
            "gz" if declared == "tgz" else declared[4:]
        ):
            raise ArchiveFormatError("Incorrect declared tar compression")
    fp.seek(0)
    plan = read_tar(fp, scan, stack, compression) if tar else read_zip(fp, scan)
    check_paths(scan)
    if any(f.rule_id == "ZIP-005" for f in scan.findings):
        raise IncompleteScan
    audit_python(scan, plan, compression, (hint or "").lower().lstrip("."))
    return plan


def _directory(path: Path) -> None:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise DestinationError(f"Unsafe directory {path}")


def _absent(dest: Path) -> None:
    try:
        dest.lstat()
    except FileNotFoundError:
        return
    raise DestinationError(f"Destination exists {dest}")


def _write(stage: Path, e: ArchiveEntry, plan: ScanPlan) -> int:
    parts = components(e.name)
    dirs = parts if e.kind == "dir" else parts[:-1]
    relative = os.open in os.supports_dir_fd and os.mkdir in os.supports_dir_fd
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    with ExitStack() as stack:
        parent = stage
        fd = None
        if relative:
            fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | nofollow)
            stack.callback(os.close, fd)
        for part in dirs:
            parent /= part
            try:
                os.mkdir(part if relative else parent, 0o700, dir_fd=fd)
            except FileExistsError:
                _directory(parent)
            if relative:
                fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=fd)
                stack.callback(os.close, fd)
        if e.kind == "dir":
            return 0
        if e.kind != "file" or not parts:
            raise DestinationError("Invalid extraction plan")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow | getattr(os, "O_BINARY", 0)
        handle = os.open(parts[-1] if relative else parent / parts[-1], flags, 0o600, dir_fd=fd)
        size = 0
        with os.fdopen(handle, "wb") as output:
            for chunk in plan.read(e):
                size += len(chunk)
                if size > e.size or output.write(chunk) != len(chunk):
                    raise DestinationError("Unexpected copy length")
        if size != e.size:
            raise DestinationError("Incomplete file")
        return size


def _publish(dest: Path, plan: ScanPlan, scan: Scan) -> None:
    try:
        dest = dest.absolute()
        for parent in reversed(dest.parents):
            _directory(parent)
        _absent(dest)
        stage = Path(tempfile.mkdtemp(dir=dest.parent, prefix=".unpackguard-"))
        try:
            total = 0
            for entry in plan.entries:
                total += _write(stage, entry, plan)
                if total > scan.policy.max_total_bytes:
                    raise DestinationError("Output limit exceeded")
            _absent(dest)
            os.rename(stage, dest)
        except BaseException:
            shutil.rmtree(stage)
            raise
    except (OSError, ValueError) as exc:
        raise DestinationError(f"{dest}: {exc}") from exc


def _run(
    source: Source, policy: AuditPolicy | None, hint: str | None = None, dest: Path | None = None
) -> AuditReport:
    label = (
        os.fspath(source)
        if isinstance(source, (str, os.PathLike))
        else str(getattr(source, "name", "<stream>"))
    )
    scan = Scan(policy or AuditPolicy(), label, dest is not None)
    if label.lower().endswith((".whl", ".zip")) or hint in ("zip", "whl"):
        scan.fmt = "zip"
    with ExitStack() as stack:
        complete = True
        try:
            fp = stack.enter_context(tempfile.TemporaryFile())
            if isinstance(source, (str, os.PathLike)):
                with open(source, "rb") as stream:
                    _snapshot(stream, fp, scan)
            else:
                _snapshot(source, fp, scan)
            plan = _inspect(fp, scan, stack, hint)
        except IncompleteScan:
            complete = False
        except (
            ArchiveFormatError,
            OSError,
            ValueError,
            TypeError,
            RecursionError,
            EOFError,
            OverflowError,
            struct.error,
            tarfile.TarError,
            zipfile.BadZipFile,
            zlib.error,
            lzma.LZMAError,
            NotImplementedError,
        ) as exc:
            raise ArchiveFormatError(f"{label}: {exc}") from exc
        ordered = sorted(
            # Keep all findings available to parser safety checks until scanning finishes.
            (
                f
                for f in scan.findings
                if f.rule_id not in scan.policy.ignore_rules or scan.mandatory(f.rule_id)
            ),
            key=lambda f: (f.ordinal if f.ordinal is not None else -1, f.rule_id, f.offset or 0),
        )
        report = AuditReport(
            label,
            scan.fmt,
            len(scan.entries),
            scan.compressed,
            scan.total,
            tuple(ordered),
            scan.policy.fail_on,
            complete,
        )
        if dest is not None and report.passed:
            _publish(dest, plan, scan)
            return replace(report, published=True)
        return report


def audit_archive(
    source: Source, *, policy: AuditPolicy | None = None, format_hint: str | None = None
) -> AuditReport:
    """Audit a path or a binary stream at its current position."""
    return _run(source, policy, format_hint)


def safe_extract(
    source: Source, dest: PathLike, *, policy: AuditPolicy | None = None
) -> AuditReport:
    """Publish under a trusted parent exclusively controlled by the caller."""
    return _run(source, policy, dest=Path(dest))


def _raise_walk_error(error: OSError) -> None:
    raise error


def audit_path(
    path: PathLike, *, policy: AuditPolicy | None = None, recursive: bool = True
) -> tuple[AuditReport, ...]:
    """Audit a file or discover archives by suffix in stable path order."""
    return tuple(audit_archive(p, policy=policy) for p in _discover(path, recursive))


def _discover(path: PathLike, recursive: bool) -> list[Path]:
    root = Path(path)
    try:
        mode = root.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise ArchiveFormatError(f"{root}: explicit symlink input")
        if stat.S_ISREG(mode):
            return [root]
        if not stat.S_ISDIR(mode):
            raise ArchiveFormatError(f"{root}: expected a file or directory")
        candidates = []
        for parent, dirs, files in os.walk(root, followlinks=False, onerror=_raise_walk_error):
            if not recursive:
                dirs.clear()
            for name in files:
                candidate = Path(parent) / name
                if name.lower().endswith(_SUFFIXES) and stat.S_ISREG(candidate.lstat().st_mode):
                    candidates.append(candidate)
    except OSError as exc:
        raise ArchiveFormatError(f"{root}: {exc}") from exc
    return sorted(candidates)
