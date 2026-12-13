"""Static distribution checks over physical entries, without importing packages."""

import base64
import csv
import hashlib
import io
import re
import tomllib
from email.parser import BytesHeaderParser
from pathlib import Path

from .models import ArchiveEntry, Scan, ScanPlan
from .paths import components


def _data(scan: Scan, plan: ScanPlan, e: ArchiveEntry) -> bytes:
    if e.size > 8 << 20:
        scan.limit("Python metadata size limit exceeded", e)
    return b"".join(plan.read(e))


def _record(
    scan: Scan, plan: ScanPlan, files: dict[str, ArchiveEntry], record: ArchiveEntry
) -> None:
    exempt = {record.name + ".jws", record.name + ".p7s"}
    seen: set[str] = set()
    try:
        csv_text = _data(scan, plan, record).decode("utf8")
        reader = csv.reader(io.StringIO(csv_text, newline=""), strict=True)
        for row in reader:
            line = reader.line_num
            if len(row) != 3:
                scan.issue("PY-001", "Expected three RECORD columns", record, line=line)
                continue
            name, digest, size = row
            if name in seen:
                scan.issue("PY-001", "Duplicate RECORD row", record, line=line, path=name)
                continue
            seen.add(name)
            e = files.get(name)
            if e is None:
                scan.issue("PY-001", "RECORD row for absent file", record, line=line, path=name)
            elif name in exempt:
                scan.issue("PY-001", "Signature file listed in RECORD", e, line=line)
            elif name == record.name:
                if digest or size:
                    scan.issue(
                        "PY-001", "RECORD self-row must have empty hash and size", e, line=line
                    )
            else:
                if size != str(e.size):
                    scan.issue("PY-001", "Incorrect RECORD size", e, line=line)
                alg, sep, value = digest.partition("=")
                if not sep or alg not in ("sha256", "sha384", "sha512"):
                    scan.issue("PY-001", "Missing or unsupported hash algorithm", e, line=line)
                    continue
                h = hashlib.new(alg)
                for chunk in plan.read(e):
                    h.update(chunk)
                if base64.urlsafe_b64encode(h.digest()).rstrip(b"=").decode() != value:
                    scan.issue("PY-001", "Incorrect RECORD digest", e, line=line)
    except (UnicodeError, csv.Error) as exc:
        scan.issue("PY-001", f"Invalid UTF-8 CSV in RECORD ({exc})", record)
    for name, e in files.items():
        if name not in seen and name not in exempt:
            scan.issue("PY-001", "File missing from RECORD", e)


def _startup(scan: Scan, plan: ScanPlan, e: ArchiveEntry) -> None:
    parts = components(e.name)
    if len(parts) >= 3 and parts[0].endswith(".data") and parts[1] in ("purelib", "platlib"):
        parts = parts[2:]
    if not parts:
        return
    name = parts[0]
    if (len(parts) > 1 and name in ("sitecustomize", "usercustomize")) or (
        len(parts) == 1
        and re.fullmatch(r"(?:site|user)customize\.(?:pyc?|(?:.+\.)?(?:so|pyd))", name)
    ):
        scan.issue("PY-003", "Automatic Python startup hook", e)
    if len(parts) == 1 and name.endswith(".pth"):
        minor = scan.policy.target_python_minor
        content = _data(scan, plan, e).decode("utf-8-sig" if minor >= 13 else "utf8", "replace")
        for i, line in enumerate(io.StringIO(content, newline=None), 1):
            if minor >= 15:
                line = line.strip()
            if line.startswith(("import ", "import\t")):
                scan.issue("PY-002", "Executable .pth line", e, line=i, target_python=f"3.{minor}")


def _normalize(value: str) -> str:
    return re.sub("[-_.]+", "-", value).casefold()


def _identity(scan: Scan, plan: ScanPlan, e: ArchiveEntry, stem: str) -> None:
    meta = BytesHeaderParser().parsebytes(_data(scan, plan, e))
    name, version = meta.get("Name", ""), meta.get("Version", "")

    if (
        not isinstance(name, str)
        or not isinstance(version, str)
        or not name
        or not version
        or _normalize(stem) != _normalize(f"{name}-{version}")
    ):
        scan.issue("PY-004", "Name or Version disagrees with distribution directory", e)


def audit_python(scan: Scan, plan: ScanPlan, compression: str, hint: str) -> None:
    if scan.policy.python_checks is False:
        return
    source = Path(scan.source).name
    files: dict[str, ArchiveEntry] = {}
    for e in plan.entries:
        if e.kind == "file":
            files.setdefault(e.name, e)
    wheel = (
        hint == "whl"
        or source.lower().endswith(".whl")
        or any(n.endswith(".dist-info/WHEEL") for n in files)
    )
    # A gzip suffix alone is common for ordinary tar archives. Recognize
    # incomplete distributions by their root build files even without PKG-INFO.
    sdist = any(
        n.rpartition("/")[2] == "PKG-INFO"
        or (
            compression == "gz"
            and n.count("/") == 1
            and n.endswith(("/pyproject.toml", "/setup.py"))
        )
        for n in files
    )
    if scan.policy.python_checks and not (wheel or sdist):
        wheel = scan.fmt == "zip"
        sdist = not wheel
    if wheel:
        if scan.fmt != "zip":
            scan.issue("PY-004", "Wheel metadata outside a ZIP archive")
        roots = {
            e.name.split("/")[0]
            for e in plan.entries
            if e.name.split("/")[0].endswith(".dist-info")
        }
        if len(roots) != 1:
            scan.issue("PY-004", "Expected one root .dist-info directory")
        for e in plan.entries:
            if e.kind == "file":
                _startup(scan, plan, e)
                if files[e.name] != e:
                    scan.issue("PY-001", "Duplicate wheel file cannot be uniquely recorded", e)
        if len(roots) != 1:
            if not roots:
                scan.issue("PY-001", "Missing wheel RECORD")
            return
        root = roots.pop()
        stem = root.removesuffix(".dist-info")
        if source.endswith(".whl") and source.count("-") >= 4 and not source.startswith(stem + "-"):
            scan.issue("PY-004", "Wheel filename and .dist-info disagree")
        for leaf in ("METADATA", "WHEEL", "RECORD"):
            entry = files.get(root + "/" + leaf)
            if entry is None:
                scan.issue("PY-004", f"Missing {leaf}")
                if leaf == "RECORD":
                    scan.issue("PY-001", "Missing wheel RECORD")
            elif leaf == "RECORD":
                _record(scan, plan, files, entry)
            elif leaf == "METADATA":
                _identity(scan, plan, entry, stem)
            else:
                headers = BytesHeaderParser().parsebytes(_data(scan, plan, entry))
                version = headers.get("Wheel-Version", "")
                if not isinstance(version, str) or not re.fullmatch(r"1\.[0-9]+", version):
                    scan.issue("PY-004", "Missing or unsupported Wheel-Version", entry)
    elif sdist:
        tops = {e.name.partition("/")[0] for e in plan.entries}
        if len(tops) != 1 or any("/" not in e.name and e.kind != "dir" for e in plan.entries):
            scan.issue("PY-004", "Expected a single sdist top-level directory")
            return
        top = tops.pop()
        pkg = files.get(top + "/PKG-INFO")
        if not pkg:
            scan.issue("PY-004", "Missing regular PKG-INFO")
        else:
            _identity(scan, plan, pkg, top)
        project = files.get(top + "/pyproject.toml")
        if project:
            try:
                config = tomllib.loads(_data(scan, plan, project).decode()).get("project", {})
                if not isinstance(config, dict):
                    raise ValueError
                expected_name, _, expected_version = top.rpartition("-")
                name = config.get("name", expected_name)
                if (
                    not isinstance(name, str)
                    or _normalize(name) != _normalize(expected_name)
                    or config.get("version", expected_version) != expected_version
                ):
                    scan.issue("PY-004", "Static project metadata disagrees with root", project)
            except (ValueError, RecursionError):
                scan.issue("PY-004", "Invalid pyproject.toml", project)
            if compression != "gz" or not re.fullmatch(r".+-.+", top):
                scan.issue("PY-004", "Modern sdist requires gzip tar and name-version root")
            if (
                source.endswith((".tar.gz", ".tgz"))
                and source.removesuffix(".tar.gz").removesuffix(".tgz") != top
            ):
                scan.issue("PY-004", "Sdist filename and root disagree")
        elif top + "/setup.py" not in files:
            scan.issue("PY-004", "Missing pyproject.toml or legacy setup.py")
