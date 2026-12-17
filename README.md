# unpackguard

[![CI](https://github.com/omimibot/unpackguard/actions/workflows/ci.yml/badge.svg)](https://github.com/omimibot/unpackguard/actions/workflows/ci.yml)

**Zero-dependency static security auditor and safe extractor for `tar`, `zip`, Python wheel (`.whl`), and source distribution (`sdist`) archives.**

`unpackguard` inspects untrusted archives purely from an immutable snapshot — **never extracting a single byte to disk during audit** — and detects extraction-time attacks, parser differentials, cross-platform filesystem collisions, and Python packaging supply-chain hazards that standard library wrappers miss.

## Why `unpackguard`?

Standard extraction filters (`tarfile.data_filter`, `zipfile.extractall`) only catch a subset of archive threats, vary across Python patch levels and operating systems, and do not inspect packaging integrity:

- **Tar extraction & symlink chains (`TAR-001` – `TAR-008`)**: Detects Tar-Slip, escaping symlinks, multi-hop symlink chains & linked ancestors independent of entry order or host `PATH_MAX` (covering CVE-2025-4517 and similar bypasses), unsafe hardlinks, device/FIFO entries, setuid/setgid bits, raw-header vs PAX override smuggling, and decompression bombs.
- **ZIP binary & parser differentials (`ZIP-001` – `ZIP-005`)**: Parses raw binary EOCD, ZIP64, Central Directory, Local File Headers, and bit-3 data descriptors via `struct` to detect Zip-Slip, **LFH vs Central Directory filename/CRC/size mismatches**, duplicate entry shadowing, Unix symlinks, overlapping payload spans, and zip bombs.
- **Cross-platform filesystem aliasing (`FS-001` – `FS-002`)**: Detects Windows reserved device names (`CON`, `NUL`, `COM1`, ...), trailing dots/spaces, NTFS alternate data streams, control/NUL bytes, Windows case/backslash collisions, and **macOS APFS Unicode NFD/NFC canonical equivalence collisions** (e.g. `café` vs `cafe\u0301`).
- **Python distribution supply-chain checks (`PY-001` – `PY-004`)**: Verifies PEP 427 wheel `RECORD` SHA-256/384/512 digests and sizes (catching tampered files and unrecorded ghost files), detects executable `.pth` lines (both CPython 3.11–3.14 column-zero and CPython 3.15+ whitespace-stripped `import` statements), flags `sitecustomize` / `usercustomize` startup hooks (modules, packages, bytecode, extensions), and validates wheel/sdist metadata structure.
- **Policy-gated atomic extraction (`safe_extract`)**: Audits once from an immutable snapshot, enforces mandatory containment (regular files and directories only — never calls `extractall`), stages into a private sibling directory, and publishes atomically via rename.
- **CI-ready output**: Terminal-safe text (neutralizing ANSI/control escape injection), structured JSON, and **SARIF 2.1.0** for native GitHub Code Scanning integration.
- **Zero runtime dependencies**: Pure Python 3.11+ standard library.

## Installation

```bash
pip install unpackguard
```

Or directly from source:

```bash
pip install git+https://github.com/omimibot/unpackguard.git
```

### Install from GitHub Releases

Download the wheel, source archive and `SHA256SUMS.txt` from the same
[GitHub Release](https://github.com/omimibot/unpackguard/releases).
For v0.4.0, run these commands from the download directory in a Python 3.11+
virtual environment.

```bash
sha256sum --check SHA256SUMS.txt
python -m pip install ./unpackguard-0.4.0-py3-none-any.whl
unpackguard --version
```

On macOS use `shasum -a 256 -c SHA256SUMS.txt`. On Windows compare
`Get-FileHash *.whl -Algorithm SHA256` with the wheel entry in `SHA256SUMS.txt`.

## Quick Start (CLI)

Audit one or more archives or an entire directory (e.g. `dist/` or a wheelhouse):

```bash
unpackguard audit dist/
```

Audit an archive from stdin and emit SARIF 2.1.0 for GitHub Code Scanning:

```bash
unpackguard audit package.whl --format sarif --output results.sarif
cat archive.tar.gz | unpackguard audit - --format json
```

Choose a trusted parent directory for `--output`. The CLI atomically replaces an
existing regular report file. It rejects symlinks, Windows reparse points,
non-regular destinations and aliases of audited files with exit code 2.

Safely extract an archive (writes nothing to `<dest>` if any finding meets `--fail-on` or mandatory containment fails):

```bash
unpackguard extract release.tar.gz ./unpacked-release
```

List all 19 built-in security rules and CWE mappings:

```bash
unpackguard rules
```

### Offline HTML reports

Use `--format html` with `audit` or `ctf` to save a single file you can open
locally in a modern browser. Styles, icons and scripts are embedded. The report
follows your system theme until you switch between light and dark mode.

```bash
unpackguard audit package.whl --format html --output report.html
unpackguard ctf challenge.zip --format html --output clues.html
```

Select a severity to filter findings across archives, or **Flag hits** to show
only artifacts with matched flags. **All** restores the full view. Filtering
leaves summary totals unchanged. CTF reports include previews and matched flags,
so review them before sharing.

### CTF archive forensics

Search one or more ZIP or TAR files (including gzip, bzip2 and xz compressed
TARs) without extracting anything to disk.

```bash
unpackguard ctf challenge.zip clues.tar.gz
unpackguard ctf challenge.zip --flag-prefix TEAM --max-member-bytes 131072 --format json --output clues.json
```

The inspector checks ZIP archive and entry comments, extra fields, bytes before
the first local header and bytes after the end record and its comment. For TAR
it checks PAX keys and values and looks beyond the end blocks for nonzero data.
Each duplicate name points back to the entry it shadows. Every eligible version
is scanned, even if a later entry would overwrite it.

The default prefixes are `flag`, `ctf`, `picoCTF`, `HTB`, `THM`, `DUCTF` and
`SECCON`. Matching ignores case and checks plain text, Base64 and hex tokens.
`--flag-prefix TEAM` replaces the defaults and searches for `TEAM{...}`.

Regular members larger than 65,536 bytes are skipped by default. Set
`--max-member-bytes 0` to inspect metadata and archive boundaries only.
Encrypted ZIP members and member data containing NUL bytes are skipped.
The inspector limits each input, decompressed TAR stream and total bytes
scanned per archive to 64 MiB each. Exceeding a limit fails the inspection.

```python
from unpackguard import inspect_ctf

report = inspect_ctf("challenge.zip", max_member_bytes=65536)
for item in report.artifacts:
    print(item.kind, item.ordinal, item.member, item.flags)
```

JSON uses `schema_version` `"1.0"` and an `archives` array in argument order.
Each archive has a `source`, an `archive_format` and an `artifacts` array.
Artifacts include a preview, matched flags, a kind and a zero-based byte offset
for the clue or its containing header. TAR offsets refer to the decompressed
stream. Member names and one-based ordinals are null for archive-wide clues.
Successful inspection exits with 0 whether or not flags were found. Usage,
archive and I/O errors exit with 2.

### Policy files

`audit` and `extract` read `.unpackguard.toml` from the current working directory.
They never search parent directories or the archive's directory. Use `--config PATH`
to select a different file, or `--no-config` to skip discovery. In an untrusted
checkout, use `--no-config` or point to a trusted policy outside the checkout.
The Python API only uses the policy you pass in.

```toml
[policy]
fail_on = "medium"
max_entry_count = 10000
max_total_bytes = 536870912
max_member_bytes = 67108864
max_compression_ratio = 200.0
ignore_rules = ["TAR-006"]

[policy.severity_overrides]
PY-004 = "high"
```

Every key is optional. CLI flags override the corresponding file values.

| Policy key | CLI override | Accepted values |
|---|---|---|
| `fail_on` | `--fail-on` | `info`, `low`, `medium`, `high`, `critical` |
| `severity_overrides` | | Table mapping rule IDs to the same severity names |
| `ignore_rules` | `--ignore-rule` | Array of rule IDs |
| `python_checks` | `--python-checks` | Boolean. Omit for automatic detection. CLI accepts `auto`, `on`, `off`. |
| `target_python_minor` | `--target-python` | Nonnegative integer, e.g. `15` for Python 3.15 |
| `max_compression_ratio` | `--max-ratio` | Positive finite number |
| `max_entry_count` | `--max-entries` | Nonnegative integer |
| `max_total_bytes` | `--max-total-bytes` | Nonnegative integer |
| `max_archive_bytes`, `max_member_bytes`, `max_path_depth`, `max_link_hops` | | Nonnegative integers |

Unknown keys, invalid values, and unreadable or malformed policy files produce
exit code 2. Use `unpackguard rules` to look up valid IDs.

### Ignoring findings

```bash
unpackguard audit dist/ --config ci.toml --fail-on high
unpackguard audit dist/ --ignore-rule TAR-006,PY-004 --ignore-rule PY-003
unpackguard extract release.tar.gz ./out --no-config --ignore-rule TAR-006
```

Repeated and comma-separated IDs form one list that replaces `ignore_rules`
for that invocation. Suppressed findings are excluded from text and HTML output, JSON
findings and severity counts, and SARIF results. SARIF retains the full rule
catalog. Only remaining findings count toward `fail_on` and publication.

Incomplete scans always fail. During extraction, only `PY-*` and `TAR-006`
can be suppressed. Mandatory archive and filesystem checks still report
findings and block publication, including for links and unsafe paths.

### Exit Codes

| Code | Meaning |
|---:|---|
| `0` | CTF inspection succeeded, or all audited archives passed below `--fail-on` with `complete=True` (and `published=True` for `extract`). |
| `1` | One or more findings met or exceeded `--fail-on` (or an incomplete scan / mandatory extraction refusal occurred). |
| `2` | CLI usage or configuration error, unreadable/inaccessible input, unsupported/malformed archive, or destination error (errors take precedence across multiple inputs). |

## Python API

```python
from pathlib import Path
from unpackguard import AuditPolicy, Severity, audit_archive, audit_path, safe_extract

# 1. Audit a single archive (path or binary stream)
report = audit_archive("dist/demo-1.0.0-py3-none-any.whl")
assert report.complete and report.passed, report.findings

# 2. Customize thresholds and resource ceilings
policy = AuditPolicy(
    fail_on=Severity.MEDIUM,
    max_compression_ratio=50.0,
    target_python_minor=15,  # include Python 3.15+ whitespace-indented .pth rules
)
reports = audit_path(Path("dist"), policy=policy, recursive=True)

# 3. Policy-gated atomic extraction (destination must not exist yet)
extract_report = safe_extract("release.tar.gz", Path("./out"), policy=policy)
if extract_report.published:
    print("Safely extracted to ./out")
```

## Rule Catalog

| Rule ID | Default | CWE | Summary |
|---|---|---|---|
| `TAR-001` | high | CWE-22 | Absolute or traversing tar member path |
| `TAR-002` | critical | CWE-59 | Escaping symbolic link (or link present during extraction) |
| `TAR-003` | high | CWE-59 | Link chain escape, cycle, or extraction through a linked ancestor |
| `TAR-004` | high | CWE-59 | Hard link (with target safety evidence) |
| `TAR-005` | high | CWE-73 | Device node, FIFO, or unsupported special tar type |
| `TAR-006` | high | CWE-250 | Setuid or setgid mode bits |
| `TAR-007` | high | CWE-436 | Suspicious divergence between raw ustar header and PAX override |
| `TAR-008` | high | CWE-409 | Tar decompression or metadata resource ceiling exceeded |
| `ZIP-001` | high | CWE-22 | Absolute or traversing ZIP member path |
| `ZIP-002` | high | CWE-436 | Conflicting Local File Header, Central Directory, or data descriptor metadata |
| `ZIP-003` | high | CWE-694 | Duplicate Central Directory entry shadowing another entry |
| `ZIP-004` | high | CWE-59 | Unix symlink or special file in ZIP |
| `ZIP-005` | high | CWE-409 | ZIP resource ceiling exceeded, CRC/length mismatch, or overlapping spans |
| `FS-001` | high | CWE-706 | Unsafe platform filename spelling, control/NUL byte, or Windows reserved name |
| `FS-002` | high | CWE-706 | Cross-platform alias collision (Windows case, macOS NFD, file/dir conflict, duplicate tar name) |
| `PY-001` | high | CWE-354 | Wheel `RECORD` syntax, coverage, SHA digest, or byte size failure |
| `PY-002` | high | CWE-94 | Executable `import` statement inside a `.pth` file |
| `PY-003` | high | CWE-829 | `sitecustomize` or `usercustomize` startup hook on import path |
| `PY-004` | medium | CWE-20 | Inconsistent wheel metadata or Python sdist structure |

## GitHub Actions Integration (SARIF)

```yaml
- name: Audit release artifacts
  run: |
    pip install unpackguard
    unpackguard audit dist/ --format sarif --output unpackguard.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: unpackguard.sarif
```

## Security Model & Limitations

- **Static inspection only**: `unpackguard` never imports, builds, or executes archive contents. A clean audit verifies structural, extraction, and `RECORD` integrity, **not** cryptographic publisher authenticity or arbitrary Python code safety inside normal `.py` modules.
- **Extraction threat model**: `safe_extract()` extracts only regular files and directories (links and special files are always refused during extraction regardless of `fail_on`). It requires `dest` not to exist under an existing, trusted parent directory under exclusive caller control (standard POSIX/Windows rename cannot defend against an attacker with write access to the parent directory itself).
- **Platform permissions**: Fresh files (`0o600`) and directories (`0o700`) use restrictive POSIX modes; on Windows, filesystem permissions inherit from the parent directory ACL according to OS and CPython version behavior.
- See [ARCHITECTURE.md](ARCHITECTURE.md) for detailed binary parser and extraction invariants and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and pull request guidance
and [CHANGELOG.md](CHANGELOG.md) for release history.

```bash
python -m venv .venv
.venv/bin/pip install -e . pytest pytest-cov mypy ruff jsonschema types-jsonschema
.venv/bin/pytest --cov=unpackguard --cov-report=term-missing
.venv/bin/mypy
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
```

## License

MIT — see [LICENSE](LICENSE). Vendored test schema notices are documented in [tests/THIRD_PARTY_NOTICES.md](tests/THIRD_PARTY_NOTICES.md).
