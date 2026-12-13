# unpackguard architecture

Python 3.11+, standard library only. Audit one immutable snapshot, preserve every physical entry, and publish only a complete, validated tree. Never import, install, build, or execute archive contents. The audit describes potential hazards and integrity failures. It cannot establish publisher authenticity.

## Package and contracts

All modules live under `src/unpackguard/`. Dependencies run from CLI to engine and formatters, from engine to auditors, and from auditors to shared paths, rules and models. Formatters consume reports and the catalog independently of readers. Proposed production budget is **1,700 typed lines**, excluding tests.

| Module | Lines | Responsibility |
|---|---:|---|
| `__init__.py` | 15 | Re-export only `audit_archive`, `audit_path`, `safe_extract`, `AuditReport`, `Finding`, `AuditPolicy`, `Severity`, `Rule`, `RULES` |
| `models.py` | 110 | Frozen, slotted dataclasses with tuple collections. Private immutable entry and scan-plan records |
| `rules.py` | 120 | Read-only ID → Rule catalog, sole source of defaults and remediation |
| `paths.py` | 160 | Pure lexical checks, collision index and link resolution |
| `tar_audit.py` | 255 | Bounded tar framing, logical members and link graph |
| `zip_audit.py` | 285 | Binary directory and local records, content checks |
| `python_audit.py` | 205 | Wheel, startup and sdist checks over the shared entry view |
| `engine.py` | 290 | Detection, budgets, orchestration, extraction and publication |
| `formatters.py` | 145 | Terminal, JSON and SARIF serialization |
| `cli.py`, `__main__.py` | 115 | argparse, exit status and shared console/module entry point |

**Public values.** Severity is an ordered frozen value with fixed ranks info < low < medium < high < critical. Rule holds ID, CWE, description, default severity and remediation. Finding carries ID, effective severity, member name and ordinal, message and optional offset or line. AuditPolicy holds fail_on (default high), severity overrides, target Python minor and resource ceilings. AuditReport holds source, detected format, counts, byte totals, ordered findings, threshold and completeness. Derive failure from any effective severity ≥ threshold. Track extraction eligibility separately. During extraction, promote mandatory safety refusals to critical findings under the applicable rule, even when the audit-only severity is lower.

**Calls.** All accept a keyword policy. `audit_archive(source)` returns one report for a path or binary stream. `audit_path(path)` returns a tuple of reports for one file or recursively discovered archives in sorted order, skipping symlinks and unrelated files. `safe_extract(source, dest)` returns the report on publication or policy refusal, with an explicit published flag. All three share one internal scan. Malformed, unsupported or unreadable input raises a typed error with source context. Never report an incomplete scan as clean. A proven resource violation stops the scan with a blocking finding and completeness false.

**Data flow.** Bound input before copying it into a private seekable snapshot. Identify ZIP by validated records, gzip/bzip2/xz by magic followed by tar validation, and plain tar by header checksum or valid empty framing. Suffixes guide discovery and package intent, including .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz, .zip and .whl. Reject ambiguous containers and incompatible declared formats. Recognize wheels by suffix or metadata, sdists by package markers. Never classify every tarball as Python.

Readers expose ordinal, original and effective names, kind, sizes, mode, link target, offsets and a bounded content opener keyed by physical entry. Keep handles inside the scan context. Index all entries before graph checks. Share streamed digests and small bounded metadata with Python checks. Sort findings by ordinal, rule ID and offset. No name-based lookup may silently select a duplicate.

## Rule catalog

Each row gives the proposed default and primary CWE. Shared filesystem checks apply to both readers.

| ID | Severity | CWE | Trigger | Remediation |
|---|---|---:|---|---|
| TAR-001 | high | 22 | Absolute or traversing member | Use relative components |
| TAR-002 | critical | 59 | Escaping symlink or extraction of a link | Remove or retarget link |
| TAR-003 | high | 59 | Link chain escape, cycle or linked ancestor | Flatten linked paths |
| TAR-004 | high | 59 | Hardlink, with target safety evidence | Store file bytes |
| TAR-005 | high | 73 | Device, FIFO or unsupported special type | Omit special entries |
| TAR-006 | high | 250 | Setuid or setgid bits | Clear privileged bits |
| TAR-007 | high | 436 | Suspicious raw and effective name or link divergence | Regenerate consistent headers |
| TAR-008 | high | 409 | Tar resource limit exceeded | Reduce expansion or split archive |
| ZIP-001 | high | 22 | Absolute or traversing member | Use relative components |
| ZIP-002 | high | 436 | Conflicting local, directory or descriptor metadata | Rebuild ZIP from trusted files |
| ZIP-003 | high | 694 | Repeated entry shadows another | Keep one entry per name |
| ZIP-004 | high | 59 | Unix symlink or special entry | Store regular files |
| ZIP-005 | high | 409 | ZIP resource limit or overlapping payloads | Repack disjoint bounded entries |
| FS-001 | high | 706 | Unsafe platform spelling or reserved name | Rename portably |
| FS-002 | high | 706 | Aliases, repeated tar names or file/directory conflict | Assign unique compatible paths |
| PY-001 | high | 354 | RECORD syntax, coverage, hash or size failure | Regenerate wheel and RECORD |
| PY-002 | high | 94 | Executable .pth line | Remove startup code |
| PY-003 | high | 829 | sitecustomize.py or usercustomize.py on import path | Remove automatic hooks |
| PY-004 | medium | 20 | Inconsistent wheel metadata or sdist structure | Rebuild compliant distribution |

## Reader invariants

**Paths.** Preserve raw evidence. Check POSIX and Windows interpretations before collapsing separators or dot components. Reject NUL, rooted paths, parent components, drive-relative forms, UNC/device prefixes, alternate streams, illegal characters, trailing dots/spaces and reserved device stems even with extensions. Treat backslashes as potential separators and refuse ambiguous output spellings. Index exact, Windows case-insensitive and NFD + casefold keys for every prefix, including implicit directories. The latter approximates case-insensitive APFS. Never rewrite output to a collision key. Resolve symlink targets component by component relative to the link parent, hardlinks from archive root. Expand each linked prefix before processing subsequent parents. Bound hops, detect cycles and check ancestors independent of entry order. Never consult the host filesystem for link resolution.

**Tar.** Decompress once into bounded scratch storage. Count actual expanded bytes including padding and metadata, logical file sizes and whole-stream expansion ratio. Cap extension lengths before handing data to tarfile. Walk checksummed 512-byte blocks, following padded PAX global/local and GNU long-name/link records to the actual member header. Respect effective size for framing. Reject unsupported sparse layouts. Reconcile with public TarInfo fields. [CPython tarfile](https://github.com/python/cpython/blob/3.11/Lib/tarfile.py#L1439) can assign the extension's offset to the member.

Compare ustar prefix plus name and the separate linkname with effective PAX path and linkpath. Test both interpretations for hazards. Recognize byte-width truncation, known writer placeholders and reproducible ASCII replacement for Unicode. Length or Unicode alone never excuses an unrelated override. Flag unexplained divergence with both values and offsets. PAX allows arbitrary replacements, so this is a heuristic. Include fixtures for benign writers and conflicting short names.

**ZIP.** Follow [PKWARE APPNOTE §§4.3–4.6](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT). Bound end records, ZIP64 locator, directory bytes and actual entry count before constructing ZipFile. Reject multipart and encrypted input. Use little-endian struct layouts for central records and 30-byte local headers. Validate signatures, lengths, ranges and disjoint spans. Parse extra fields as bounded tag-length-value records. Resolve 0x0001 sentinel fields in specified order, including central offset and disk where applicable. Handle local ZIP64 size pairs even for small streamed files.

Compare original filename bytes, flags, method and decoded identities before normalization. Bit 11 selects strict UTF-8, otherwise CP437. Check any Unicode Path extra against its filename CRC and effective identity. Cross-check ZipInfo by ordinal. Inspect Unix external mode bits and read bounded symlink payloads as targets.

With bit 3 clear, compare CRC and resolved sizes directly. With bit 3 set, accept zero or ZIP64 placeholders. Locate the descriptor using the central compressed length, never by scanning for a signature. Match optional signature and 32/64-bit size variants against central values and boundaries, including CRC equal to the signature. Reject unresolved ambiguity. Stream to EOF and check actual length and CRC. Apply per-entry and aggregate expansion limits, including zero compressed length with nonempty output.

**Python.** Require one matching root .dist-info with METADATA, WHEEL and RECORD. Parse strict UTF-8 CSV with exactly three columns, preserving quoted commas and newlines. Reject duplicate rows. Compare exact regular-file paths in both directions, naming unlisted files and rows for absent files separately. Require the self-row with empty digest and size. Exempt only matching RECORD.jws and RECORD.p7s siblings from coverage and flag their inclusion in CSV. Do not verify signatures. Compare decimal sizes and canonical unpadded URL-safe base64 digests computed over uncompressed bytes. Support SHA-256/384/512 and explicitly report unsupported algorithms. See [PEP 427](https://peps.python.org/pep-0427/) and [wheel specification](https://packaging.python.org/en/latest/specifications/binary-distribution-format/).

Map wheel root and .data/{purelib,platlib} to installed locations before testing startup hooks. Check direct site-directory .pth files line by line, preserving line numbers. [CPython 3.11](https://github.com/python/cpython/blob/3.11/Lib/site.py#L179) through [3.14](https://github.com/python/cpython/blob/3.14/Lib/site.py#L194) require literal import followed by space or tab at column zero. [3.15](https://github.com/python/cpython/blob/3.15/Lib/site.py#L368-L384) strips first. Default to the running minor and identify the target in evidence. For [modern sdists](https://packaging.python.org/en/latest/specifications/source-distribution-format/), check gzip tar, single name-version root, PKG-INFO, pyproject.toml and metadata agreement. Recognize legacy setup.py layouts separately.

## Extraction and interfaces

1. Enforce finite ceilings on input, metadata, entry count, path depth, member bytes, total output and expansion ratio during audit and copying. Evaluate fail_on before any destination or staging creation. Never reopen the original source.
2. Independently refuse incomplete or ambiguous plans, unsafe paths, collisions, links, sparse and special files. Policy cannot relax containment. Require an absent destination under an existing trusted, stable parent. Treat existing destinations and symlink or reparse-point ancestors as destination errors. Concurrent hostile modification of the parent is outside the guarantee.
3. Create a private sibling staging directory on the same filesystem. Write only validated components beneath it using exclusive creation and no-follow directory-relative operations where available. Use restrictive fresh permissions, ignoring archive ownership, modes and extended attributes. Recheck lengths, integrity and budgets. On failure remove staging. Publish by one rename after rechecking absence. Require exclusive control of the parent during publication because portable rename cannot guarantee no-replace under races. Never merge or call extractall.

`unpackguard audit`, `extract` and `rules` share deterministic output and status handling. Escape untrusted terminal text, enable ANSI only by request or TTY detection, and keep diagnostics on stderr. JSON includes schema version and report fields. [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) uses one run, tool.driver.name, tool.driver.rules and results with matching ruleId, level, message.text, archive URI and member evidence in properties. Map high/critical to error, medium to warning and lower levels to note.

Exit 0 for success below threshold, 1 for findings at or above fail_on, 2 for usage, format or I/O errors. Errors take precedence across inputs.

**Release tests.** Pair valid and conflicting fixtures for each binary exception above. Include reversed link order, platform aliases, malformed lengths, boundary budgets, quoted CSV, both .pth behaviors and schema-validated SARIF. Assert zero destination writes on refusal, source replacement immunity, cleanup after injected failures and unchanged outside sentinel files.
