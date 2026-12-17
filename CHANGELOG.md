# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.4.0] - 2026-12-17

### Added

- `unpackguard ctf` and `inspect_ctf()` search ZIP and TAR archives for clues in metadata, surrounding bytes and small text files. The inspector checks every version of a duplicate member and recognizes plain, Base64 and hex-encoded flags.
- CTF reports support text and deterministic JSON output, custom flag prefixes and a configurable member size limit.

## [0.3.0] - 2026-12-17

### Added

- `audit` and `extract` read policy defaults from `.unpackguard.toml` in the current directory. Use `--config PATH` to choose a file or `--no-config` to skip discovery. Explicit CLI flags take precedence.
- Suppress findings with `--ignore-rule` or `AuditPolicy.ignore_rules`. Text, JSON and SARIF omit suppressed findings. Incomplete scans and mandatory extraction checks still block publication.

## [0.2.0] - 2026-12-16

### Security

- `audit --output` rejects symlinks, Windows reparse points, non-regular files and paths that refer to audited inputs, including hard links. Reports are written to a temporary file and published atomically.

### Fixed

- SARIF artifact locations now use percent-encoded file URIs for absolute POSIX paths and Windows drive paths on every host platform.

### Added

- Tagged GitHub Releases include a smoke-tested wheel, a source distribution and SHA-256 checksums.

## [0.1.0] - 2026-12-13

### Added

- Static audits of tar, ZIP, wheel and Python source archives with 19 rules covering archive structure, filesystem paths and Python packaging.
- Policy-based extraction into a new directory, available through the CLI and Python API.
- Text, JSON and SARIF 2.1.0 reports.

[0.4.0]: https://github.com/omimibot/unpackguard/releases/tag/v0.4.0
[0.3.0]: https://github.com/omimibot/unpackguard/releases/tag/v0.3.0
[0.2.0]: https://github.com/omimibot/unpackguard/releases/tag/v0.2.0
[0.1.0]: https://github.com/omimibot/unpackguard/commit/2b9509356723fb75a9c9d1cdcedf814930b33ef0
