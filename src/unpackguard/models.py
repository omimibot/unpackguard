from __future__ import annotations

import math
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import Enum
from functools import total_ordering
from typing import Never

_MAX_FINDINGS = 200_000
_MAX_DIAGNOSTIC_BYTES = 4 << 20
_MAX_CHARS = 512
_TRUNCATED = "...[truncated]"


def _snippet(value: str) -> str:
    if len(value) <= _MAX_CHARS:
        return value
    return value[: _MAX_CHARS - len(_TRUNCATED)] + _TRUNCATED


class UnpackGuardError(Exception):
    """An archive operation could not be completed."""


class ArchiveFormatError(UnpackGuardError):
    """Invalid, unreadable or unsupported input."""


class DestinationError(UnpackGuardError):
    """Unsafe destination or publication failure."""


@total_ordering
class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return tuple(Severity).index(self) < tuple(Severity).index(other)

    @classmethod
    def parse(cls, value: str) -> Severity:
        return cls(value.strip().lower())


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    cwe: int
    default_severity: Severity
    description: str
    remediation: str


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    member: str | None = None
    ordinal: int | None = None
    offset: int | None = None
    line: int | None = None
    evidence: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "message", _snippet(self.message))
        if self.member is not None:
            object.__setattr__(self, "member", _snippet(self.member))
        object.__setattr__(self, "evidence", tuple((k, _snippet(v)) for k, v in self.evidence))

    def _diagnostic_bytes(self) -> int:
        fields = [self.rule_id, self.message, self.member or ""]
        fields.extend(s for pair in self.evidence for s in pair)
        return sum(len(s.encode("utf8", "surrogatepass")) for s in fields)


@dataclass(frozen=True, slots=True)
class AuditPolicy:
    fail_on: Severity = Severity.HIGH
    severity_overrides: tuple[tuple[str, Severity], ...] = ()
    target_python_minor: int = sys.version_info.minor
    max_archive_bytes: int = 512 << 20
    max_entry_count: int = 100_000
    max_member_bytes: int = 512 << 20
    max_total_bytes: int = 2 << 30
    max_compression_ratio: float = 1000
    max_path_depth: int = 64
    max_link_hops: int = 40
    python_checks: bool | None = None
    ignore_rules: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        object.__setattr__(self, "severity_overrides", tuple(dict(self.severity_overrides).items()))
        limits = (
            self.max_archive_bytes,
            self.max_entry_count,
            self.max_member_bytes,
            self.max_total_bytes,
            self.max_path_depth,
            self.max_link_hops,
        )
        if any(type(n) is not int or n < 0 for n in limits) or not (
            math.isfinite(self.max_compression_ratio) and self.max_compression_ratio > 0
        ):
            raise ValueError("Invalid resource limit")

    def effective_severity(self, rule_id: str) -> Severity:
        from .rules import RULES

        return dict(self.severity_overrides).get(rule_id, RULES[rule_id].default_severity)


@dataclass(frozen=True, slots=True)
class AuditReport:
    source: str
    archive_format: str
    entry_count: int
    compressed_bytes: int
    uncompressed_bytes: int
    findings: tuple[Finding, ...]
    fail_on: Severity
    complete: bool = True
    published: bool = False

    @property
    def passed(self) -> bool:
        return self.complete and all(f.severity < self.fail_on for f in self.findings)

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    @property
    def counts_by_severity(self) -> dict[str, int]:
        return {s.value: sum(f.severity == s for f in self.findings) for s in Severity}


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    ordinal: int
    raw_name: str
    name: str
    kind: str
    size: int
    compressed_size: int
    mode: int
    offset: int
    data_offset: int
    link: str = ""
    method: int = 0
    crc: int = 0


Reader = Callable[[ArchiveEntry], Iterator[bytes]]


@dataclass(frozen=True, slots=True)
class ScanPlan:
    entries: tuple[ArchiveEntry, ...]
    read: Reader


class IncompleteScan(Exception):
    """Internal short circuit after recording a blocking finding."""


@dataclass(slots=True)
class Scan:
    policy: AuditPolicy
    source: str
    extracting: bool
    fmt: str = "tar"
    compressed: int = 0
    total: int = 0
    entries: list[ArchiveEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    _diagnostic_bytes: int = field(default=0, init=False)

    def mandatory(self, rule: str) -> bool:
        return self.extracting and not rule.startswith("PY-") and rule != "TAR-006"

    def issue(
        self,
        rule: str,
        message: str,
        entry: ArchiveEntry | None = None,
        *,
        line: int | None = None,
        offset: int | None = None,
        _terminal: bool = False,
        **evidence: str,
    ) -> None:
        level = self.policy.effective_severity(rule)
        if self.mandatory(rule):
            level = Severity.CRITICAL
        finding = Finding(
            rule,
            level,
            message,
            entry.name if entry else None,
            entry.ordinal if entry else None,
            offset if offset is not None else entry.offset if entry else None,
            line,
            tuple(evidence.items()),
        )
        # Reserve one slot and space for the final rule, message and member.
        size = finding._diagnostic_bytes()
        reserve = len("ZIP-005") + 2 * 4 * _MAX_CHARS
        if not _terminal and (
            len(self.findings) >= _MAX_FINDINGS - 1
            or self._diagnostic_bytes + size > _MAX_DIAGNOSTIC_BYTES - reserve
        ):
            self.limit("Finding metadata limit exceeded", entry)
        self._diagnostic_bytes += size
        self.findings.append(finding)

    def limit(self, message: str, entry: ArchiveEntry | None = None) -> Never:
        self.issue("ZIP-005" if self.fmt == "zip" else "TAR-008", message, entry, _terminal=True)
        raise IncompleteScan

    def add(self, e: ArchiveEntry) -> None:
        self.entries.append(e)
        self.total += e.size
        if len(self.entries) > self.policy.max_entry_count:
            self.limit("Entry count limit exceeded", e)
        if e.size > self.policy.max_member_bytes or self.total > self.policy.max_total_bytes:
            self.limit("Member or total size limit exceeded", e)
