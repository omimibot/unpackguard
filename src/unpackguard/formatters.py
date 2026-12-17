"""Deterministic archive reports."""

import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict
from urllib.parse import quote

from . import __version__
from ._html import format_ctf_html, format_html
from .ctf import CtfReport
from .models import AuditReport, Finding, Severity
from .rules import RULES

__all__ = [
    "format_ctf_html",
    "format_html",
    "format_json",
    "format_rules_json",
    "format_rules_text",
    "format_sarif",
    "format_text",
]

_HEADER = {"schema_version": "1.0", "tool": "unpackguard", "version": __version__}


def _terminal(value: str) -> str:
    """Keep printable Unicode while escaping controls, bidi marks and surrogates."""
    if value.isprintable():
        return value
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value)


def _paint(text: str, code: int, color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def _label(level: Severity, rule_id: str, color: bool) -> str:
    code = 31 if level >= Severity.HIGH else 33 if level == Severity.MEDIUM else 36
    return _paint(f"[{level.name}] {_terminal(rule_id)}", code, color)


def format_text(reports: Sequence[AuditReport], *, color: bool = False) -> str:
    blocks = []
    for r in reports:
        status = _paint("PASS", 32, color) if r.passed else _paint("FAIL", 31, color)
        lines = [
            f"{status} {_terminal(r.source)} ({_terminal(r.archive_format)})",
            f"  Entries: {r.entry_count} | Compressed: {r.compressed_bytes} bytes | "
            f"Uncompressed: {r.uncompressed_bytes} bytes",
            f"  Complete: {r.complete} | Published: {r.published} | Fail on: {r.fail_on.value}",
        ]
        for f in sorted(r.findings, key=lambda f: f.severity, reverse=True):
            lines.append(f"  {_label(f.severity, f.rule_id, color)} {_terminal(f.message)}")
            fields = _location(f)
            details = [f"{key}={_terminal(str(v))}" for key, v in fields.items() if v is not None]
            if details:
                lines.append("    " + ", ".join(details))
            if f.evidence:
                evidence = ", ".join(f"{_terminal(k)}={_terminal(v)}" for k, v in f.evidence)
                lines.append(f"    Evidence: {evidence}")
            if rule := RULES.get(f.rule_id):
                lines.append(f"    Remediation: {rule.remediation}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def _location(f: Finding) -> dict[str, str | int | None]:
    return {"member": f.member, "ordinal": f.ordinal, "offset": f.offset, "line": f.line}


def _finding(f: Finding) -> dict[str, object]:
    return {
        "rule_id": f.rule_id,
        "severity": f.severity.value,
        "message": f.message,
        **_location(f),
        "evidence": dict(f.evidence),
    }


def format_json(reports: Sequence[AuditReport]) -> str:
    counts = Counter(f.severity for r in reports for f in r.findings)
    passed = sum(r.passed for r in reports)
    summary = {
        "total_archives": len(reports),
        "passed": passed,
        "failed": len(reports) - passed,
        "findings_by_severity": {s.value: counts[s] for s in Severity},
    }
    rows = [
        {
            "source": r.source,
            "archive_format": r.archive_format,
            "entry_count": r.entry_count,
            "compressed_bytes": r.compressed_bytes,
            "uncompressed_bytes": r.uncompressed_bytes,
            "fail_on": r.fail_on.value,
            "complete": r.complete,
            "passed": r.passed,
            "published": r.published,
            "findings": [_finding(f) for f in r.findings],
        }
        for r in reports
    ]
    return json.dumps({**_HEADER, "summary": summary, "reports": rows}, indent=2)


def _sarif_uri(source: str) -> str:
    if source.startswith("/"):
        return "file://" + quote(source, errors="surrogatepass")
    if re.match(r"^[A-Za-z]:[\\/]", source):
        path = source[2:].replace("\\", "/")
        return "file:///" + source[:2] + quote(path, errors="surrogatepass")
    return quote(source, errors="surrogatepass")


def _result(uri: str, f: Finding) -> dict[str, object]:
    level = (
        "error"
        if f.severity >= Severity.HIGH
        else ("warning" if f.severity == Severity.MEDIUM else "note")
    )
    return {
        "ruleId": f.rule_id,
        "level": level,
        "message": {"text": f.message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
        "properties": {**_location(f), "severity": f.severity.value, "evidence": dict(f.evidence)},
    }


def format_sarif(reports: Sequence[AuditReport]) -> str:
    driver = {
        "name": "unpackguard",
        "version": __version__,
        "informationUri": "https://github.com/omimibot/unpackguard",
        "rules": [
            {
                "id": r.id,
                "name": r.title,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "help": {"text": r.remediation},
                "properties": {"tags": [f"CWE-{r.cwe}"]},
            }
            for r in RULES.values()
        ],
    }
    results: list[dict[str, object]] = []
    for report in reports:
        uri = _sarif_uri(report.source)
        results.extend(_result(uri, f) for f in report.findings)
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": driver}, "results": results}],
        },
        indent=2,
    )


def format_rules_text(*, color: bool = False) -> str:
    return "\n\n".join(
        f"{_label(r.default_severity, r.id, color)} {r.title} (CWE-{r.cwe})\n"
        f"  {r.description}\n  Remediation: {r.remediation}"
        for r in RULES.values()
    )


def format_rules_json() -> str:
    rules = [{**asdict(r), "default_severity": r.default_severity.value} for r in RULES.values()]
    return json.dumps({**_HEADER, "rules": rules}, indent=2)


def format_ctf(reports: Sequence[CtfReport], fmt: str) -> str:
    if fmt == "html":
        return format_ctf_html(reports)
    if fmt == "json":
        return json.dumps(
            {**_HEADER, "archives": [asdict(r) for r in reports]}, indent=2, sort_keys=True
        )
    lines = []
    for report in reports:
        lines.append(f"{_terminal(report.source)} ({report.archive_format})")
        for item in report.artifacts:
            location = (
                f" #{item.ordinal} {_terminal(item.member)}" if item.member is not None else ""
            )
            lines.append(f"  {item.kind}{location} @{item.offset}: {_terminal(item.preview)}")
            lines.extend(f"    flag: {_terminal(flag)}" for flag in item.flags)
    return "\n".join(lines)
