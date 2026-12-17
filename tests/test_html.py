from html import escape
from pathlib import Path

import pytest

from conftest import zip_bytes
from unpackguard import AuditReport, Finding, Severity
from unpackguard.cli import main
from unpackguard.ctf import Artifact, CtfReport
from unpackguard.formatters import format_ctf_html, format_html

_HOSTILE = """<script>&"'"""
_SAFE = escape(_HOSTILE)


@pytest.mark.parametrize("page", [format_html([]), format_ctf_html([])], ids=["audit", "ctf"])
def test_offline_material_report(page: str) -> None:
    assert page.startswith("<!doctype html>")
    assert '<meta charset="utf-8">' in page
    assert "https:" not in page
    assert "http:" not in page
    assert "<link" not in page
    assert " src=" not in page
    assert "@import" not in page
    for role in (
        "surface",
        "surface-container-lowest",
        "surface-container-low",
        "surface-container",
        "surface-container-high",
        "surface-container-highest",
        "primary",
        "primary-container",
        "error",
        "error-container",
        "outline-variant",
    ):
        assert f"--md-sys-color-{role}: light-dark(" in page
    assert "prefers-color-scheme: dark" in page
    assert "Light mode" in page
    assert "Dark mode" in page
    assert "border-radius: 16px" in page
    assert 'data-filter="all" aria-pressed="true"' in page
    assert "Archives<strong>0</strong>" in page


def test_audit_html() -> None:
    findings = (
        Finding(_HOSTILE, Severity.INFO, "custom"),
        Finding(
            "TAR-001",
            Severity.HIGH,
            "message" + _HOSTILE,
            "a  b/" + _HOSTILE,
            1,
            0,
            42,
            (("key" + _HOSTILE, "value" + _HOSTILE),),
        ),
    )
    page = format_html(
        [
            AuditReport("source" + _HOSTILE, "fmt" + _HOSTILE, 1, 12, 34, findings, Severity.HIGH),
            AuditReport("clean\udcff", "zip", 0, 0, 0, (), Severity.HIGH),
            AuditReport("partial", "tar", 0, 0, 0, (), Severity.HIGH, complete=False),
        ]
    )
    assert _HOSTILE not in page
    assert page.count("<script>") == 1
    for prefix in ("source", "fmt", "message", "a  b/", "key", "value", 'class="badge rule">'):
        assert prefix + _SAFE in page
    assert r"clean\udcff" in page
    assert "Passed<strong>1</strong>" in page
    assert "Failed<strong>2</strong>" in page
    assert "Incomplete" in page
    assert 'role="status">No matching results' in page
    for level in Severity:
        assert f'data-filter="{level.value}"' in page
    assert page.index('data-group="high"') < page.index('data-group="info"')
    assert "Entry #1 · Offset 0 · Line 42" in page
    assert "TAR-001" in page
    assert "CWE-22" in page
    assert "Remediation: Use relative components." in page


def test_ctf_html() -> None:
    artifacts = [
        Artifact(
            "kind" + _HOSTILE,
            "雪/" + _HOSTILE,
            2,
            99,
            "preview" + _HOSTILE,
            ["flag" + _HOSTILE, "CTF{two}"],
        ),
        Artifact("comment", None, None, 0, "plain", []),
    ]
    page = format_ctf_html([CtfReport("archive" + _HOSTILE, "fmt" + _HOSTILE, artifacts)])
    assert _HOSTILE not in page
    assert page.count("<script>") == 1
    for prefix in ("archive", "fmt", "kind", "雪/", "preview", "flag"):
        assert prefix + _SAFE in page
    assert 'data-filter="flag hits"' in page
    assert "Flag hits · 1" in page
    assert 'data-group="flag hits"' in page
    assert 'data-group="other"' in page
    assert "Flags<strong>2</strong>" in page
    assert "CTF{two}" in page
    assert "Entry #2 · Offset 99" in page
    assert "Offset 0" in page


@pytest.mark.parametrize(
    ("command", "status", "expected"),
    [
        ("audit", 1, "CWE-22"),
        ("ctf", 0, "flag{found}"),
    ],
)
def test_cli_html(tmp_path: Path, command: str, status: int, expected: str) -> None:
    archive = tmp_path / "input.zip"
    archive.write_bytes(zip_bytes([("../a&b", b"flag{found}")]))
    output = tmp_path / "report.html"
    assert main([command, str(archive), "--format", "html", "--output", str(output)]) == status
    page = output.read_text(encoding="utf-8")
    assert page.startswith("<!doctype html>")
    assert page.endswith("</html>\n")
    assert "../a&amp;b" in page
    assert expected in page
