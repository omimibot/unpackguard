from io import BytesIO

import pytest

from conftest import finding, wheel, wheel_files
from unpackguard import Finding, Severity, audit_archive, models


def test_snippets() -> None:
    long = "é" * 513
    marker = "...[truncated]"
    issue = Finding("PY-001", Severity.HIGH, long, long, evidence=(("path", long),))
    expected = "é" * (512 - len(marker)) + marker
    assert issue.message == issue.member == dict(issue.evidence)["path"] == expected
    assert Finding("PY-001", Severity.HIGH, long[:512]).message == long[:512]


def test_diagnostic_budget() -> None:
    files = wheel_files()
    files["界" * 510 + ".pth"] = b"import demo\n" * 4000
    report = audit_archive(BytesIO(wheel(files)))
    assert not report.complete
    assert "limit exceeded" in finding(report, "ZIP-005").message
    assert 2000 < len(report.findings) < 3000
    fields = [s for f in report.findings for s in (f.rule_id, f.message, f.member or "")]
    fields.extend(s for f in report.findings for pair in f.evidence for s in pair)
    assert sum(len(s.encode()) for s in fields) <= 4 << 20


def test_count_limit_includes_zip_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(models, "_MAX_FINDINGS", 2)
    scan = models.Scan(models.AuditPolicy(), "example", False, fmt="zip")
    scan.issue("ZIP-005", "first")
    with pytest.raises(models.IncompleteScan):
        scan.issue("ZIP-005", "second")
    assert len(scan.findings) == 2
    assert "limit exceeded" in scan.findings[-1].message


def test_severity_summary() -> None:
    assert Severity.parse(" HIGH ") is Severity.HIGH
    with pytest.raises(TypeError):
        _ = object() > Severity.HIGH
    report = audit_archive(BytesIO(wheel()))
    assert report.counts_by_severity == {level.value: 0 for level in Severity}
