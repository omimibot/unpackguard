import json
from pathlib import Path

import pytest

from conftest import Member, tar_bytes, wheel, wheel_files, zip_bytes
from unpackguard import AuditPolicy, Severity
from unpackguard.cli import main
from unpackguard.config import load_policy


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path.resolve())
    Path("sample.zip").write_bytes(wheel({**wheel_files(), "start.pth": b"import demo"}))
    return Path(".unpackguard.toml")


def test_all_fields(project: Path) -> None:
    project.write_text(
        """[policy]
fail_on = "medium"
target_python_minor = 15
max_archive_bytes = 10000
max_entry_count = 10
max_member_bytes = 1000
max_total_bytes = 4000
max_compression_ratio = 12.5
max_path_depth = 6
max_link_hops = 2
python_checks = true
ignore_rules = ["TAR-006", "PY-003"]
[policy.severity_overrides]
PY-002 = "low"
"""
    )
    assert load_policy(None) == AuditPolicy(
        fail_on=Severity.MEDIUM,
        target_python_minor=15,
        max_archive_bytes=10000,
        max_entry_count=10,
        max_member_bytes=1000,
        max_total_bytes=4000,
        max_compression_ratio=12.5,
        max_path_depth=6,
        max_link_hops=2,
        python_checks=True,
        ignore_rules=frozenset({"TAR-006", "PY-003"}),
        severity_overrides=(("PY-002", Severity.LOW),),
    )
    assert main(["audit", "sample.zip"]) == 0
    assert main(["audit", "sample.zip", "--fail-on", "low"]) == 1


def test_discovery(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    Path("sample.zip").write_bytes(zip_bytes([("start.pth", b"import demo")]))
    project.write_text("[policy]\npython_checks = true")
    args = ["audit", "sample.zip"]
    assert main(args) == 1
    assert "PY-002" in capsys.readouterr().out
    assert main([*args, "--no-config"]) == 0
    assert main([*args, "--python-checks", "auto"]) == 0
    Path("custom.toml").write_text("[policy]\nfail_on = 'critical'")
    assert main([*args, "--config", "custom.toml"]) == 0
    assert main([*args, "--config", "custom.toml", "--no-config"]) == 2
    assert main([*args, "--config", "missing.toml"]) == 2
    assert "missing.toml" in capsys.readouterr().err


def test_limits(project: Path) -> None:
    Path("sample.zip").write_bytes(zip_bytes([("data", b"example")]))
    project.write_text("[policy]\nmax_entry_count=0\nmax_total_bytes=0\nmax_compression_ratio=0.5")
    args = ["audit", "sample.zip"]
    assert main(args) == 1
    assert main([*args, "--ignore-rule", "ZIP-005"]) == 1
    assert main([*args, "--max-entries", "1", "--max-total-bytes", "50", "--max-ratio", "2"]) == 0


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("[policy", "Expected"),
        ("[policies]", "policies"),
        ("policy = 1", "[policy]"),
        ("policy.max_entries = 1", "max_entries"),
        ("policy.allow_symlinks = true", "allow_symlinks"),
        ("policy.fail_on = false", "fail_on"),
        ("policy.fail_on = 'loud'", "fail_on"),
        ("policy.python_checks = 'on'", "python_checks"),
        ("policy.max_entry_count = true", "max_entry_count"),
        ("policy.max_member_bytes = 1.5", "max_member_bytes"),
        ("policy.target_python_minor = -1", "target_python_minor"),
        ("policy.max_compression_ratio = false", "max_compression_ratio"),
        ("policy.max_compression_ratio = nan", "max_compression_ratio"),
        ("policy.max_compression_ratio = 0", "max_compression_ratio"),
        ("policy.ignore_rules = 'PY-002'", "ignore_rules"),
        ("policy.ignore_rules = [42]", "42"),
        ("policy.ignore_rules = ['BAD']", "BAD"),
        ("policy.severity_overrides = []", "severity_overrides"),
        ("policy.severity_overrides.BAD = 'high'", "BAD"),
        ("policy.severity_overrides.PY-001 = 1", "PY-001"),
    ],
)
def test_invalid_config(
    project: Path, capsys: pytest.CaptureFixture[str], content: str, message: str
) -> None:
    project.write_text(content)
    assert main(["extract", "sample.zip", "out"]) == 2
    error = capsys.readouterr().err
    assert project.name in error
    assert message in error
    assert not Path("out").exists()


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_suppression(project: Path, capsys: pytest.CaptureFixture[str], fmt: str) -> None:
    project.write_text("[policy]\npython_checks=true\nignore_rules=['PY-002']")
    args = ["audit", "sample.zip", "--format", fmt]
    assert main(args) == 0
    output = capsys.readouterr().out
    if fmt == "text":
        assert "PASS" in output
        assert "PY-002" not in output
    elif fmt == "json":
        report = json.loads(output)
        assert report["reports"][0]["findings"] == []
        assert sum(report["summary"]["findings_by_severity"].values()) == 0
    else:
        assert json.loads(output)["runs"][0]["results"] == []
    assert main([*args, "--ignore-rule", "PY-003"]) == 1
    assert main([*args, "--ignore-rule", "PY-003, PY-002", "--ignore-rule", "PY-001"]) == 0


def test_extract_policy(project: Path) -> None:
    project.write_text("invalid")
    Path("custom.toml").write_text("[policy]\npython_checks = true")
    args = ["extract", "sample.zip", "out", "--config", "custom.toml"]
    assert main(args) == 1
    assert main([*args, "--ignore-rule", "PY-002"]) == 0
    assert Path("out/start.pth").read_bytes() == b"import demo"


def test_mandatory_checks(project: Path) -> None:
    Path("bad.tar").write_bytes(tar_bytes(Member("../escape")))
    project.write_text("[policy]\nignore_rules=['TAR-001']")
    assert main(["audit", "bad.tar"]) == 0
    assert main(["extract", "bad.tar", "out"]) == 1
    assert not Path("out").exists()
    assert not Path("escape").exists()


@pytest.mark.parametrize("args", [["audit", "sample.zip"], ["extract", "sample.zip", "out"]])
def test_invalid_rule(project: Path, capsys: pytest.CaptureFixture[str], args: list[str]) -> None:
    assert main([*args, "--ignore-rule", "PY-001,BAD"]) == 2
    assert "BAD" in capsys.readouterr().err
    assert main([*args, "--ignore-rule", "PY-002,"]) == 2


def test_target_override(project: Path) -> None:
    Path("sample.zip").write_bytes(wheel({**wheel_files(), "demo.pth": b"  import demo"}))
    project.write_text("[policy]\ntarget_python_minor=15")
    assert main(["audit", "sample.zip"]) == 1
    assert main(["audit", "sample.zip", "--target-python", "14"]) == 0


def test_extract_ignores_configured_mode_finding(project: Path) -> None:
    Path("mode.tar").write_bytes(tar_bytes(Member("file", mode=0o4755)))
    project.write_text("[policy]\nignore_rules=['TAR-006']")
    args = ["extract", "mode.tar", "out", "--fail-on", "info"]
    assert main([*args, "--no-config"]) == 1
    assert main(args) == 0
    assert Path("out/file").is_file()
