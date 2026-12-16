import json
import runpy
import stat
import subprocess
import sys
from dataclasses import replace
from importlib.metadata import version
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from jsonschema import Draft7Validator

from conftest import Member, tar_bytes, wheel, wheel_files, zip_bytes
from unpackguard import RULES, Severity, audit_archive
from unpackguard.cli import main
from unpackguard.formatters import format_json, format_sarif, format_text


def test_module_stdin() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "unpackguard", "audit", "-", "--format", "json"],
        input=wheel(),
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["reports"][0]["passed"] is True


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "unpackguard " + version("unpackguard")


def test_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "--format", "json"]) == 0
    rules = json.loads(capsys.readouterr().out)["rules"]
    assert {r["id"] for r in rules} == set(RULES)
    assert all(r["remediation"] and r["cwe"] > 0 for r in rules)
    assert main(["rules", "--color", "always"]) == 0
    text = capsys.readouterr().out
    assert "\x1b[" in text
    assert all(rule in text for rule in RULES)


def test_discovery_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "good.zip").write_bytes(zip_bytes([]))
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "bad.tar").write_bytes(tar_bytes(Member("../x")))
    output = tmp_path / "report.json"
    assert (
        main(
            ["audit", str(tmp_path), "--no-recursive", "--format", "json", "--output", str(output)]
        )
        == 0
    )
    assert capsys.readouterr().out == ""
    assert json.loads(output.read_text(encoding="utf8"))["summary"]["total_archives"] == 1
    assert main(["audit", str(tmp_path)]) == 1
    assert "TAR-001" in capsys.readouterr().out
    assert main(["audit", str(tmp_path), "--fail-on", "critical"]) == 0


def test_extract(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path.resolve()
    path = root / "file.zip"
    args = ["extract", str(path), str(root / "dest")]
    path.write_bytes(zip_bytes([("../out", b"")]))
    assert main([*args, "--fail-on", "critical"]) == 1
    assert not (root / "dest").exists()
    path.write_bytes(zip_bytes([("ok", b"clean")]))
    assert main(args) == 0
    assert (root / "dest" / "ok").read_bytes() == b"clean"
    assert main(args) == 2
    assert "Destination exists" in capsys.readouterr().err


def test_python_checks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "example.zip"
    path.write_bytes(zip_bytes([("demo.pth", b"import demo")]))
    args = ["audit", str(path), "--python-checks"]
    assert main([*args, "auto"]) == 0
    assert main([*args, "on"]) == 1
    assert "PY-002" in capsys.readouterr().out
    files = wheel_files()
    files["demo.pth"] = b"  import demo"
    path.write_bytes(wheel(files))
    assert main([*args, "auto", "--target-python", "15"]) == 1
    assert main([*args, "off", "--target-python", "15"]) == 0


@pytest.mark.parametrize("reverse", [False, True])
def test_error_precedence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], reverse: bool
) -> None:
    unsafe = tmp_path / "unsafe.zip"
    unsafe.write_bytes(zip_bytes([("../out", b"")]))
    broken = tmp_path / "broken.tar"
    broken.write_bytes(b"garbage")
    paths = [str(unsafe), str(broken)]
    if reverse:
        paths.reverse()
    assert main(["audit", *paths, "--format", "json"]) == 2
    captured = capsys.readouterr()
    assert "broken.tar" in captured.err
    assert json.loads(captured.out)["summary"]["failed"] == 1


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["audit"],
        ["audit", "missing.zip"],
        ["audit", "x", "--max-ratio", "nan"],
        ["audit", "x", "--target-python", "-1"],
    ],
)
def test_usage_or_input_error(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(args) == 2
    captured = capsys.readouterr()
    assert captured.err
    assert not captured.out


def test_terminal() -> None:
    hostile = "café\x1b[31m\n\r\u202e\u2066"
    report = audit_archive(BytesIO(zip_bytes([("../" + hostile, b"x")])))
    text = format_text([replace(report, source=hostile)])
    assert "\x1b" not in text
    assert "\u202e" not in text
    assert "\u2066" not in text
    assert text.count(r"café\x1b[31m\n\r\u202e\u2066") >= 3
    assert "FAIL" in text
    assert RULES["ZIP-001"].remediation in text


def test_json() -> None:
    good = audit_archive(BytesIO(wheel()))
    data = tar_bytes(Member("../file", b"abc"))
    bad = audit_archive(BytesIO(data))
    doc = json.loads(format_json([good, bad]))
    assert doc["schema_version"] == "1.0"
    assert doc["tool"] == "unpackguard"
    assert doc["version"] == version("unpackguard")
    assert doc["summary"] == {
        "total_archives": 2,
        "passed": 1,
        "failed": 1,
        "findings_by_severity": {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 0},
    }
    assert doc["reports"][0]["findings"] == []
    assert doc["reports"][1] == {
        "archive_format": "tar",
        "source": "<stream>",
        "entry_count": 1,
        "compressed_bytes": len(data),
        "uncompressed_bytes": 3,
        "complete": True,
        "passed": False,
        "published": False,
        "fail_on": "high",
        "findings": [
            {
                "rule_id": "TAR-001",
                "severity": "high",
                "message": "Rooted or traversing path",
                "member": "../file",
                "offset": 0,
                "ordinal": 0,
                "line": None,
                "evidence": {"path": "../file"},
            }
        ],
    }


def test_sarif() -> None:
    schema = json.loads(Path(__file__).with_name("sarif-2.1.0.json").read_text(encoding="utf8"))
    Draft7Validator.check_schema(schema)
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    validator.validate(json.loads(format_sarif([])))
    report = audit_archive(BytesIO(zip_bytes([("../file", b"")])))
    reports = [
        replace(report, source="a #é.zip", findings=(replace(report.findings[0], severity=s),))
        for s in Severity
    ]
    doc = json.loads(format_sarif(reports))
    validator.validate(doc)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    (run,) = doc["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "unpackguard"
    assert {r["id"] for r in driver["rules"]} == set(RULES)
    assert [r["level"] for r in run["results"]] == ["note", "note", "warning", "error", "error"]
    for result in run["results"]:
        assert result["ruleId"] == "ZIP-001"
        assert result["message"]["text"] == report.findings[0].message
        (location,) = result["locations"]
        assert location["physicalLocation"]["artifactLocation"]["uri"] == "a%20%23%C3%A9.zip"
        assert result["properties"]["member"] == "../file"
        assert result["properties"]["evidence"] == {"path": "../file"}


def test_module_sarif_stdin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["unpackguard", "audit", "-", "--format", "sarif"])
    monkeypatch.setattr(sys, "stdin", Mock(buffer=BytesIO(wheel())))
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("unpackguard", run_name="__main__")
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"


def test_output_flush_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    output = Mock()
    output.flush.side_effect = BrokenPipeError
    monkeypatch.setattr(sys, "stdout", output)
    assert main(["rules"]) == 2
    output.close.assert_called_once()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("a #é.zip", "a%20%23%C3%A9.zip"),
        ("/tmp/a #é.whl", "file:///tmp/a%20%23%C3%A9.whl"),
        (r"C:\dist\a #é.whl", "file:///C:/dist/a%20%23%C3%A9.whl"),
        ("<stream>", "%3Cstream%3E"),
    ],
)
def test_sarif_uri(source: str, expected: str) -> None:
    report = audit_archive(BytesIO(zip_bytes([("../file", b"")])))
    doc = json.loads(format_sarif([replace(report, source=source)]))
    schema = json.loads(Path(__file__).with_name("sarif-2.1.0.json").read_text(encoding="utf8"))
    Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER).validate(doc)
    (result,) = doc["runs"][0]["results"]
    (location,) = result["locations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == expected


@pytest.mark.parametrize("kind", ["same", "hardlink", "directory", "symlink"])
def test_unsafe_output(tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str) -> None:
    archive = tmp_path / "input.zip"
    data = zip_bytes([])
    archive.write_bytes(data)
    output = tmp_path / "report"
    if kind == "same":
        output = archive
    elif kind == "hardlink":
        output.hardlink_to(archive)
    elif kind == "directory":
        output.mkdir()
    else:
        try:
            target = tmp_path / "target"
            target.write_bytes(data)
            output.symlink_to(target)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                pytest.skip("Windows symlink privilege unavailable")
            raise
    assert main(["audit", str(tmp_path), "--output", str(output)]) == 2
    assert "output" in capsys.readouterr().err.lower()
    assert archive.read_bytes() == data
    if kind == "symlink":
        assert output.is_symlink()
        assert main(["audit", str(archive), str(output), "--output", str(target)]) == 2
        assert "conflicts" in capsys.readouterr().err
        assert target.read_bytes() == data


def test_reparse_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    info = Mock(st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
    with (
        patch.object(Path, "lstat", return_value=info),
        patch.object(sys, "stdin", Mock(buffer=BytesIO(wheel()))),
    ):
        assert main(["audit", "-", "--output", str(tmp_path / "report")]) == 2
    assert "regular output" in capsys.readouterr().err


def test_partial_audit_output(tmp_path: Path) -> None:
    good = tmp_path / "good.zip"
    good.write_bytes(zip_bytes([]))
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"broken")
    assert main(["audit", str(good), str(tmp_path), "--output", str(broken)]) == 2
    assert broken.read_bytes() == b"broken"
    out = tmp_path / "report.txt"
    out.write_text("prev", encoding="utf8")
    assert main(["audit", str(good), str(tmp_path / "missing.zip"), "--output", str(out)]) == 2
    assert "PASS" in out.read_text(encoding="utf8")


def test_replace_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    archive = tmp_path / "input.zip"
    archive.write_bytes(zip_bytes([]))
    output = tmp_path / "report"
    output.write_bytes(b"old")
    args = ["audit", str(archive), "--output", str(output)]
    with patch.object(Path, "replace", side_effect=OSError("replace failed")):
        assert main(args) == 2
    assert "replace failed" in capsys.readouterr().err
    assert output.read_bytes() == b"old"
    assert set(tmp_path.iterdir()) == {archive, output}
    assert main(args) == 0
    assert "PASS" in output.read_text(encoding="utf8")


def test_flush_after_error(monkeypatch: pytest.MonkeyPatch) -> None:
    output = Mock()
    output.flush.side_effect = BrokenPipeError
    monkeypatch.setattr(sys, "stdout", output)
    assert main(["audit", "missing.zip"]) == 2
    output.close.assert_called_once()
