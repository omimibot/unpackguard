import base64
import io
import json
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import Literal

import pytest

from unpackguard import ctf, inspect_ctf
from unpackguard.cli import main
from unpackguard.models import ArchiveFormatError


def test_zip(tmp_path: Path) -> None:
    path = tmp_path / "polyglot"
    with zipfile.ZipFile(path, "w") as z:
        z.comment = b"Flag{archive}"
        info = zipfile.ZipInfo("flag.txt")
        info.comment = base64.b64encode(b"picoCTF{comment}")
        extra = b"HTB{extra}"
        info.extra = struct.pack("<HH", 0xCAFE, len(extra)) + extra
        z.writestr(info, b"ctf{first}")
        with pytest.warns(UserWarning, match="Duplicate"):
            z.writestr("flag.txt", b"THM{second}".hex())
        z.writestr("ordinary", b"nothing here")
        z.writestr("binary", b"\x00flag{binary}")
        z.writestr("large", b"x" * 65536 + b"flag{oversize}")
        z.mkdir("dir")
    raw = path.read_bytes().replace(extra, b"HTB{local}", 1)
    path.write_bytes(b"SECCON{before}" + raw + b"DUCTF{after}")
    items = inspect_ctf(path).artifacts
    assert [(i.kind, i.flags) for i in items] == [
        ("zip_prepended", ["SECCON{before}"]),
        ("zip_comment", ["Flag{archive}"]),
        ("zip_entry_comment", ["picoCTF{comment}"]),
        ("zip_extra", ["HTB{extra}"]),
        ("zip_local_extra", ["HTB{local}"]),
        ("member", ["ctf{first}"]),
        ("duplicate", []),
        ("member", ["THM{second}"]),
        ("zip_trailing", ["DUCTF{after}"]),
    ]
    assert items[-1].offset == len(raw) + len(b"SECCON{before}")
    assert [(i.ordinal, i.member) for i in items if i.kind == "member"] == [
        (1, "flag.txt"),
        (2, "flag.txt"),
    ]
    assert not any(i.kind == "member" for i in inspect_ctf(path, max_member_bytes=1).artifacts)


@pytest.mark.parametrize("mode", ["w:", "w:gz", "w:bz2", "w:xz"])
def test_tar(tmp_path: Path, mode: Literal["w:", "w:gz", "w:bz2", "w:xz"]) -> None:
    path = tmp_path / "archive"
    with tarfile.open(path, mode, format=tarfile.PAX_FORMAT) as archive:
        for content in (b"flag{old}", b"flag{new}"):
            info = tarfile.TarInfo("../flag.txt")
            info.size = len(content)
            info.pax_headers = {
                "comment": "ctf{note}",
                "custom": base64.b64encode(b"flag{key}").decode(),
            }
            archive.addfile(info, io.BytesIO(content))
    if mode == "w:":
        with path.open("ab") as out:
            out.write(b"flag{tail}")
    items = inspect_ctf(path).artifacts
    assert [i.flags for i in items if i.kind == "member"] == [["flag{old}"], ["flag{new}"]]
    assert [i.flags for i in items if i.kind == "tar_pax"] == [["ctf{note}"], ["flag{key}"]] * 2
    assert [i.ordinal for i in items if i.kind == "duplicate"] == [2]
    assert [i.flags for i in items if i.kind == "tar_trailing"] == (
        [] if mode != "w:" else [["flag{tail}"]]
    )
    assert list(tmp_path.iterdir()) == [path]


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "test.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.comment = b"\x1b[31m"
        archive.writestr("tiny", "flag{normal} a.b{custom}")
    args = ["ctf", str(path), "--flag-prefix", "A.B{"]
    assert main(args) == 0
    text = capsys.readouterr().out
    assert "flag: a.b{custom}" in text
    assert "\x1b" not in text
    output = tmp_path / "report.json"
    args = ["ctf", str(path), str(path), "--format", "json", "--max-member-bytes", "2"]
    assert main(args) == 0
    data = capsys.readouterr().out
    assert main([*args, "--output", str(output)]) == 0
    assert output.read_text() == data
    report = json.loads(data)
    assert report["schema_version"] == "1.0"
    assert len(report["archives"]) == 2
    assert [i["kind"] for i in report["archives"][0]["artifacts"]] == ["zip_comment"]
    assert main([*args, "--output", str(path)]) == 2
    assert zipfile.is_zipfile(path)


def test_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "bad"
    args = ["ctf", str(path)]
    assert main(args) == 2
    assert main(["ctf", str(tmp_path)]) == 2
    assert main([*args, "--max-member-bytes", "-1"]) == 2
    assert main([*args, "--format", "sarif"]) == 2
    path.write_bytes(b"invalid archive")
    assert main(args) == 2
    with zipfile.ZipFile(path, "w") as z:
        z.comment = b"hi"
    path.write_bytes(path.read_bytes()[:-1])
    assert main(args) == 2
    monkeypatch.setattr(ctf, "_LIMIT", 32)
    path.write_bytes(bytes(33))
    assert main(args) == 2


def test_aggregate_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "compressed.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("small", b"x" * 1024)
    with path.open("ab") as stream:
        stream.write(b"over budget")
    monkeypatch.setattr(ctf, "_LIMIT", 1024)
    with pytest.raises(ArchiveFormatError, match="scan exceeds"):
        inspect_ctf(path)
    assert inspect_ctf(path, max_member_bytes=0).artifacts[0].preview == "over budget"
