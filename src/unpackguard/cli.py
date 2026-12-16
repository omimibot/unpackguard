"""Command-line interface shared by the console script and python -m unpackguard."""

import argparse
import os
import stat
import sys
import tempfile
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path
from typing import Never

from . import formatters
from .engine import _discover, audit_archive, safe_extract
from .models import AuditPolicy, AuditReport, DestinationError, Severity, UnpackGuardError


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        super().error(formatters._terminal(message))


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="unpackguard")
    parser.add_argument("--version", action="version", version=f"%(prog)s {formatters._VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("audit", help="inspect archives or directories")
    audit.add_argument(
        "paths",
        nargs="+",
        help="regular file, directory or - for stdin (explicit symlinks are rejected)",
    )
    audit.add_argument("--output", type=Path, metavar="FILE")
    audit.add_argument("--no-recursive", action="store_true", help="skip subdirectories")
    extract = commands.add_parser("extract", help="validate and publish to an absent directory")
    extract.add_argument("archive")
    extract.add_argument("dest", help="new directory under a trusted parent")
    rules = commands.add_parser("rules", help="list checks and remediations")
    defaults = AuditPolicy()
    for cmd in (audit, extract, rules):
        cmd.add_argument("--color", choices=("auto", "always", "never"), default="auto")
        formats = ("text", "json") if cmd is rules else ("text", "json", "sarif")
        cmd.add_argument("--format", choices=formats, default="text")
        if cmd is rules:
            continue
        cmd.add_argument(
            "--fail-on", choices=[s.value for s in Severity], default=defaults.fail_on.value
        )
        cmd.add_argument("--python-checks", choices=("auto", "on", "off"), default="auto")
        cmd.add_argument(
            "--target-python", type=int, metavar="MINOR", default=defaults.target_python_minor
        )
        cmd.add_argument(
            "--max-ratio", type=float, metavar="FLOAT", default=defaults.max_compression_ratio
        )
        cmd.add_argument("--max-entries", type=int, metavar="INT", default=defaults.max_entry_count)
        cmd.add_argument(
            "--max-total-bytes", type=int, metavar="INT", default=defaults.max_total_bytes
        )
    return parser


def _policy(args: argparse.Namespace) -> AuditPolicy:
    if args.target_python < 0:
        raise ValueError("--target-python requires a nonnegative minor version")
    return AuditPolicy(
        fail_on=Severity(args.fail_on),
        python_checks={"auto": None, "on": True, "off": False}[args.python_checks],
        target_python_minor=args.target_python,
        max_compression_ratio=args.max_ratio,
        max_entry_count=args.max_entries,
        max_total_bytes=args.max_total_bytes,
    )


def _diagnostic(exc: Exception) -> None:
    print(f"unpackguard: {formatters._terminal(str(exc))}", file=sys.stderr)


def _write_report(output: Path, inputs: Sequence[Path], result: str) -> None:
    try:
        info = output.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (
        not stat.S_ISREG(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise DestinationError(f"Expected a regular output file: {output}")

    resolved = output.resolve()
    for source in inputs:
        if Path(os.path.realpath(source)) == resolved:
            raise DestinationError(f"Output conflicts with audit input: {source}")
        if info is not None:
            with suppress(OSError):
                if os.path.samestat(info, source.stat()):
                    raise DestinationError(f"Output conflicts with audit input: {source}")

    # Never open the destination itself. Replacement cannot follow a swapped link.
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        staged = Path(directory) / "report"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(staged, flags, 0o600), "w", encoding="utf-8") as stream:
            stream.write(result + "\n")
        staged.replace(output)


def _run(args: argparse.Namespace) -> int:
    output: Path | None = getattr(args, "output", None)
    color = args.color == "always" or (
        args.color == "auto" and output is None and sys.stdout.isatty()
    )
    if args.command == "rules":
        print(
            formatters.format_rules_json()
            if args.format == "json"
            else formatters.format_rules_text(color=color)
        )
        return 0

    policy = _policy(args)
    reports: list[AuditReport] = []
    inputs: list[Path] = []
    errors = False
    if args.command == "extract":
        reports.append(safe_extract(args.archive, args.dest, policy=policy))
    else:
        for path in args.paths:
            try:
                if path == "-":
                    reports.append(audit_archive(sys.stdin.buffer, policy=policy))
                else:
                    files = _discover(path, recursive=not args.no_recursive)
                    inputs.extend(files)
                    reports.extend(tuple(audit_archive(file, policy=policy) for file in files))
            except (UnpackGuardError, OSError) as exc:
                _diagnostic(exc)
                errors = True
                # A rejected explicit link can still name the intended output.
                if output is not None and path != "-":
                    inputs.append(Path(path))
        if errors and not reports:
            return 2

    if args.format == "json":
        result = formatters.format_json(reports)
    elif args.format == "sarif":
        result = formatters.format_sarif(reports)
    else:
        result = formatters.format_text(reports, color=color)
    if output is None:
        print(result)
    else:
        _write_report(output, inputs, result)
    if errors:
        return 2
    return int(
        any(not r.passed or (args.command == "extract" and not r.published) for r in reports)
    )


def main(argv: Sequence[str] | None = None) -> int:
    try:
        try:
            args = _parser().parse_args(argv)
        except SystemExit as exc:
            status = 0 if exc.code == 0 else 2
        else:
            status = _run(args)
    except (UnpackGuardError, OSError, ValueError) as exc:
        _diagnostic(exc)
        status = 2

    try:
        sys.stdout.flush()
    except OSError as exc:
        # Avoid a second failed flush at interpreter shutdown overriding exit code 2.
        with suppress(OSError):
            sys.stdout.close()
        if status != 2:
            _diagnostic(exc)
        return 2
    return status
