"""Load CLI policy defaults from a single TOML file."""

import math
import tomllib
from dataclasses import fields
from pathlib import Path

from .models import AuditPolicy, Severity
from .rules import RULES


def rule_id(value: object) -> str:
    if not isinstance(value, str) or value not in RULES:
        raise ValueError(f"Unknown rule ID {value!r}. See 'unpackguard rules'.")
    return value


def _severity(key: str, value: object) -> Severity:
    if isinstance(value, str) and value in {s.value for s in Severity}:
        return Severity(value)
    raise ValueError(f"{key} must be one of {', '.join(s.value for s in Severity)}")


def _parse(data: dict[str, object]) -> AuditPolicy:
    for key in data.keys() - {"policy"}:
        raise ValueError(f"Unknown top-level key {key!r}. Expected [policy].")
    table = data.get("policy", {})
    if not isinstance(table, dict):
        raise ValueError("Expected a [policy] table")
    for key in table.keys() - {f.name for f in fields(AuditPolicy)}:
        raise ValueError(f"Unknown policy key {key!r}")

    defaults = AuditPolicy()

    def integer(key: str) -> int:
        value = table.get(key, getattr(defaults, key))
        if type(value) is not int or value < 0:
            raise ValueError(f"policy.{key} must be a nonnegative integer")
        return value

    checks = table.get("python_checks")
    if checks is not None and not isinstance(checks, bool):
        raise ValueError("policy.python_checks must be a boolean")
    ratio = table.get("max_compression_ratio", defaults.max_compression_ratio)
    if type(ratio) not in (float, int) or not 0 < ratio < math.inf:
        raise ValueError("policy.max_compression_ratio must be a positive finite number")
    ignored = table.get("ignore_rules", [])
    if not isinstance(ignored, list):
        raise ValueError("policy.ignore_rules must be an array of rule IDs")
    overrides = table.get("severity_overrides", {})
    if not isinstance(overrides, dict):
        raise ValueError("policy.severity_overrides must be a table")
    return AuditPolicy(
        fail_on=_severity("policy.fail_on", table.get("fail_on", defaults.fail_on.value)),
        ignore_rules=frozenset(rule_id(item) for item in ignored),
        severity_overrides=tuple(
            (rule_id(key), _severity(f"policy.severity_overrides.{key}", level))
            for key, level in overrides.items()
        ),
        python_checks=checks,
        max_compression_ratio=float(ratio),
        target_python_minor=integer("target_python_minor"),
        max_archive_bytes=integer("max_archive_bytes"),
        max_entry_count=integer("max_entry_count"),
        max_member_bytes=integer("max_member_bytes"),
        max_total_bytes=integer("max_total_bytes"),
        max_path_depth=integer("max_path_depth"),
        max_link_hops=integer("max_link_hops"),
    )


def load_policy(path: Path | None) -> AuditPolicy:
    source = path if path is not None else Path(".unpackguard.toml")
    try:
        with source.open("rb") as stream:
            return _parse(tomllib.load(stream))
    except FileNotFoundError:
        if path is not None:
            raise
        return AuditPolicy()
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{source}: {exc}") from exc
