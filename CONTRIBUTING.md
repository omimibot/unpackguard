# Contributing to unpackguard

Report potential vulnerabilities privately using [SECURITY.md](SECURITY.md).
For other bugs, include your Python version, operating system, command, expected
behavior and a minimal reproducer.

## Local setup

Use Python 3.11 or newer. From the repository root, create a virtual environment
and activate it with the command for your shell.

```bash
python -m venv .venv
source .venv/bin/activate
```

On Windows with PowerShell, use `.\.venv\Scripts\Activate.ps1` for activation.

```bash
python -m pip install -e . pytest pytest-cov mypy ruff jsonschema types-jsonschema build
ruff check src tests
ruff format --check src tests
mypy
pytest --cov=unpackguard --cov-report=term-missing
python -m build
```

## Pull requests

- Keep runtime code standard-library only. Review [ARCHITECTURE.md](ARCHITECTURE.md) before changing parsing or extraction.
- Include a regression test for each fix. Build small archive fixtures with the helpers in `tests/conftest.py`.
- Maintain strict typing and 100% statement coverage on Linux, Windows and macOS. Test platform-specific behavior with portable fixtures where possible.
- Describe the behavior change, list the checks you ran and update user-facing documentation as needed.

## Releases

Update the version in `pyproject.toml` and record the changes in [CHANGELOG.md](CHANGELOG.md).
After CI passes, push a matching version tag such as `v0.2.0`. The release workflow checks
the installed wheel version against the tag before publishing the distributions and
`SHA256SUMS.txt` to GitHub Releases.
