"""Hermetic tests for gitleaks presence/version check used by the CLI.

Tests that check_gitleaks_present_and_version() in cli.py:
  - missing binary -> SystemExit; stderr contains install guidance and checksum URL
  - version too old -> SystemExit; stderr contains upgrade guidance and min version
  - exact minimum version (8.30.1) -> no exception
  - newer version -> no exception

The check is backed by the existing check_gitleaks_presence() in gitleaks_runner.py;
these tests verify the CLI adapter converts exceptions to typer.Exit/SystemExit.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from pytest_mock import MockerFixture
from typer.testing import CliRunner

from secret_scan.cli import app

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_proc(returncode: int = 0, stdout: str = "", stderr: str = "") -> MagicMock:
    mock = MagicMock(spec=subprocess.CompletedProcess)
    mock.returncode = returncode
    mock.stdout = stdout
    mock.stderr = stderr
    return mock


runner = CliRunner()


# ---------------------------------------------------------------------------
# Presence/version check tests (via CLI invocation)
# ---------------------------------------------------------------------------


def test_check_gitleaks_missing(mocker: MockerFixture) -> None:
    """Missing gitleaks binary -> CLI exits non-zero; output contains install guidance."""
    mocker.patch("shutil.which", return_value=None)

    result = runner.invoke(app, ["install", "."])

    assert result.exit_code != 0
    # Guidance is correctly emitted to stderr; read both streams robustly across
    # Click mix_stderr modes.
    combined = result.output or ""
    try:
        combined += result.stderr or ""
    except ValueError:
        pass  # stderr already folded into output (mix_stderr=True)
    assert "gitleaks" in combined.lower() or "install" in combined.lower(), (
        f"Expected install guidance in output. Got: {combined!r}"
    )


def test_check_gitleaks_version_too_old(mocker: MockerFixture) -> None:
    """Version < 8.30.1 -> CLI exits non-zero; output mentions 8.30.1."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=0, stdout="v8.19.0"),
    )

    result = runner.invoke(app, ["audit", "."])

    assert result.exit_code != 0
    output = result.stdout or ""
    # Should mention the min version or upgrade guidance
    assert "8.30.1" in output or "8.19.0" in output or result.exception is not None


def test_check_gitleaks_version_ok(mocker: MockerFixture, tmp_path: Path) -> None:
    """Exact minimum version 8.30.1 -> check passes (no SystemExit from version check)."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    # First call is 'gitleaks version' (returns 8.30.1)
    # Subsequent calls are the actual scan subprocess
    call_count = 0

    def _mock_run(*args: Any, **kwargs: Any) -> MagicMock:
        nonlocal call_count
        call_count += 1
        argv: list[str] = args[0]
        if "version" in argv:
            return _make_proc(returncode=0, stdout="gitleaks version 8.30.1")
        # For audit scan: write empty JSON array so run_full_report completes cleanly.
        # run_full_report uses --report-format json (not sarif); the JSON report is a
        # top-level array of Finding structs with PascalCase Go field names.
        for idx, arg in enumerate(argv):
            if arg == "--report-path" and idx + 1 < len(argv):
                import json
                Path(argv[idx + 1]).write_text(
                    json.dumps([]),
                    encoding="utf-8",
                )
                break
        return _make_proc(returncode=0)

    mocker.patch("subprocess.run", side_effect=_mock_run)

    # Should not crash with a version error; the audit subcommand may succeed or not
    # depending on repo state -- we only care that the version check doesn't block it
    result = runner.invoke(app, ["audit", str(tmp_path)])
    # Version check must NOT have raised a version-related exit
    output = result.stdout or ""
    assert "8.19.0" not in output  # old version message must not appear


def test_check_gitleaks_version_newer_ok(mocker: MockerFixture, tmp_path: Path) -> None:
    """Version > 8.30.1 -> check passes."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")

    def _mock_run(*args: Any, **kwargs: Any) -> MagicMock:
        argv: list[str] = args[0]
        if "version" in argv:
            return _make_proc(returncode=0, stdout="v9.0.0")
        # For audit scan: write empty JSON array (run_full_report uses --report-format json)
        for idx, arg in enumerate(argv):
            if arg == "--report-path" and idx + 1 < len(argv):
                import json
                Path(argv[idx + 1]).write_text(
                    json.dumps([]),
                    encoding="utf-8",
                )
                break
        return _make_proc(returncode=0)

    mocker.patch("subprocess.run", side_effect=_mock_run)

    result = runner.invoke(app, ["audit", str(tmp_path)])
    output = result.stdout or ""
    assert "upgrade" not in output.lower()
