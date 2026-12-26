"""Hermetic tests for src/secret_scan/cli.py (Typer entry point).

Proves:
  - install subcommand dispatches to Installer.install_hook
  - baseline subcommand dispatches to BaselineManager.build_baseline
  - audit subcommand dispatches to run_full_scan
  - verify subcommand dispatches to VerifyRunner.run_verify
  - check_gitleaks_presence() is called before each subcommand body executes

All external calls are mocked; no real gitleaks/pre-commit invocations.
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

cli_runner = CliRunner()


def _make_proc(returncode: int = 0, stdout: str = "") -> MagicMock:
    mock = MagicMock(spec=subprocess.CompletedProcess)
    mock.returncode = returncode
    mock.stdout = stdout
    mock.stderr = ""
    return mock


# ---------------------------------------------------------------------------
# Sub-command dispatch tests
# ---------------------------------------------------------------------------


def test_install_subcommand_dispatches(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """'secret-scan install <path>' dispatches to Installer.install_hook."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=0, stdout="gitleaks version 8.30.1"),
    )

    from secret_scan.installer import InstallResult
    mock_install = mocker.patch(
        "secret_scan.cli.Installer.install_hook",
        return_value=InstallResult(success=True, error=None),
    )

    cli_runner.invoke(app, ["install", str(tmp_path)])

    mock_install.assert_called_once()
    # First positional arg to install_hook must be the repo path
    called_path = mock_install.call_args[0][0]
    assert Path(called_path) == tmp_path or str(called_path) == str(tmp_path)


def test_baseline_subcommand_dispatches(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """'secret-scan baseline <path>' dispatches to BaselineManager.build_baseline."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=0, stdout="gitleaks version 8.30.1"),
    )

    from secret_scan.baseline import BaselineResult
    mock_baseline = mocker.patch(
        "secret_scan.cli.BaselineManager.build_baseline",
        return_value=BaselineResult(
            count=0, output_path=tmp_path / ".gitleaksignore", error=None
        ),
    )

    cli_runner.invoke(app, ["baseline", str(tmp_path)])

    mock_baseline.assert_called_once()


def test_audit_subcommand_dispatches(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """'secret-scan audit <path>' dispatches to run_full_scan."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=0, stdout="gitleaks version 8.30.1"),
    )

    from secret_scan.gitleaks_runner import ScanResult
    mock_scan = mocker.patch(
        "secret_scan.cli.run_full_scan",
        return_value=ScanResult(exit_code=0, findings=[], error=None),
    )

    cli_runner.invoke(app, ["audit", str(tmp_path)])

    mock_scan.assert_called_once()


def test_verify_subcommand_dispatches(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """'secret-scan verify <path>' dispatches to VerifyRunner.run_verify."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=0, stdout="gitleaks version 8.30.1"),
    )

    from secret_scan.verify import VerifyResult
    mock_verify = mocker.patch(
        "secret_scan.cli.VerifyRunner.run_verify",
        return_value=VerifyResult(skipped=True, exit_code=-1, error=None),
    )

    cli_runner.invoke(app, ["verify", str(tmp_path)])

    mock_verify.assert_called_once()


# ---------------------------------------------------------------------------
# Presence check fires before subcommand body
# ---------------------------------------------------------------------------


def test_presence_check_runs_before_subcommand(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """check_gitleaks_presence is called before any subcommand body executes."""
    call_order: list[str] = []

    def _mock_check_presence() -> None:
        call_order.append("check_gitleaks_presence")

    mocker.patch(
        "secret_scan.cli.check_gitleaks_presence",
        side_effect=_mock_check_presence,
    )

    from secret_scan.gitleaks_runner import ScanResult
    def _mock_scan(*args: Any, **kwargs: Any) -> ScanResult:
        call_order.append("run_full_scan")
        return ScanResult(exit_code=0, findings=[], error=None)

    mocker.patch("secret_scan.cli.run_full_scan", side_effect=_mock_scan)

    cli_runner.invoke(app, ["audit", str(tmp_path)])

    assert "check_gitleaks_presence" in call_order
    assert "run_full_scan" in call_order
    check_idx = call_order.index("check_gitleaks_presence")
    scan_idx = call_order.index("run_full_scan")
    assert check_idx < scan_idx, (
        f"check_gitleaks_presence ({check_idx}) must come before run_full_scan ({scan_idx})"
    )


# ---------------------------------------------------------------------------
# Help output
# ---------------------------------------------------------------------------


def test_help_lists_subcommands() -> None:
    """--help must mention all four subcommands."""
    result = cli_runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    output = result.stdout.lower()
    assert "install" in output
    assert "baseline" in output
    assert "audit" in output
    assert "verify" in output


# ---------------------------------------------------------------------------
# Version pinning: --version flag forwarded to Installer.install_hook
# ---------------------------------------------------------------------------


def test_install_version_flag_forwarded_to_installer(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """'secret-scan install --version v8.29.0' passes gitleaks_version to install_hook."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=0, stdout="gitleaks version 8.30.1"),
    )

    from secret_scan.installer import InstallResult
    mock_install = mocker.patch(
        "secret_scan.cli.Installer.install_hook",
        return_value=InstallResult(success=True, error=None),
    )

    cli_runner.invoke(app, ["install", str(tmp_path), "--version", "v8.29.0"])

    mock_install.assert_called_once()
    call_kwargs = mock_install.call_args[1]
    assert call_kwargs.get("gitleaks_version") == "v8.29.0"


def test_install_no_version_flag_passes_none(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """'secret-scan install' without --version passes gitleaks_version=None (default)."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=0, stdout="gitleaks version 8.30.1"),
    )

    from secret_scan.installer import InstallResult
    mock_install = mocker.patch(
        "secret_scan.cli.Installer.install_hook",
        return_value=InstallResult(success=True, error=None),
    )

    cli_runner.invoke(app, ["install", str(tmp_path)])

    mock_install.assert_called_once()
    call_kwargs = mock_install.call_args[1]
    assert call_kwargs.get("gitleaks_version") is None
