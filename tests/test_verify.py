"""Hermetic tests for src/secret_scan/verify.py.

Proves:
  - trufflehog present: subprocess called with --only-verified; VerifyResult.skipped=False
  - trufflehog absent: subprocess NOT called; VerifyResult.skipped=True
  - exit 1 from trufflehog -> VerifyResult.exit_code == 1
  - --no-verification is NOT in args (we want verification when trufflehog present)
  - trufflehog module is never imported (AGPL boundary -- subprocess-only invoke)

All subprocess calls are mocked; no network; no real trufflehog invocation.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pytest_mock import MockerFixture

from secret_scan.verify import VerifyResult, VerifyRunner

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_proc(returncode: int = 0, stdout: str = "", stderr: str = "") -> MagicMock:
    """Return a mock subprocess.CompletedProcess-like object."""
    mock = MagicMock(spec=subprocess.CompletedProcess)
    mock.returncode = returncode
    mock.stdout = stdout
    mock.stderr = stderr
    return mock


# ---------------------------------------------------------------------------
# Core tests
# ---------------------------------------------------------------------------


def test_verify_present_runs_trufflehog(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """trufflehog present -> subprocess called with --only-verified; skipped=False."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mock_run = mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    runner = VerifyRunner()
    result = runner.run_verify(tmp_path)

    assert result.skipped is False
    assert result.exit_code == 0
    assert result.error is None

    mock_run.assert_called_once()
    argv: list[str] = mock_run.call_args[0][0]
    assert "--only-verified" in argv


def test_verify_absent_skips(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """trufflehog absent -> subprocess NOT called; VerifyResult.skipped=True."""
    mocker.patch("shutil.which", return_value=None)
    mock_run = mocker.patch("subprocess.run")

    runner = VerifyRunner()
    result = runner.run_verify(tmp_path)

    assert result.skipped is True
    mock_run.assert_not_called()


def test_verify_exit_1_on_live_cred(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """trufflehog --fail exits 183 on a finding -> VerifyResult.exit_code == 1."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mocker.patch("subprocess.run", return_value=_make_proc(returncode=183))

    runner = VerifyRunner()
    result = runner.run_verify(tmp_path)

    assert result.exit_code == 1
    assert result.error is None
    assert result.skipped is False


@pytest.mark.parametrize("returncode", [1, 2, -9])
def test_verify_other_exit_codes_are_errors(
    mocker: MockerFixture, tmp_path: Path, returncode: int
) -> None:
    """Any other non-zero exit is an error, never clean and never echoing output."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=returncode, stdout="RAWOUTPUT", stderr="RAWOUTPUT"),
    )

    result = VerifyRunner().run_verify(tmp_path)

    assert result.exit_code == 2
    assert result.error is not None
    assert "RAWOUTPUT" not in result.error


def test_verify_fails_on_findings_and_scan_errors(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Without --fail, trufflehog exits 0 even when it finds a live credential."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mock_run = mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    VerifyRunner().run_verify(tmp_path)

    argv: list[str] = mock_run.call_args[0][0]
    assert "--fail" in argv
    assert "--fail-on-scan-errors" in argv


def test_verify_no_no_verification_flag(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """--no-verification must NOT be in args (we want verification enabled)."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mock_run = mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    runner = VerifyRunner()
    runner.run_verify(tmp_path)

    argv: list[str] = mock_run.call_args[0][0]
    assert "--no-verification" not in argv


def test_verify_no_import_of_trufflehog(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """AGPL boundary: trufflehog must never appear in sys.modules after a verify call."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    runner = VerifyRunner()
    runner.run_verify(tmp_path)

    assert "trufflehog" not in sys.modules, (
        "trufflehog must never be imported — subprocess-only invocation (AGPL boundary)"
    )


def test_verify_target_path_in_args(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """The target path is passed to trufflehog in the subprocess args."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mock_run = mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    runner = VerifyRunner()
    runner.run_verify(tmp_path)

    argv: list[str] = mock_run.call_args[0][0]
    assert f"file://{tmp_path.resolve().as_posix()}" in argv


def test_verify_result_skipped_false_on_success(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """VerifyResult.skipped is False when trufflehog is present and runs."""
    mocker.patch("shutil.which", return_value="/usr/bin/trufflehog")
    mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    runner = VerifyRunner()
    result = runner.run_verify(tmp_path)

    assert isinstance(result, VerifyResult)
    assert result.skipped is False
