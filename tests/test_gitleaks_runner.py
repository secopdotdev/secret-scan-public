"""Hermetic tests for src/secret_scan/gitleaks_runner.py.

All tests mock the gitleaks subprocess (and filesystem interactions where
needed) -- the real gitleaks binary is never invoked.  The suite must pass on
a machine without gitleaks installed.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from pytest_mock import MockerFixture

from secret_scan.gitleaks_runner import (
    Finding,
    GitleaksNotFoundError,
    GitleaksVersionError,
    ScanResult,
    check_gitleaks_presence,
    run_staged_scan,
)

# Path to the SARIF fixture committed under tests/fixtures/sarif/
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "sarif"
ONE_FINDING_SARIF = FIXTURE_DIR / "one_finding.sarif.json"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def readable_repo(mocker: MockerFixture) -> None:
    """These tests mock gitleaks only.

    test_repo_preflight.py and test_partial_history.py cover the git checks.
    """
    mocker.patch("secret_scan.gitleaks_runner._repo_error", return_value=None)
    mocker.patch("secret_scan.gitleaks_runner._incomplete_scan_error", return_value=None)


def _make_completed_process(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> MagicMock:
    """Return a mock subprocess.CompletedProcess-like object."""
    mock = MagicMock(spec=subprocess.CompletedProcess)
    mock.returncode = returncode
    mock.stdout = stdout
    mock.stderr = stderr
    return mock


def _extract_report_path(argv: list[str]) -> str | None:
    """Extract the --report-path value from a gitleaks argv list."""
    for idx, arg in enumerate(argv):
        if arg == "--report-path" and idx + 1 < len(argv):
            return argv[idx + 1]
    return None


def _side_effect_write_sarif(
    sarif_content: dict[str, Any] | None,
    returncode: int,
) -> Any:
    """Return a side_effect callable that:

    1. Extracts the --report-path value from the argv passed to subprocess.run.
    2. Writes sarif_content (as JSON) to that path -- simulating gitleaks output.
    3. Returns a mock CompletedProcess with the given returncode.
    """

    def _side_effect(*args: Any, **kwargs: Any) -> MagicMock:
        argv: list[str] = args[0]
        report_path = _extract_report_path(argv)

        if report_path is not None:
            path = Path(report_path)
            if sarif_content is not None:
                path.write_text(json.dumps(sarif_content), encoding="utf-8")
            else:
                # Write an empty file to simulate "no results written"
                path.write_text("", encoding="utf-8")

        return _make_completed_process(returncode=returncode)

    return _side_effect


# ---------------------------------------------------------------------------
# Argument-correctness tests
# ---------------------------------------------------------------------------


def test_staged_args_correct(mocker: MockerFixture) -> None:
    """exact argv contains required flags; 'protect' is absent."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=0)

    run_staged_scan()

    assert mock_run.called
    argv: list[str] = mock_run.call_args[0][0]
    assert "--staged" in argv
    assert "--redact" in argv
    assert "--pre-commit" in argv
    assert "protect" not in argv
    # Canonical subcommand is 'git', not 'protect'
    assert "git" in argv
    assert argv[0] == "gitleaks"


def test_argv_includes_sarif_report_flags(mocker: MockerFixture) -> None:
    """SARIF output flags are appended to the subprocess argv."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=0)

    run_staged_scan()

    argv: list[str] = mock_run.call_args[0][0]
    assert "--report-format" in argv
    assert "sarif" in argv
    assert "--report-path" in argv


def test_optional_config_path_appended(mocker: MockerFixture, tmp_path: Path) -> None:
    """config_path is appended as --config <path> when provided."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=0)
    cfg = tmp_path / ".gitleaks.toml"
    cfg.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")

    run_staged_scan(config_path=cfg)

    argv: list[str] = mock_run.call_args[0][0]
    assert "--config" in argv
    idx = argv.index("--config")
    assert argv[idx + 1] == str(cfg)


def test_optional_baseline_path_appended(mocker: MockerFixture, tmp_path: Path) -> None:
    """baseline_path is appended as --baseline-path <path> when provided."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=0)
    bl = tmp_path / ".gitleaksignore"
    bl.write_text("abc123\n", encoding="utf-8")

    run_staged_scan(baseline_path=bl)

    argv: list[str] = mock_run.call_args[0][0]
    assert "--baseline-path" in argv
    idx = argv.index("--baseline-path")
    assert argv[idx + 1] == str(bl)


# ---------------------------------------------------------------------------
# Exit-code mapping tests
# ---------------------------------------------------------------------------


def test_exit_code_0_returns_clean_result(mocker: MockerFixture) -> None:
    """exit 0 -> ScanResult(exit_code=0, findings=[], error=None)."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=0)

    result: ScanResult = run_staged_scan()

    assert result.exit_code == 0
    assert result.findings == []
    assert result.error is None


def test_exit_code_1_returns_findings(mocker: MockerFixture) -> None:
    """exit 1 -> ScanResult with parsed findings from the SARIF fixture."""
    # Load the committed SARIF fixture
    sarif_content: dict[str, Any] = json.loads(ONE_FINDING_SARIF.read_text(encoding="utf-8"))

    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(sarif_content, returncode=1)

    result: ScanResult = run_staged_scan()

    assert result.exit_code == 1
    assert result.error is None
    assert len(result.findings) == 1

    finding: Finding = result.findings[0]
    assert finding.rule_id == "generic-api-key"
    assert finding.file_path == "config/settings.py"
    assert finding.start_line == 42
    assert finding.message == "REDACTED"


def test_exit_code_other_returns_error(mocker: MockerFixture) -> None:
    """any exit code other than 0 or 1 -> error, findings=[], fail-closed."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=2)

    result: ScanResult = run_staged_scan()

    assert result.exit_code == 2
    assert result.findings == []
    assert result.error is not None
    assert "2" in result.error  # exit code mentioned in error message


def test_exit_code_3_is_error(mocker: MockerFixture) -> None:
    """Additional exit code variant -- confirms fail-closed for all non-0/1 codes."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=3)

    result: ScanResult = run_staged_scan()

    assert result.exit_code == 3
    assert result.findings == []
    assert result.error is not None


# ---------------------------------------------------------------------------
# Error / exception handling tests
# ---------------------------------------------------------------------------


def test_timeout_returns_error_result(mocker: MockerFixture) -> None:
    """TimeoutExpired -> non-zero exit_code + populated error (fail-closed)."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = subprocess.TimeoutExpired(cmd=["gitleaks"], timeout=120)

    result: ScanResult = run_staged_scan()

    assert result.exit_code != 0
    assert result.error is not None
    assert "timed out" in result.error.lower()
    assert result.findings == []


def test_file_not_found_returns_error_result(mocker: MockerFixture) -> None:
    """FileNotFoundError (binary vanished) -> non-zero exit_code + error (fail-closed)."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = FileNotFoundError("gitleaks: No such file")

    result: ScanResult = run_staged_scan()

    assert result.exit_code != 0
    assert result.error is not None
    assert result.findings == []


def test_permission_error_returns_error_result(mocker: MockerFixture) -> None:
    """PermissionError -> non-zero exit_code + error (fail-closed)."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = PermissionError("Permission denied")

    result: ScanResult = run_staged_scan()

    assert result.exit_code != 0
    assert result.error is not None
    assert result.findings == []


# ---------------------------------------------------------------------------
# Temp-file lifecycle tests
# ---------------------------------------------------------------------------


def test_temp_file_deleted_on_success(mocker: MockerFixture) -> None:
    """temp SARIF file is deleted after a successful (exit 0) run."""
    captured_tmp_path: list[Path] = []

    original_side_effect = _side_effect_write_sarif(None, returncode=0)

    def _tracking_side_effect(*args: Any, **kwargs: Any) -> MagicMock:
        argv: list[str] = args[0]
        report_path = _extract_report_path(argv)
        if report_path is not None:
            captured_tmp_path.append(Path(report_path))
        return original_side_effect(*args, **kwargs)

    mocker.patch("subprocess.run", side_effect=_tracking_side_effect)

    run_staged_scan()

    assert len(captured_tmp_path) == 1
    # The temp file must have been cleaned up
    assert not captured_tmp_path[0].exists()


def test_temp_file_deleted_on_timeout(mocker: MockerFixture) -> None:
    """temp SARIF file is deleted even when the subprocess times out."""
    captured_tmp_path: list[Path] = []

    def _timeout_side_effect(*args: Any, **kwargs: Any) -> MagicMock:
        argv: list[str] = args[0]
        report_path = _extract_report_path(argv)
        if report_path is not None:
            p = Path(report_path)
            captured_tmp_path.append(p)
            # Write something so the file definitely exists before timeout
            p.write_text("", encoding="utf-8")
        raise subprocess.TimeoutExpired(cmd=["gitleaks"], timeout=120)

    mocker.patch("subprocess.run", side_effect=_timeout_side_effect)

    run_staged_scan()

    assert len(captured_tmp_path) == 1
    assert not captured_tmp_path[0].exists()


# ---------------------------------------------------------------------------
# SARIF parsing edge cases
# ---------------------------------------------------------------------------


def test_exit_0_with_empty_sarif_file(mocker: MockerFixture) -> None:
    """Exit 0 + empty SARIF file -> findings=[] (no crash)."""
    mock_run = mocker.patch("subprocess.run")
    # Write an empty string to the temp file
    mock_run.side_effect = _side_effect_write_sarif(None, returncode=0)

    result: ScanResult = run_staged_scan()

    assert result.exit_code == 0
    assert result.findings == []


def test_exit_0_with_no_results_in_sarif(mocker: MockerFixture) -> None:
    """Exit 0 + SARIF with empty results array -> findings=[]."""
    empty_sarif: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": []}],
    }
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_sarif(empty_sarif, returncode=0)

    result: ScanResult = run_staged_scan()

    assert result.exit_code == 0
    assert result.findings == []


def test_sarif_missing_file_returns_empty_findings(mocker: MockerFixture) -> None:
    """Exit 0 + temp file not written by gitleaks -> findings=[] (no crash)."""

    def _no_write_side_effect(*args: Any, **kwargs: Any) -> MagicMock:
        # Do NOT write anything to the temp file path
        return _make_completed_process(returncode=0)

    mocker.patch("subprocess.run", side_effect=_no_write_side_effect)

    result: ScanResult = run_staged_scan()

    assert result.exit_code == 0
    assert result.findings == []


# ---------------------------------------------------------------------------
# Presence check tests
# ---------------------------------------------------------------------------


def test_presence_check_raises_when_binary_absent(mocker: MockerFixture) -> None:
    """GitleaksNotFoundError raised if gitleaks is not on PATH."""
    mocker.patch("shutil.which", return_value=None)

    with pytest.raises(GitleaksNotFoundError) as exc_info:
        check_gitleaks_presence()

    msg = str(exc_info.value)
    assert "8.30.1" in msg
    assert "github.com/gitleaks/gitleaks/releases" in msg


def test_presence_check_raises_when_version_too_old(mocker: MockerFixture) -> None:
    """GitleaksVersionError raised when installed version < 8.30.1."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mock_run = mocker.patch("subprocess.run")
    mock_run.return_value = _make_completed_process(
        returncode=0,
        stdout="v8.19.0",
    )

    with pytest.raises(GitleaksVersionError) as exc_info:
        check_gitleaks_presence()

    msg = str(exc_info.value)
    assert "8.19.0" in msg
    assert "8.30.1" in msg


def test_presence_check_passes_on_exact_minimum_version(mocker: MockerFixture) -> None:
    """version 8.30.1 exactly satisfies the minimum floor."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mock_run = mocker.patch("subprocess.run")
    mock_run.return_value = _make_completed_process(
        returncode=0,
        stdout="gitleaks version 8.30.1",
    )

    # Should not raise
    check_gitleaks_presence()


def test_presence_check_passes_on_newer_version(mocker: MockerFixture) -> None:
    """any version > 8.30.1 passes the check."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mock_run = mocker.patch("subprocess.run")
    mock_run.return_value = _make_completed_process(
        returncode=0,
        stdout="v9.0.0",
    )

    # Should not raise
    check_gitleaks_presence()


def test_presence_check_raises_on_unparseable_version(mocker: MockerFixture) -> None:
    """GitleaksVersionError raised when version output cannot be parsed."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mock_run = mocker.patch("subprocess.run")
    mock_run.return_value = _make_completed_process(
        returncode=0,
        stdout="",
        stderr="",
    )

    with pytest.raises(GitleaksVersionError):
        check_gitleaks_presence()


def test_presence_check_version_timeout(mocker: MockerFixture) -> None:
    """GitleaksVersionError raised if 'gitleaks version' times out."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/gitleaks")
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = subprocess.TimeoutExpired(cmd=["gitleaks", "version"], timeout=10)

    with pytest.raises(GitleaksVersionError) as exc_info:
        check_gitleaks_presence()

    assert "timed out" in str(exc_info.value).lower()


# ---------------------------------------------------------------------------
# run_full_scan (audit: full-history, no --staged, no --pre-commit)
# ---------------------------------------------------------------------------
#
# run_full_scan uses --report-format json (not SARIF) so that the Fingerprint
# field contains the composite commit:file:ruleId:startLine key required for
# .gitleaksignore entries.  These tests use JSON report fixtures accordingly.


def _one_finding_json() -> list[dict[str, Any]]:
    """Minimal gitleaks JSON report with one finding (PascalCase Go field names)."""
    return [
        {
            "RuleID": "generic-api-key",
            "Description": "Generic API Key",
            "StartLine": 42,
            "EndLine": 42,
            "StartColumn": 1,
            "EndColumn": 40,
            "Match": "REDACTED",
            "Secret": "REDACTED",
            "File": "config/settings.py",
            "Commit": "abc123def456",
            "Entropy": 3.5,
            "Author": "Test Author",
            "Email": "test@example.com",
            "Date": "2026-01-01T00:00:00Z",
            "Message": "add config",
            "Tags": [],
            "Fingerprint": "abc123def456:config/settings.py:generic-api-key:42",
        }
    ]


def _side_effect_write_json(
    json_content: list[dict[str, Any]] | None,
    returncode: int,
) -> Any:
    """Return a side_effect callable that writes json_content to --report-path.

    Used for run_full_scan tests (which use --report-format json, not sarif).
    """

    def _side_effect(*args: Any, **kwargs: Any) -> MagicMock:
        argv: list[str] = args[0]
        report_path = _extract_report_path(argv)

        if report_path is not None:
            path = Path(report_path)
            if json_content is not None:
                path.write_text(json.dumps(json_content), encoding="utf-8")
            else:
                # Write empty JSON array for zero findings
                path.write_text(json.dumps([]), encoding="utf-8")

        return _make_completed_process(returncode=returncode)

    return _side_effect


def test_full_scan_args_no_staged(mocker: MockerFixture, tmp_path: Path) -> None:
    """'--staged' and '--pre-commit' must NOT appear in full-scan args."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_json(None, returncode=0)

    from secret_scan.gitleaks_runner import run_full_scan
    run_full_scan(tmp_path)

    assert mock_run.called
    argv: list[str] = mock_run.call_args[0][0]
    assert "--staged" not in argv
    assert "--pre-commit" not in argv
    assert argv[0] == "gitleaks"
    assert "git" in argv


def test_full_scan_exit_1_on_findings(mocker: MockerFixture, tmp_path: Path) -> None:
    """exit 1 from gitleaks -> ScanResult.exit_code == 1."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_json(_one_finding_json(), returncode=1)

    from secret_scan.gitleaks_runner import run_full_scan
    result: ScanResult = run_full_scan(tmp_path)

    assert result.exit_code == 1
    assert len(result.findings) == 1
    # Verify fingerprint is the composite key, not just the SHA
    assert result.findings[0].fingerprint == "abc123def456:config/settings.py:generic-api-key:42"


def test_full_scan_exit_0_clean(mocker: MockerFixture, tmp_path: Path) -> None:
    """exit 0 from gitleaks -> ScanResult.exit_code == 0; no findings."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_json(None, returncode=0)

    from secret_scan.gitleaks_runner import run_full_scan
    result: ScanResult = run_full_scan(tmp_path)

    assert result.exit_code == 0
    assert result.findings == []


# ---------------------------------------------------------------------------
# Fail-closed on malformed gitleaks output + no-stderr-leak
# ---------------------------------------------------------------------------


def _side_effect_write_raw(raw_text: str, returncode: int, stderr: str = "") -> Any:
    """side_effect that writes RAW (possibly malformed) text to the report path."""

    def _side_effect(*args: Any, **kwargs: Any) -> MagicMock:
        argv: list[str] = args[0]
        report_path = _extract_report_path(argv)
        if report_path is not None:
            Path(report_path).write_text(raw_text, encoding="utf-8")
        return _make_completed_process(returncode=returncode, stderr=stderr)

    return _side_effect


def test_staged_scan_malformed_sarif_fails_closed(mocker: MockerFixture) -> None:
    """Truncated/corrupt SARIF must fail CLOSED (exit 2), never a silent empty pass."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_raw('{"runs": [trunc', returncode=0)

    result = run_staged_scan()
    assert result.exit_code == 2
    assert result.findings == []
    assert result.error is not None and "fail-closed" in result.error.lower()


def test_full_report_malformed_json_fails_closed(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Truncated/corrupt JSON report must fail CLOSED (exit 2)."""
    mock_run = mocker.patch("subprocess.run")
    mock_run.side_effect = _side_effect_write_raw("[ {trunc", returncode=0)

    from secret_scan.gitleaks_runner import run_full_report
    result = run_full_report(tmp_path)
    assert result.exit_code == 2
    assert result.findings == []
    assert result.error is not None and "fail-closed" in result.error.lower()


def test_unexpected_exit_code_does_not_leak_stderr(mocker: MockerFixture) -> None:
    """On exit>=2, gitleaks stderr (potentially unredacted) must NOT reach error_msg."""
    mock_run = mocker.patch("subprocess.run")
    leaked = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/supersecret/EXAMPLEKEY"
    mock_run.side_effect = _side_effect_write_raw("", returncode=99, stderr=leaked)

    result = run_staged_scan()
    assert result.exit_code == 99
    assert result.error is not None
    assert "supersecret" not in result.error
    assert leaked not in result.error
