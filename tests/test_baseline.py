"""Hermetic tests for src/secret_scan/baseline.py.

Proves:
  - baseline writes .gitleaksignore with fingerprints from runner output
  - idempotent: re-running with same fingerprints produces no duplicates
  - merges new fingerprints with existing .gitleaksignore
  - atomic write: os.replace failure leaves original unchanged
  - zero-findings case: result.count == 0

All gitleaks subprocess calls are mocked; no network; no real binary invocations.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from pytest_mock import MockerFixture

from secret_scan.baseline import BaselineManager, BaselineResult

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def readable_repo(mocker: MockerFixture) -> None:
    """These tests mock gitleaks only.

    test_repo_preflight.py and test_partial_history.py cover the git checks.
    """
    mocker.patch("secret_scan.gitleaks_runner._repo_error", return_value=None)
    mocker.patch("secret_scan.gitleaks_runner._trace_error", return_value=None)


def _make_json_findings(fingerprints: list[str]) -> list[dict[str, Any]]:
    """Build a minimal gitleaks JSON report array containing the given fingerprints.

    gitleaks JSON format is a top-level array of Finding structs encoded with
    Go PascalCase field names (no json struct tags on the relevant fields).
    The Fingerprint field holds the composite ``commit:file:ruleId:startLine``
    key that gitleaks matches against .gitleaksignore entries.
    """
    findings: list[dict[str, Any]] = []
    for i, fp in enumerate(fingerprints):
        findings.append({
            "RuleID": "generic-api-key",
            "Description": "Generic API Key",
            "StartLine": i + 1,
            "EndLine": i + 1,
            "StartColumn": 1,
            "EndColumn": 40,
            "Match": "REDACTED",
            "Secret": "REDACTED",
            "File": f"file{i}.py",
            "Commit": fp.split(":")[0] if ":" in fp else "",
            "Entropy": 3.5,
            "Author": "Test Author",
            "Email": "test@example.com",
            "Date": "2026-01-01T00:00:00Z",
            "Message": "test commit",
            "Tags": [],
            "Fingerprint": fp,
        })
    return findings


def _side_effect_write_json(json_content: list[dict[str, Any]], returncode: int) -> Any:
    """Return a subprocess.run side_effect that writes json_content to --report-path."""

    def _side_effect(*args: Any, **kwargs: Any) -> Any:
        import subprocess
        from unittest.mock import MagicMock
        argv: list[str] = args[0]
        for idx, arg in enumerate(argv):
            if arg == "--report-path" and idx + 1 < len(argv):
                Path(argv[idx + 1]).write_text(
                    json.dumps(json_content), encoding="utf-8"
                )
                break
        mock = MagicMock(spec=subprocess.CompletedProcess)
        mock.returncode = returncode
        mock.stdout = ""
        mock.stderr = ""
        return mock

    return _side_effect


# ---------------------------------------------------------------------------
# Core tests
# ---------------------------------------------------------------------------


def test_baseline_writes_gitleaksignore(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Runner returning 3 fingerprints -> .gitleaksignore has 3 lines."""
    fingerprints = ["fp1abc", "fp2def", "fp3ghi"]
    sarif = _make_json_findings(fingerprints)

    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )

    manager = BaselineManager()
    result = manager.build_baseline(tmp_path)

    assert isinstance(result, BaselineResult)
    assert result.count == 3
    assert result.error is None

    ignore_file = tmp_path / ".gitleaksignore"
    assert ignore_file.exists()

    lines = [ln for ln in ignore_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert sorted(lines) == sorted(fingerprints)


def test_baseline_idempotent(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Running twice with same 3 fingerprints -> exactly 3 lines (no duplicates)."""
    fingerprints = ["fp1abc", "fp2def", "fp3ghi"]
    sarif = _make_json_findings(fingerprints)

    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )

    manager = BaselineManager()
    manager.build_baseline(tmp_path)
    # Run again — same runner output
    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )
    manager.build_baseline(tmp_path)

    ignore_file = tmp_path / ".gitleaksignore"
    lines = [ln for ln in ignore_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 3, f"Expected 3 lines, got {len(lines)}: {lines}"


def test_baseline_merges_new_fingerprints(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Existing .gitleaksignore with 2 fingerprints + 1 new -> 3 unique lines."""
    existing_fps = ["fp_existing_1", "fp_existing_2"]
    ignore_file = tmp_path / ".gitleaksignore"
    ignore_file.write_text("\n".join(existing_fps) + "\n", encoding="utf-8")

    # Runner returns 3 fingerprints: 2 existing + 1 new
    all_fps = [*existing_fps, "fp_new_3"]
    sarif = _make_json_findings(all_fps)

    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )

    manager = BaselineManager()
    result = manager.build_baseline(tmp_path)

    assert result.count == 3
    lines = [ln for ln in ignore_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert sorted(lines) == sorted(all_fps)


def test_baseline_atomic_write_on_os_error(
    mocker: MockerFixture,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """os.replace failure -> original .gitleaksignore unchanged; no partial file."""
    # Pre-existing baseline
    original_content = "original_fp\n"
    ignore_file = tmp_path / ".gitleaksignore"
    ignore_file.write_text(original_content, encoding="utf-8")

    sarif = _make_json_findings(["new_fp_1", "new_fp_2"])
    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )
    def _raise_os_error(*args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _raise_os_error)

    manager = BaselineManager()
    result = manager.build_baseline(tmp_path)

    assert result.error is not None
    # Original file must be unchanged
    assert ignore_file.read_text(encoding="utf-8") == original_content
    # No temp file leaked
    leaked = [f for f in tmp_path.iterdir() if f.name != ".gitleaksignore"]
    assert leaked == [], f"Temp files leaked: {leaked}"


def test_baseline_no_findings(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Runner returning 0 fingerprints -> BaselineResult.count == 0."""
    sarif = _make_json_findings([])

    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )

    manager = BaselineManager()
    result = manager.build_baseline(tmp_path)

    assert result.count == 0
    assert result.error is None


def test_baseline_output_path_default(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Default output_path is repo_path / '.gitleaksignore'."""
    sarif = _make_json_findings(["fp1"])
    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )

    manager = BaselineManager()
    result = manager.build_baseline(tmp_path)

    assert result.output_path == tmp_path / ".gitleaksignore"


def test_baseline_custom_output_path(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Custom output_path is respected."""
    custom_path = tmp_path / "custom_ignore"
    sarif = _make_json_findings(["fp1"])
    mocker.patch(
        "subprocess.run",
        side_effect=_side_effect_write_json(sarif, returncode=0),
    )

    manager = BaselineManager()
    result = manager.build_baseline(tmp_path, output_path=custom_path)

    assert result.output_path == custom_path
    assert custom_path.exists()
