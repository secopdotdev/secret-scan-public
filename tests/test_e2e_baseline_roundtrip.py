"""End-to-end round-trip test for the baseline workflow.

Requires a real gitleaks binary >= 8.30.1 on PATH.
Skips silently when gitleaks is absent (CI hermetic mode).

Test scenario:
  1. Init a bare git repo in a tmp dir.
  2. Commit a synthetic AKIA-style secret (random non-live string).
  3. Run BaselineManager.build_baseline() -> assert .gitleaksignore written.
  4. Run run_full_report() again -> assert the finding is now suppressed
     (fingerprint appears in .gitleaksignore and exit_code == 0 with --baseline-path).

This round-trip proves that the Fingerprint value written to .gitleaksignore
is byte-identical to what gitleaks matches against at scan time -- a property
that cannot be verified by unit tests that mock subprocess output.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from secret_scan.baseline import BaselineManager
from secret_scan.config_writer import write_gitleaks_config
from secret_scan.gitleaks_runner import run_full_report

# ---------------------------------------------------------------------------
# Skip guard
# ---------------------------------------------------------------------------

_GITLEAKS = shutil.which("gitleaks")
_MIN_VERSION = (8, 30, 1)

pytestmark = pytest.mark.e2e


def _parse_ver(output: str) -> tuple[int, int, int] | None:
    """Parse a (major, minor, patch) tuple from a version string."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", output)
    if m is None:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _gitleaks_version_ok() -> bool:
    if _GITLEAKS is None:
        return False
    try:
        proc = subprocess.run(
            ["gitleaks", "version"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        parsed = _parse_ver(proc.stdout.strip() or proc.stderr.strip())
        return parsed is not None and parsed >= _MIN_VERSION
    except Exception:
        return False


_gitleaks_ok = _gitleaks_version_ok()

skip_if_no_gitleaks = pytest.mark.skipif(
    not _gitleaks_ok,
    reason="gitleaks >= 8.30.1 not on PATH (e2e test requires real binary)",
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Synthetic AKIA-style key: random uppercase-alpha suffix, non-live by construction.
# Not `AKIAIOSFODNN7EXAMPLE` (may be stoplisted — unverified).
_SYNTHETIC_SECRET = "AKIA" + "QRSTUVWXYZABCDEF"

_PYTHON_FILE_CONTENT = f"""\
# test file -- synthetic secret for e2e baseline round-trip
AWS_ACCESS_KEY_ID = "{_SYNTHETIC_SECRET}"
"""


def _git(args: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=cwd,
        capture_output=True,
        text=True,
        check=check,
    )


def _init_repo_with_secret(repo_path: Path) -> None:
    """Create a git repo containing one commit with a synthetic AWS key."""
    _git(["init", str(repo_path)], cwd=repo_path.parent)
    _git(["config", "user.email", "test@example.com"], cwd=repo_path)
    _git(["config", "user.name", "Test"], cwd=repo_path)

    secret_file = repo_path / "config.py"
    secret_file.write_text(_PYTHON_FILE_CONTENT, encoding="utf-8")

    _git(["add", "config.py"], cwd=repo_path)
    _git(["commit", "-m", "add config with synthetic key"], cwd=repo_path)


# ---------------------------------------------------------------------------
# Installed config hides nothing
# ---------------------------------------------------------------------------


@skip_if_no_gitleaks
@pytest.mark.parametrize("folder", ["tests/fixtures", "docs/examples"])
def test_installed_config_reports_findings_in_any_folder(tmp_path: Path, folder: str) -> None:
    repo_path = tmp_path / "repo"
    repo_path.mkdir()
    _git(["init", str(repo_path)], cwd=tmp_path)
    _git(["config", "user.email", "test@example.com"], cwd=repo_path)
    _git(["config", "user.name", "Test"], cwd=repo_path)
    (repo_path / folder).mkdir(parents=True)
    (repo_path / folder / "a.py").write_text(_PYTHON_FILE_CONTENT, encoding="utf-8")
    assert write_gitleaks_config(repo_path).written
    _git(["add", folder, ".gitleaks.toml"], cwd=repo_path)
    _git(["commit", "-m", "add synthetic key"], cwd=repo_path)

    assert run_full_report(repo_path).exit_code == 1


# ---------------------------------------------------------------------------
# Round-trip test
# ---------------------------------------------------------------------------


@skip_if_no_gitleaks
def test_baseline_suppresses_finding_on_rescan(tmp_path: Path) -> None:
    """Baseline round-trip: build -> rescan -> finding suppressed.

    Validates that the Fingerprint value in .gitleaksignore is byte-identical
    to what gitleaks uses at scan time (format: commit:file:ruleId:startLine).
    """
    repo_path = tmp_path / "repo"
    repo_path.mkdir()
    _init_repo_with_secret(repo_path)

    # ---- Step 1: initial scan should find at least one finding ----
    initial = run_full_report(repo_path)
    assert initial.exit_code in (0, 1), (
        f"Unexpected gitleaks exit code on initial scan: {initial.exit_code}"
    )
    if initial.exit_code == 0:
        # gitleaks didn't detect it -- either the pattern changed or the key
        # is stoplisted.  Skip rather than fail.
        pytest.skip(
            f"Synthetic secret {_SYNTHETIC_SECRET!r} not detected by gitleaks "
            f"(may be stoplisted or the aws-access-token rule changed). "
            f"Choose a different synthetic value."
        )

    initial_fingerprints = [f.fingerprint for f in initial.findings if f.fingerprint]
    assert len(initial_fingerprints) >= 1, (
        f"Expected at least 1 fingerprint from initial scan; got: {initial.findings}"
    )

    # Verify composite fingerprint format: commit:file:ruleId:startLine
    fp_pattern = re.compile(r"^[0-9a-f]{40}:.+:.+:\d+$")
    for fp in initial_fingerprints:
        assert fp_pattern.match(fp), (
            f"Fingerprint {fp!r} does not match expected format commit:file:ruleId:line"
        )

    # ---- Step 2: build baseline -> .gitleaksignore written ----
    manager = BaselineManager()
    baseline_result = manager.build_baseline(repo_path)

    assert baseline_result.error is None, f"Baseline failed: {baseline_result.error}"
    assert baseline_result.count >= 1
    ignore_file = repo_path / ".gitleaksignore"
    assert ignore_file.exists()

    written_fps = set(ignore_file.read_text(encoding="utf-8").splitlines())
    for fp in initial_fingerprints:
        assert fp in written_fps, (
            f"Fingerprint {fp!r} from initial scan missing from .gitleaksignore. "
            f"Written fingerprints: {written_fps}"
        )

    # ---- Step 3: rescan with baseline -> finding suppressed ----
    rescan = run_full_report(repo_path, baseline_path=ignore_file)
    assert rescan.exit_code == 0, (
        f"Rescan with baseline should exit 0 (clean); got {rescan.exit_code}. "
        f"Findings still present: {rescan.findings}"
    )
