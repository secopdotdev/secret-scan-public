"""A repository git cannot read must be an error, never a clean audit.

gitleaks exits 0 when its own ``git log`` fails, so it is faked here as always
clean. git is real.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pytest_mock import MockerFixture
from typer.testing import CliRunner

from secret_scan.baseline import BaselineManager
from secret_scan.cli import app
from secret_scan.gitleaks_runner import run_full_report

_REAL_RUN: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run


@pytest.fixture
def clean_gitleaks(mocker: MockerFixture) -> None:
    """Fake gitleaks as exit 0 with no report; pass every other command through."""

    def _run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[0] == "gitleaks":
            Path(kwargs["env"]["GIT_TRACE2_EVENT"]).write_text(
                '{"event": "cmd_name", "sid": "a", "name": "log"}\n'
                '{"event": "exit", "sid": "a", "code": 0}\n',
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(argv, 0, stdout="8.30.1", stderr="")
        return _REAL_RUN(argv, **kwargs)

    mocker.patch("subprocess.run", side_effect=_run)
    mocker.patch("secret_scan.cli.check_gitleaks_presence")


def _git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    _REAL_RUN(["git", "-C", str(repo), *identity, *args], check=True, capture_output=True)


@pytest.mark.usefixtures("clean_gitleaks")
def test_not_a_repository_is_an_error(tmp_path: Path) -> None:
    result = run_full_report(tmp_path)

    assert result.exit_code == 2
    assert result.error is not None


@pytest.mark.usefixtures("clean_gitleaks")
def test_refused_owner_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", "first")
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "no-global-config"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    assert run_full_report(tmp_path).exit_code == 2


@pytest.mark.usefixtures("clean_gitleaks")
def test_readable_repository_is_scanned(tmp_path: Path) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", "first")

    result = run_full_report(tmp_path)

    assert result.exit_code == 0
    assert result.error is None


@pytest.mark.usefixtures("clean_gitleaks")
def test_audit_does_not_report_clean(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["audit", str(tmp_path)])

    assert result.exit_code == 2
    assert "Audit clean" not in result.output


@pytest.mark.usefixtures("clean_gitleaks")
def test_baseline_does_not_report_done(tmp_path: Path) -> None:
    result = BaselineManager().build_baseline(tmp_path)

    assert result.error is not None
    assert not (tmp_path / ".gitleaksignore").exists()
