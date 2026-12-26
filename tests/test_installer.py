"""Hermetic tests for src/secret_scan/installer.py.

Proves:
  - config is written before pre-commit install is invoked (ordering invariant)
  - pre-commit install is called with correct args and cwd
  - shutil.which("pre-commit") absence returns InstallResult.error without subprocess call
  - pre-commit failure propagates to InstallResult.success == False
  - install_global_template calls git config --global init.templateDir

All subprocess calls are mocked; no network; no real pre-commit invocation.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from pytest_mock import MockerFixture

from secret_scan.config_writer import WriteResult
from secret_scan.installer import Installer, InstallResult

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_proc(returncode: int = 0, stderr: str = "") -> MagicMock:
    """Return a mock subprocess.CompletedProcess-like object."""
    mock = MagicMock(spec=subprocess.CompletedProcess)
    mock.returncode = returncode
    mock.stderr = stderr
    mock.stdout = ""
    return mock


def _ok_write_result(target_dir: Path, filename: str) -> WriteResult:
    """Return a successful WriteResult for testing."""
    return WriteResult(
        written=True,
        skipped=False,
        path=(target_dir / filename).resolve(),
        error=None,
    )


# ---------------------------------------------------------------------------
# Ordering invariant: config must be written before pre-commit install
# ---------------------------------------------------------------------------


def test_install_writes_config_before_precommit(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """Config write must be called before subprocess.run(['pre-commit', 'install'])."""
    call_order: list[str] = []

    mocker.patch("shutil.which", return_value="/usr/local/bin/pre-commit")

    # Track order of config write vs subprocess.run
    def _mock_write_precommit(
        target_dir: Path, gitleaks_rev: str | None = None
    ) -> Any:
        call_order.append("write_precommit_config")
        return WriteResult(
            written=True, skipped=False,
            path=target_dir / ".pre-commit-config.yaml", error=None,
        )

    def _mock_write_gitleaks(target_dir: Path, force: bool = False) -> Any:
        call_order.append("write_gitleaks_config")
        return WriteResult(
            written=True, skipped=False,
            path=target_dir / ".gitleaks.toml", error=None,
        )

    def _mock_run(*args: Any, **kwargs: Any) -> MagicMock:
        call_order.append("subprocess.run")
        return _make_proc(returncode=0)

    mocker.patch("secret_scan.installer.write_precommit_config", side_effect=_mock_write_precommit)
    mocker.patch("secret_scan.installer.write_gitleaks_config", side_effect=_mock_write_gitleaks)
    mocker.patch("subprocess.run", side_effect=_mock_run)

    installer = Installer()
    installer.install_hook(tmp_path)

    # Config write must precede subprocess.run call
    assert "write_precommit_config" in call_order
    assert "subprocess.run" in call_order
    precommit_idx = call_order.index("write_precommit_config")
    run_idx = call_order.index("subprocess.run")
    assert precommit_idx < run_idx, (
        f"write_precommit_config ({precommit_idx}) must come before subprocess.run ({run_idx})"
    )


# ---------------------------------------------------------------------------
# pre-commit install invocation
# ---------------------------------------------------------------------------


def test_install_runs_precommit_install(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """subprocess.run must be called with ['pre-commit', 'install'] and cwd=repo_path."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/pre-commit")
    mocker.patch(
        "secret_scan.installer.write_precommit_config",
        return_value=_ok_write_result(tmp_path, ".pre-commit-config.yaml"),
    )
    mocker.patch(
        "secret_scan.installer.write_gitleaks_config",
        return_value=_ok_write_result(tmp_path, ".gitleaks.toml"),
    )
    mock_run = mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    installer = Installer()
    result = installer.install_hook(tmp_path)

    assert result.success is True
    assert result.error is None

    mock_run.assert_called_once()
    call_args = mock_run.call_args
    argv: list[str] = call_args[0][0]
    assert argv == ["pre-commit", "install"]
    assert call_args[1].get("cwd") == tmp_path


# ---------------------------------------------------------------------------
# pre-commit absent
# ---------------------------------------------------------------------------


def test_install_precommit_missing(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """When pre-commit not on PATH: success=False, error has guidance, no subprocess."""
    mocker.patch("shutil.which", return_value=None)
    mock_run = mocker.patch("subprocess.run")

    installer = Installer()
    result = installer.install_hook(tmp_path)

    assert result.success is False
    assert result.error is not None
    assert "pre-commit" in result.error.lower()
    mock_run.assert_not_called()


# ---------------------------------------------------------------------------
# pre-commit failure propagation
# ---------------------------------------------------------------------------


def test_install_propagates_precommit_failure(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """When pre-commit install returns non-zero: InstallResult.success=False."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/pre-commit")
    mocker.patch(
        "secret_scan.installer.write_precommit_config",
        return_value=_ok_write_result(tmp_path, ".pre-commit-config.yaml"),
    )
    mocker.patch(
        "secret_scan.installer.write_gitleaks_config",
        return_value=_ok_write_result(tmp_path, ".gitleaks.toml"),
    )
    mocker.patch(
        "subprocess.run",
        return_value=_make_proc(returncode=1, stderr="pre-commit error"),
    )

    installer = Installer()
    result = installer.install_hook(tmp_path)

    assert result.success is False
    assert result.error is not None


# ---------------------------------------------------------------------------
# Global template: git config --global init.templateDir
# ---------------------------------------------------------------------------


def test_install_global_template_sets_git_config(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """install_global_template sets init.templateDir AND populates the hooks dir.

    Setting init.templateDir without populating <dir>/hooks/ is a silent no-op,
    so the second step (pre-commit init-templatedir) is required for future
    clones to actually receive the gitleaks gate.
    """
    mock_run = mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    installer = Installer()
    result = installer.install_global_template(tmp_path)

    assert result.success is True
    assert result.error is None

    # Two subprocess calls: git config, then pre-commit init-templatedir.
    assert mock_run.call_count == 2
    git_argv: list[str] = mock_run.call_args_list[0][0][0]
    assert git_argv[0] == "git"
    assert "config" in git_argv
    assert "--global" in git_argv
    assert "init.templateDir" in git_argv
    assert str(tmp_path) in git_argv

    pc_argv: list[str] = mock_run.call_args_list[1][0][0]
    assert pc_argv[0] == "pre-commit"
    assert "init-templatedir" in pc_argv
    assert str(tmp_path) in pc_argv


def test_install_global_template_fails_if_hooks_not_populated(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """If 'pre-commit init-templatedir' fails, the whole op fails (not a silent no-op)."""

    def _run(argv: list[str], **_kwargs: object) -> object:
        # git config succeeds; pre-commit init-templatedir fails.
        if argv[0] == "pre-commit":
            return _make_proc(returncode=1)
        return _make_proc(returncode=0)

    mocker.patch("subprocess.run", side_effect=_run)

    installer = Installer()
    result = installer.install_global_template(tmp_path)

    assert result.success is False
    assert result.error is not None
    assert "init-templatedir" in result.error


# ---------------------------------------------------------------------------
# InstallResult fields
# ---------------------------------------------------------------------------


def test_install_result_has_success_field(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """InstallResult.success is True on successful install."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/pre-commit")
    mocker.patch(
        "secret_scan.installer.write_precommit_config",
        return_value=_ok_write_result(tmp_path, ".pre-commit-config.yaml"),
    )
    mocker.patch(
        "secret_scan.installer.write_gitleaks_config",
        return_value=_ok_write_result(tmp_path, ".gitleaks.toml"),
    )
    mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    installer = Installer()
    result = installer.install_hook(tmp_path)

    assert isinstance(result, InstallResult)
    assert result.success is True


# ---------------------------------------------------------------------------
# Version pinning: gitleaks_version forwarded to write_precommit_config
# ---------------------------------------------------------------------------


def test_install_hook_passes_version_to_precommit_config(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """gitleaks_version is forwarded as gitleaks_rev to write_precommit_config."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/pre-commit")
    mock_write_precommit = mocker.patch(
        "secret_scan.installer.write_precommit_config",
        return_value=_ok_write_result(tmp_path, ".pre-commit-config.yaml"),
    )
    mocker.patch(
        "secret_scan.installer.write_gitleaks_config",
        return_value=_ok_write_result(tmp_path, ".gitleaks.toml"),
    )
    mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    installer = Installer()
    result = installer.install_hook(tmp_path, gitleaks_version="v8.29.0")

    assert result.success is True
    mock_write_precommit.assert_called_once_with(tmp_path, gitleaks_rev="v8.29.0")


def test_install_hook_passes_none_when_version_omitted(
    mocker: MockerFixture, tmp_path: Path
) -> None:
    """When gitleaks_version is not supplied, gitleaks_rev=None is forwarded
    so write_precommit_config uses its built-in default rev."""
    mocker.patch("shutil.which", return_value="/usr/local/bin/pre-commit")
    mock_write_precommit = mocker.patch(
        "secret_scan.installer.write_precommit_config",
        return_value=_ok_write_result(tmp_path, ".pre-commit-config.yaml"),
    )
    mocker.patch(
        "secret_scan.installer.write_gitleaks_config",
        return_value=_ok_write_result(tmp_path, ".gitleaks.toml"),
    )
    mocker.patch("subprocess.run", return_value=_make_proc(returncode=0))

    installer = Installer()
    result = installer.install_hook(tmp_path)

    assert result.success is True
    mock_write_precommit.assert_called_once_with(tmp_path, gitleaks_rev=None)
