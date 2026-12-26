"""Installer for secret-scan.

Wires the gitleaks pre-commit hook into a target repository by:
  1. Writing the canonical .pre-commit-config.yaml (only-if-absent / merge).
  2. Writing the org-standard .gitleaks.toml (only-if-absent).
  3. Running 'pre-commit install' in the target repo.

Optionally sets 'git config --global init.templateDir' to cover all future
clones on the machine.

Public API
----------
Installer.install_hook(repo_path: Path) -> InstallResult
Installer.install_global_template(template_dir: Path) -> InstallResult
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from secret_scan.config_writer import write_gitleaks_config, write_precommit_config

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class InstallResult:
    """Result of an :class:`Installer` operation."""

    success: bool
    """True if the operation completed without errors."""

    error: str | None
    """Error message if success is False; None otherwise."""


# ---------------------------------------------------------------------------
# Installer
# ---------------------------------------------------------------------------


class Installer:
    """Wires the gitleaks pre-commit hook into a repository."""

    def install_hook(
        self,
        repo_path: Path,
        gitleaks_version: str | None = None,
        hook_rev: str | None = None,
    ) -> InstallResult:
        """Install the gitleaks pre-commit hook in *repo_path*.

        Steps:
          1. Verify 'pre-commit' is on PATH; fail with guidance if absent.
          2. Write .pre-commit-config.yaml (only-if-absent / merge).
          3. Write .gitleaks.toml (only-if-absent).
          4. Run 'pre-commit install' in repo_path.

        Args:
            repo_path: Filesystem path to the target git repository.
            gitleaks_version: Pin the gitleaks binary version (for install checks).
                When ``None``, the built-in default is used.
            hook_rev: Override the pre-commit hook ``rev`` written into
                ``.pre-commit-config.yaml`` (e.g. ``"v8.31.0"``).  Takes
                priority over *gitleaks_version* for the hook entry.  When
                ``None``, falls back to *gitleaks_version*, then the
                ``GITLEAKS_HOOK_REV`` env var, then the built-in default.

        Returns:
            :class:`InstallResult` describing the outcome.
        """
        ts = datetime.now(UTC).isoformat()
        logger.info("[%s] Installing gitleaks hook into: %s", ts, repo_path)

        # --- Step 1: verify pre-commit is present ---
        if shutil.which("pre-commit") is None:
            error_msg = (
                "pre-commit is not installed or not on PATH.\n"
                "Install it with: pip install pre-commit\n"
                "See: https://pre-commit.com/#installation"
            )
            logger.error("[%s] %s", ts, error_msg)
            return InstallResult(success=False, error=error_msg)

        # --- Step 2: write .pre-commit-config.yaml ---
        effective_rev = hook_rev if hook_rev is not None else gitleaks_version
        precommit_result = write_precommit_config(repo_path, gitleaks_rev=effective_rev)
        if precommit_result.error is not None:
            return InstallResult(success=False, error=precommit_result.error)

        # --- Step 3: write .gitleaks.toml ---
        gitleaks_result = write_gitleaks_config(repo_path)
        if gitleaks_result.error is not None:
            return InstallResult(success=False, error=gitleaks_result.error)

        # --- Step 4: run pre-commit install ---
        ts2 = datetime.now(UTC).isoformat()
        logger.debug("[%s] Running: pre-commit install in %s", ts2, repo_path)

        try:
            proc = subprocess.run(
                ["pre-commit", "install"],  # noqa: S607
                cwd=repo_path,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            error_msg = f"Failed to run 'pre-commit install': {exc}"
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return InstallResult(success=False, error=error_msg)

        if proc.returncode != 0:
            error_msg = (
                f"'pre-commit install' exited with code {proc.returncode}.\n"
                f"stderr: {proc.stderr.strip()!r}"
            )
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return InstallResult(success=False, error=error_msg)

        ts3 = datetime.now(UTC).isoformat()
        logger.info("[%s] gitleaks pre-commit hook installed in: %s", ts3, repo_path)
        return InstallResult(success=True, error=None)

    def install_global_template(self, template_dir: Path) -> InstallResult:
        """Set 'git config --global init.templateDir' to *template_dir*.

        This causes all future 'git init' and 'git clone' operations to
        copy the hooks from *template_dir* into new repositories automatically.

        Args:
            template_dir: Path to the git template directory.

        Returns:
            :class:`InstallResult` describing the outcome.
        """
        ts = datetime.now(UTC).isoformat()
        logger.info(
            "[%s] Setting git config --global init.templateDir = %s", ts, template_dir
        )

        try:
            proc = subprocess.run(  # noqa: S603
                ["git", "config", "--global", "init.templateDir", str(template_dir)],  # noqa: S607
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            error_msg = f"Failed to run 'git config --global init.templateDir': {exc}"
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return InstallResult(success=False, error=error_msg)

        if proc.returncode != 0:
            error_msg = (
                f"'git config --global init.templateDir' failed with code {proc.returncode}.\n"
                f"stderr: {proc.stderr.strip()!r}"
            )
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return InstallResult(success=False, error=error_msg)

        # Populate <template_dir>/hooks/ so future `git init`/`git clone` actually
        # RECEIVE the hook. Setting init.templateDir alone is a silent no-op unless
        # hooks/ contains hook scripts -- `pre-commit init-templatedir` writes the
        # multi-hook-type runner there (the official pre-commit mechanism).
        ts_pc = datetime.now(UTC).isoformat()
        logger.debug("[%s] Running: pre-commit init-templatedir %s", ts_pc, template_dir)
        try:
            pc_proc = subprocess.run(  # noqa: S603
                ["pre-commit", "init-templatedir", str(template_dir)],  # noqa: S607
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            error_msg = f"Failed to run 'pre-commit init-templatedir': {exc}"
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return InstallResult(success=False, error=error_msg)

        if pc_proc.returncode != 0:
            error_msg = (
                f"'pre-commit init-templatedir' exited with code {pc_proc.returncode} "
                f"-- template hooks/ not populated, future clones would NOT get the gate."
            )
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return InstallResult(success=False, error=error_msg)

        ts2 = datetime.now(UTC).isoformat()
        logger.info(
            "[%s] Global git template dir set + hooks populated at: %s", ts2, template_dir
        )
        return InstallResult(success=True, error=None)
