"""Baseline manager for secret-scan.

Runs a full-history gitleaks scan on a repository and writes the resulting
fingerprints to ``.gitleaksignore``.  This enables brownfield onboarding:
pre-existing findings in the history are suppressed at the baseline cut point,
allowing the pre-commit hook to focus on new secrets only.

Operations are idempotent (re-running never duplicates entries) and atomic
(temp + os.replace so a crash never leaves a partial file).

Public API
----------
BaselineManager.build_baseline(repo_path: Path, output_path: Path | None) -> BaselineResult
"""

from __future__ import annotations

import logging
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from secret_scan.gitleaks_runner import run_full_report

logger = logging.getLogger(__name__)

_DEFAULT_IGNORE_FILENAME: str = ".gitleaksignore"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class BaselineResult:
    """Result of a :meth:`BaselineManager.build_baseline` call."""

    count: int
    """Number of unique fingerprints written to .gitleaksignore."""

    output_path: Path
    """Path to the written .gitleaksignore file."""

    error: str | None
    """Populated with an error message on failure; None on success."""


# ---------------------------------------------------------------------------
# Baseline manager
# ---------------------------------------------------------------------------


class BaselineManager:
    """Builds a .gitleaksignore from a full-history gitleaks scan."""

    def build_baseline(
        self,
        repo_path: Path,
        output_path: Path | None = None,
        config_path: Path | None = None,
    ) -> BaselineResult:
        """Run a full-history gitleaks scan and write fingerprints to .gitleaksignore.

        Behaviour
        ~~~~~~~~~
        - Runs gitleaks full-history scan via :func:`run_full_report`.
        - Extracts ``Finding.fingerprint`` from each result.
        - Reads any existing ``.gitleaksignore``; merges new fingerprints
          (union, sorted, deduplicated).
        - Writes the result atomically (temp + os.replace).
        - Idempotent: re-running with the same findings leaves the file unchanged.

        Args:
            repo_path: Filesystem path to the target git repository.
            output_path: Path to write ``.gitleaksignore``. Defaults to
                ``repo_path / ".gitleaksignore"``.
            config_path: Optional path to a ``.gitleaks.toml`` config file.

        Returns:
            :class:`BaselineResult` describing the outcome.
        """
        if output_path is None:
            output_path = repo_path / _DEFAULT_IGNORE_FILENAME

        ts = datetime.now(UTC).isoformat()
        logger.info("[%s] Building baseline for: %s", ts, repo_path)

        # --- Run full-history scan ---
        scan_result = run_full_report(repo_path, config_path=config_path)
        if scan_result.error is not None:
            return BaselineResult(count=0, output_path=output_path, error=scan_result.error)

        # --- Extract fingerprints from findings ---
        new_fingerprints: set[str] = set()
        for finding in scan_result.findings:
            if finding.fingerprint is not None:
                new_fingerprints.add(finding.fingerprint)

        # --- Read existing .gitleaksignore (if present) ---
        existing_fingerprints: set[str] = set()
        if output_path.exists():
            raw = output_path.read_text(encoding="utf-8")
            for line in raw.splitlines():
                stripped = line.strip()
                if stripped:
                    existing_fingerprints.add(stripped)

        # --- Merge: union, sorted, deduplicated ---
        merged = sorted(new_fingerprints | existing_fingerprints)
        count = len(merged)

        # --- Atomic write ---
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=output_path.parent,
                prefix=".gitleaksignore-tmp-",
                suffix=".txt",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                for fp in merged:
                    tmp_file.write(fp + "\n")

            os.replace(tmp_path, output_path)

            ts2 = datetime.now(UTC).isoformat()
            logger.info("[%s] Wrote %d fingerprints to: %s", ts2, count, output_path)
            return BaselineResult(count=count, output_path=output_path, error=None)

        except OSError as exc:
            error_msg = f"Failed to write {output_path}: {exc}"
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return BaselineResult(count=0, output_path=output_path, error=error_msg)

        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
