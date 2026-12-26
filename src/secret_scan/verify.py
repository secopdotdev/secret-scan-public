"""CI-only TruffleHog verify command for secret-scan.

Invokes TruffleHog ``--only-verified`` if the binary is on PATH.
Silently skips if TruffleHog is absent (it is an OPTIONAL CI-only dependency).

AGPL boundary:
  - This module MUST NEVER import, bundle, or distribute TruffleHog.
  - TruffleHog is invoked ONLY via subprocess if already on PATH.
  - It is NOT listed in pyproject.toml dependencies.
  - Only subprocess invocation is used; no Python import of trufflehog ever.

Public API
----------
VerifyRunner.run_verify(target_path: Path) -> VerifyResult
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT: int = 300  # TruffleHog can be slow on large repos
_FINDINGS_EXIT_CODE: int = 183  # what `trufflehog --fail` exits with on findings


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class VerifyResult:
    """Result of a :meth:`VerifyRunner.run_verify` call."""

    skipped: bool
    """True if TruffleHog is not on PATH and the command was silently skipped."""

    exit_code: int
    """0 = no live creds; 1 = live creds found; 2 = TruffleHog failed; -1 if skipped."""

    error: str | None
    """Error message if an unexpected failure occurred; None otherwise."""


# ---------------------------------------------------------------------------
# Verify runner
# ---------------------------------------------------------------------------


class VerifyRunner:
    """Invokes TruffleHog --only-verified if available; skips silently otherwise.

    AGPL note: TruffleHog is never imported. Only subprocess invocation if on PATH.
    """

    def run_verify(
        self,
        target_path: Path,
        timeout: int = _DEFAULT_TIMEOUT,
    ) -> VerifyResult:
        """Run ``trufflehog git --only-verified file://<target_path>`` if it is on PATH.

        Silently returns ``VerifyResult(skipped=True)`` if the binary is absent.
        The caller must not rely on TruffleHog being present; it is optional.

        Args:
            target_path: Path to the repository to scan.
            timeout: Subprocess timeout in seconds (default: 300).

        Returns:
            :class:`VerifyResult` describing the outcome.
        """
        ts = datetime.now(UTC).isoformat()

        trufflehog_path = shutil.which("trufflehog")
        if trufflehog_path is None:
            logger.info(
                "[%s] trufflehog not on PATH; skipping verify (optional CI step)", ts
            )
            return VerifyResult(skipped=True, exit_code=-1, error=None)

        logger.info(
            "[%s] Running trufflehog --only-verified on: %s", ts, target_path
        )

        argv: list[str] = [
            trufflehog_path,
            "git",
            "--only-verified",
            # Without --fail, findings exit 0 and would read as clean.
            "--fail",
            "--fail-on-scan-errors",
            "file://" + quote(target_path.resolve().as_posix(), safe="/:"),
        ]

        logger.debug("[%s] trufflehog argv: %s", datetime.now(UTC).isoformat(), argv)

        try:
            proc = subprocess.run(  # noqa: S603
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            error_msg = f"trufflehog timed out after {timeout}s: {exc}"
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return VerifyResult(skipped=False, exit_code=2, error=error_msg)

        except OSError as exc:
            error_msg = f"Failed to run trufflehog: {exc}"
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return VerifyResult(skipped=False, exit_code=2, error=error_msg)

        ts2 = datetime.now(UTC).isoformat()
        logger.info("[%s] trufflehog exited with code: %d", ts2, proc.returncode)
        if proc.returncode == 0:
            return VerifyResult(skipped=False, exit_code=0, error=None)
        if proc.returncode == _FINDINGS_EXIT_CODE:
            return VerifyResult(skipped=False, exit_code=1, error=None)
        error_msg = (
            f"trufflehog failed with exit code {proc.returncode} "
            f"(output omitted -- may contain a secret)"
        )
        return VerifyResult(skipped=False, exit_code=2, error=error_msg)
