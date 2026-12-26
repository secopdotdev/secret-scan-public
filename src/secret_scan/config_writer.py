"""Config-template writer for secret-scan.

Writes the shipped org-standard ``.gitleaks.toml`` template and the
``.pre-commit-config.yaml`` hook entry into a target repository directory.

Both writes are guarded by only-if-absent checks (human-set files are never
overwritten without ``force=True``) and use an atomic temp-file + ``os.replace``
pattern so a crash or permission error never leaves a partial or corrupt file.

Public API
----------
write_gitleaks_config(target_dir: Path, force: bool = False) -> WriteResult
write_precommit_config(target_dir: Path) -> WriteResult
"""

from __future__ import annotations

import logging
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

# Path to the shipped template, co-located with this module.
_TEMPLATE_PATH: Path = Path(__file__).parent / "templates" / "gitleaks.toml"

# Target filenames written into the user's repository.
_CONFIG_FILENAME: str = ".gitleaks.toml"
_PRECOMMIT_FILENAME: str = ".pre-commit-config.yaml"

# Canonical gitleaks upstream hooks repo (used in generated .pre-commit-config.yaml).
# The hook id MUST be "gitleaks" so that SKIP=gitleaks works.
_GITLEAKS_HOOK_REPO: str = "https://github.com/gitleaks/gitleaks"
_GITLEAKS_HOOK_REV: str = "v8.30.1"
_GITLEAKS_HOOK_ID: str = "gitleaks"  # INVARIANT: must never change


# ---------------------------------------------------------------------------
# Public data model
# ---------------------------------------------------------------------------


@dataclass
class WriteResult:
    """Result of a :func:`write_gitleaks_config` call."""

    written: bool
    """True if the config file was created or overwritten."""

    skipped: bool
    """True if the file already existed and ``force=False`` (only-if-absent)."""

    path: Path
    """Absolute path to the target ``.gitleaks.toml``."""

    error: str | None
    """Populated with an error message on ``OSError``; ``None`` on success."""


# ---------------------------------------------------------------------------
# Public function
# ---------------------------------------------------------------------------


def write_gitleaks_config(
    target_dir: Path,
    force: bool = False,
) -> WriteResult:
    """Write the org-standard ``.gitleaks.toml`` template into *target_dir*.

    Only-if-absent guard
    ~~~~~~~~~~~~~~~~~~~~
    If ``.gitleaks.toml`` already exists in *target_dir* and ``force`` is
    ``False``, the function returns immediately without touching the file.
    The existing content is preserved byte-for-byte.

    Atomic write
    ~~~~~~~~~~~~
    When writing, the template is first written to a temporary file in
    *target_dir* (same filesystem as the target, guaranteeing that
    ``os.replace`` is atomic on POSIX and as atomic as Windows allows).
    The temp file is then renamed to ``.gitleaks.toml`` via ``os.replace``.
    On any ``OSError`` the temp file is cleaned up in a ``finally`` block
    and the target is left untouched.

    Args:
        target_dir: Directory into which ``.gitleaks.toml`` should be written.
        force: If ``True``, overwrite an existing ``.gitleaks.toml``.

    Returns:
        :class:`WriteResult` describing the outcome.
    """
    target: Path = (target_dir / _CONFIG_FILENAME).resolve()
    ts = datetime.now(UTC).isoformat()

    # ------------------------------------------------------------------
    # Only-if-absent guard
    # ------------------------------------------------------------------
    if target.exists() and not force:
        logger.debug("[%s] .gitleaks.toml already exists, skipping: %s", ts, target)
        return WriteResult(written=False, skipped=True, path=target, error=None)

    # ------------------------------------------------------------------
    # Read the shipped template
    # ------------------------------------------------------------------
    template_content: str = _TEMPLATE_PATH.read_text(encoding="utf-8")

    # ------------------------------------------------------------------
    # Atomic write: temp file in same directory → os.replace → target
    # ------------------------------------------------------------------
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=".gitleaks-tmp-",
            suffix=".toml",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(template_content)

        # Flush is done by context-manager exit; now atomically rename.
        os.replace(tmp_path, target)

        ts2 = datetime.now(UTC).isoformat()
        logger.info("[%s] Wrote .gitleaks.toml to: %s", ts2, target)
        return WriteResult(written=True, skipped=False, path=target, error=None)

    except OSError as exc:
        error_msg = f"Failed to write .gitleaks.toml to {target}: {exc}"
        ts_err = datetime.now(UTC).isoformat()
        logger.error("[%s] %s", ts_err, error_msg)
        return WriteResult(written=False, skipped=False, path=target, error=error_msg)

    finally:
        # Clean up the temp file if os.replace did not consume it.
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Pre-commit config writer
# ---------------------------------------------------------------------------


def _gitleaks_hook_entry(gitleaks_rev: str | None = None) -> dict[str, Any]:
    """Return the canonical gitleaks hook repo entry as a dict.

    Args:
        gitleaks_rev: Override the pinned gitleaks rev (e.g. ``"v8.29.0"``).
            Defaults to ``_GITLEAKS_HOOK_REV`` when ``None``.
    """
    rev = gitleaks_rev if gitleaks_rev is not None else os.environ.get(
        "GITLEAKS_HOOK_REV", _GITLEAKS_HOOK_REV
    )
    return {
        "repo": _GITLEAKS_HOOK_REPO,
        "rev": rev,
        "hooks": [{"id": _GITLEAKS_HOOK_ID}],
    }


def _has_gitleaks_hook(config: dict[str, Any]) -> bool:
    """Return True if *config* already contains a hook with id 'gitleaks'."""
    repos: list[Any] = config.get("repos", [])
    for repo in repos:
        for hook in repo.get("hooks", []):
            if hook.get("id") == _GITLEAKS_HOOK_ID:
                return True
    return False


def _write_content_atomic(target_dir: Path, filename: str, content: str) -> WriteResult:
    """Write *content* to *target_dir/filename* atomically (temp + os.replace).

    Returns a :class:`WriteResult` describing the outcome.
    Never leaves a partial file; cleans up the temp file in a finally block.
    """
    target: Path = (target_dir / filename).resolve()
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=f".{filename}-tmp-",
            suffix=".yaml",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)

        os.replace(tmp_path, target)

        ts = datetime.now(UTC).isoformat()
        logger.info("[%s] Wrote %s to: %s", ts, filename, target)
        return WriteResult(written=True, skipped=False, path=target, error=None)

    except OSError as exc:
        error_msg = f"Failed to write {filename} to {target}: {exc}"
        ts_err = datetime.now(UTC).isoformat()
        logger.error("[%s] %s", ts_err, error_msg)
        return WriteResult(written=False, skipped=False, path=target, error=error_msg)

    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def write_precommit_config(
    target_dir: Path,
    gitleaks_rev: str | None = None,
) -> WriteResult:
    """Write a ``.pre-commit-config.yaml`` with the gitleaks hook into *target_dir*.

    Behaviour
    ~~~~~~~~~
    - **Absent:** write the canonical config (one gitleaks hook entry).
    - **Present, no gitleaks hook:** append the gitleaks hook entry; existing
      repos and hooks are preserved byte-for-byte (merge-not-clobber).
    - **Present, gitleaks hook already exists:** return skipped without touching
      the file (no duplicate entries).

    The hook entry uses ``id: gitleaks`` (required for ``SKIP=gitleaks``; never
    ``id: secret-scan``).

    Atomic write
    ~~~~~~~~~~~~
    All mutations (absent write and merge-append) use a temp file + ``os.replace``
    so no partial file is ever visible.

    Args:
        target_dir: Directory into which ``.pre-commit-config.yaml`` is written.
        gitleaks_rev: Override the pinned gitleaks rev written into the hook entry
            (e.g. ``"v8.29.0"``).  When ``None``, the built-in default
            ``_GITLEAKS_HOOK_REV`` is used.  This has no effect when the hook
            entry already exists (only-if-absent / merge-not-clobber invariant).

    Returns:
        :class:`WriteResult` describing the outcome.
    """
    target: Path = (target_dir / _PRECOMMIT_FILENAME).resolve()
    ts = datetime.now(UTC).isoformat()

    if not target.exists():
        # --- Absent: write canonical config from scratch ---
        logger.debug("[%s] .pre-commit-config.yaml absent; writing fresh config", ts)
        config: dict[str, Any] = {"repos": [_gitleaks_hook_entry(gitleaks_rev)]}
        content = yaml.dump(config, default_flow_style=False, sort_keys=False)
        return _write_content_atomic(target_dir, _PRECOMMIT_FILENAME, content)

    # --- Present: load existing config ---
    raw = target.read_text(encoding="utf-8")
    try:
        existing: dict[str, Any] = yaml.safe_load(raw) or {}
    except yaml.YAMLError as exc:
        error_msg = f"Cannot parse existing {_PRECOMMIT_FILENAME}: {exc}"
        logger.error("[%s] %s", ts, error_msg)
        return WriteResult(written=False, skipped=False, path=target, error=error_msg)

    if _has_gitleaks_hook(existing):
        logger.debug("[%s] gitleaks hook already present; skipping: %s", ts, target)
        return WriteResult(written=False, skipped=True, path=target, error=None)

    # --- Present, no gitleaks hook: append ---
    repos: list[Any] = existing.get("repos", [])
    repos.append(_gitleaks_hook_entry(gitleaks_rev))
    existing["repos"] = repos

    content = yaml.dump(existing, default_flow_style=False, sort_keys=False)
    return _write_content_atomic(target_dir, _PRECOMMIT_FILENAME, content)
