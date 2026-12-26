"""Hermetic tests for src/secret_scan/config_writer.py.

Proves:
  - only-if-absent invariant (human-set content is never overwritten)
  - atomic-write contract (temp + os.replace; no partial or leaked temp files)

All tests use ``tmp_path`` (pytest built-in); no subprocess calls; no network.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any, cast

import pytest

from secret_scan.config_writer import WriteResult, write_gitleaks_config

# ---------------------------------------------------------------------------
# Only-if-absent tests
# ---------------------------------------------------------------------------


def test_write_absent(tmp_path: Path) -> None:
    """absent target → file is created, content is valid TOML."""
    result: WriteResult = write_gitleaks_config(tmp_path)

    assert result.written is True
    assert result.skipped is False
    assert result.error is None

    target = tmp_path / ".gitleaks.toml"
    assert target.exists()
    content = target.read_text(encoding="utf-8")
    assert content  # non-empty

    # Template must be parseable TOML.
    parsed = tomllib.loads(content)
    assert isinstance(parsed, dict)


def test_write_present_no_force(tmp_path: Path) -> None:
    """pre-existing file is NOT overwritten when force=False."""
    sentinel = b"# HUMAN SENTINEL\n"
    target = tmp_path / ".gitleaks.toml"
    target.write_bytes(sentinel)

    result: WriteResult = write_gitleaks_config(tmp_path, force=False)

    assert result.skipped is True
    assert result.written is False
    assert result.error is None

    # Byte-for-byte identity check — human content must be intact.
    assert target.read_bytes() == sentinel


def test_write_present_force(tmp_path: Path) -> None:
    """force=True overwrites the existing file with the template."""
    sentinel = b"# HUMAN SENTINEL\n"
    target = tmp_path / ".gitleaks.toml"
    target.write_bytes(sentinel)

    result: WriteResult = write_gitleaks_config(tmp_path, force=True)

    assert result.written is True
    assert result.error is None

    # Content must now be the template — not the sentinel.
    content = target.read_bytes()
    assert content != sentinel
    # Template must still be valid TOML.
    tomllib.loads(content.decode("utf-8"))


# ---------------------------------------------------------------------------
# Atomicity tests
# ---------------------------------------------------------------------------


def test_atomic_write_no_partial_on_permission_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """monkeypatched os.replace raises PermissionError.

    Asserts:
      - result.error is not None
      - result.written is False
      - .gitleaks.toml does NOT exist (no partial write)
      - No temp file leaked in tmp_path
    """
    def _raise_permission(*args: object) -> None:
        raise PermissionError("mocked permission denied")

    monkeypatch.setattr(os, "replace", _raise_permission)

    result: WriteResult = write_gitleaks_config(tmp_path)

    assert result.error is not None
    assert result.written is False

    target = tmp_path / ".gitleaks.toml"
    assert not target.exists(), "Target must not exist after a failed write"

    # No temp file must leak.
    remaining = list(tmp_path.iterdir())
    assert remaining == [], f"Unexpected files left in tmp_path: {remaining}"


def test_atomic_no_temp_leak_on_os_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """monkeypatched os.replace raises OSError('disk full').

    Asserts:
      - result.error is not None
      - target absent
      - No temp file leaked
    """

    def _raise_os_error(*args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _raise_os_error)

    result: WriteResult = write_gitleaks_config(tmp_path)

    assert result.error is not None
    assert result.written is False

    target = tmp_path / ".gitleaks.toml"
    assert not target.exists(), "Target must not exist after a failed write"

    remaining = list(tmp_path.iterdir())
    assert remaining == [], f"Unexpected files left in tmp_path: {remaining}"


# ---------------------------------------------------------------------------
# Template content shape
# ---------------------------------------------------------------------------


def test_template_contains_extend_use_default(tmp_path: Path) -> None:
    """shipped template has [extend] with useDefault = true."""
    write_gitleaks_config(tmp_path)
    content = (tmp_path / ".gitleaks.toml").read_text(encoding="utf-8")
    parsed = tomllib.loads(content)

    assert "extend" in parsed
    extend = cast(dict[str, Any], parsed["extend"])
    assert extend.get("useDefault") is True


def test_template_hides_no_paths(tmp_path: Path) -> None:
    """The shipped template must not suppress findings anywhere by default."""
    write_gitleaks_config(tmp_path)
    content = (tmp_path / ".gitleaks.toml").read_text(encoding="utf-8")
    parsed = tomllib.loads(content)

    assert "allowlist" not in parsed
    assert "allowlists" not in parsed


# ---------------------------------------------------------------------------
# WriteResult fields
# ---------------------------------------------------------------------------


def test_write_result_path_is_absolute(tmp_path: Path) -> None:
    """WriteResult.path must be an absolute path."""
    result: WriteResult = write_gitleaks_config(tmp_path)
    assert result.path.is_absolute()


def test_write_result_path_points_to_target(tmp_path: Path) -> None:
    """WriteResult.path must point to the .gitleaks.toml in target_dir."""
    result: WriteResult = write_gitleaks_config(tmp_path)
    assert result.path.name == ".gitleaks.toml"
    assert result.path.parent.resolve() == tmp_path.resolve()
