"""Hermetic tests for write_precommit_config() in src/secret_scan/config_writer.py.

Proves:
  - only-if-absent for new repos (file absent → canonical config written)
  - merge-not-clobber when file exists without gitleaks hook (append only)
  - skip when gitleaks hook already present (no duplicate)
  - hook id is ALWAYS 'gitleaks'
  - atomic write contract (temp + os.replace; no partial files)

All tests use tmp_path; no subprocess; no network.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

from secret_scan.config_writer import WriteResult, write_precommit_config

# ---------------------------------------------------------------------------
# Hook id invariant
# ---------------------------------------------------------------------------


def test_generated_hook_id_is_gitleaks(tmp_path: Path) -> None:
    """The hook entry id MUST be 'gitleaks', never 'secret-scan'.

    The SKIP=gitleaks escape hatch depends on this id value.
    A wrong id silently breaks the only documented bypass mechanism.
    """
    result: WriteResult = write_precommit_config(tmp_path)

    assert result.written is True

    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)

    repos = config.get("repos", [])
    hook_ids = [
        hook.get("id")
        for repo in repos
        for hook in repo.get("hooks", [])
    ]
    assert "gitleaks" in hook_ids, (
        f"Hook id 'gitleaks' not found in generated config. Found: {hook_ids}"
    )
    assert "secret-scan" not in hook_ids, (
        "Hook id must be 'gitleaks', not 'secret-scan'"
    )


# ---------------------------------------------------------------------------
# Only-if-absent tests
# ---------------------------------------------------------------------------


def test_write_precommit_absent(tmp_path: Path) -> None:
    """Absent .pre-commit-config.yaml → file created; WriteResult.written True."""
    result: WriteResult = write_precommit_config(tmp_path)

    assert result.written is True
    assert result.skipped is False
    assert result.error is None

    target = tmp_path / ".pre-commit-config.yaml"
    assert target.exists()

    content = target.read_text(encoding="utf-8")
    assert content.strip()


def test_write_precommit_creates_valid_yaml(tmp_path: Path) -> None:
    """Written config must be parseable YAML with a 'repos' key."""
    write_precommit_config(tmp_path)

    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)

    assert isinstance(config, dict)
    assert "repos" in config
    repos_list = cast(list[Any], config["repos"])
    assert isinstance(repos_list, list)
    assert len(repos_list) >= 1


def test_write_precommit_contains_gitleaks_repo(tmp_path: Path) -> None:
    """Created config must reference the gitleaks upstream hooks repo."""
    write_precommit_config(tmp_path)

    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)

    repos: list[Any] = config.get("repos", [])
    repo_urls: list[str] = [str(r.get("repo", "")) for r in repos]
    assert any("gitleaks" in url for url in repo_urls), (
        f"No gitleaks repo URL found. repos: {repo_urls}"
    )


# ---------------------------------------------------------------------------
# Merge tests (file exists, no gitleaks hook)
# ---------------------------------------------------------------------------


def test_write_precommit_present_no_gitleaks_hook(tmp_path: Path) -> None:
    """Existing .pre-commit-config.yaml without gitleaks → hook appended; existing preserved."""
    existing_content = (
        "repos:\n"
        "  - repo: https://github.com/pre-commit/pre-commit-hooks\n"
        "    rev: v4.6.0\n"
        "    hooks:\n"
        "      - id: trailing-whitespace\n"
        "      - id: end-of-file-fixer\n"
    )
    target = tmp_path / ".pre-commit-config.yaml"
    target.write_text(existing_content, encoding="utf-8")

    result: WriteResult = write_precommit_config(tmp_path)

    assert result.written is True
    assert result.skipped is False
    assert result.error is None

    content = target.read_text(encoding="utf-8")
    config = yaml.safe_load(content)

    # Original hook must still be present
    repos = config.get("repos", [])
    all_hook_ids = [
        hook.get("id")
        for repo in repos
        for hook in repo.get("hooks", [])
    ]
    assert "trailing-whitespace" in all_hook_ids, "Existing hooks must be preserved"
    assert "gitleaks" in all_hook_ids, "gitleaks hook must have been appended"


# ---------------------------------------------------------------------------
# Skip tests (gitleaks hook already present)
# ---------------------------------------------------------------------------


def test_write_precommit_present_with_gitleaks_hook_skipped(tmp_path: Path) -> None:
    """Existing .pre-commit-config.yaml with gitleaks hook → no duplicate; skipped."""
    existing_content = (
        "repos:\n"
        "  - repo: https://github.com/gitleaks/gitleaks\n"
        "    rev: v8.30.1\n"
        "    hooks:\n"
        "      - id: gitleaks\n"
    )
    target = tmp_path / ".pre-commit-config.yaml"
    target.write_text(existing_content, encoding="utf-8")

    result: WriteResult = write_precommit_config(tmp_path)

    assert result.skipped is True
    assert result.written is False
    assert result.error is None

    # Content must be unchanged (no duplicate appended)
    content = target.read_text(encoding="utf-8")
    config = yaml.safe_load(content)
    repos = config.get("repos", [])
    gitleaks_hook_count = sum(
        1
        for repo in repos
        for hook in repo.get("hooks", [])
        if hook.get("id") == "gitleaks"
    )
    assert gitleaks_hook_count == 1, (
        f"Expected exactly 1 gitleaks hook, found {gitleaks_hook_count}"
    )


# ---------------------------------------------------------------------------
# Atomicity test
# ---------------------------------------------------------------------------


def test_atomic_write_precommit_no_partial_on_os_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """os.replace raises OSError → target absent; no temp file leaked."""

    def _raise_os_error(*args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _raise_os_error)

    result: WriteResult = write_precommit_config(tmp_path)

    assert result.error is not None
    assert result.written is False

    target = tmp_path / ".pre-commit-config.yaml"
    assert not target.exists(), "Target must not exist after a failed write"

    remaining = list(tmp_path.iterdir())
    assert remaining == [], f"Unexpected files left in tmp_path: {remaining}"


# ---------------------------------------------------------------------------
# WriteResult fields
# ---------------------------------------------------------------------------


def test_write_precommit_result_path_is_absolute(tmp_path: Path) -> None:
    """WriteResult.path must be an absolute path to .pre-commit-config.yaml."""
    result: WriteResult = write_precommit_config(tmp_path)
    assert result.path.is_absolute()
    assert result.path.name == ".pre-commit-config.yaml"


# ---------------------------------------------------------------------------
# Version pinning (gitleaks_rev parameter)
# ---------------------------------------------------------------------------


def test_write_precommit_uses_provided_rev(tmp_path: Path) -> None:
    """gitleaks_rev overrides the built-in default in the written config."""
    result: WriteResult = write_precommit_config(tmp_path, gitleaks_rev="v8.29.0")

    assert result.written is True
    assert result.error is None

    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)
    repos: list[Any] = config.get("repos", [])
    revs = [str(r.get("rev", "")) for r in repos if "gitleaks" in str(r.get("repo", ""))]
    assert revs == ["v8.29.0"], f"Expected rev v8.29.0, got: {revs}"


def test_write_precommit_default_rev_used_when_version_omitted(tmp_path: Path) -> None:
    """When gitleaks_rev is None, the built-in default rev is used.

    The expected value is the module's _GITLEAKS_HOOK_REV constant (v8.30.1).
    Update this assertion if that constant is bumped.
    """
    _EXPECTED_DEFAULT_REV = "v8.30.1"

    write_precommit_config(tmp_path)

    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)
    repos: list[Any] = config.get("repos", [])
    revs = [str(r.get("rev", "")) for r in repos if "gitleaks" in str(r.get("repo", ""))]
    assert revs == [_EXPECTED_DEFAULT_REV], (
        f"Expected default rev {_EXPECTED_DEFAULT_REV}, got: {revs}"
    )


def test_write_precommit_env_var_overrides_default_rev(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GITLEAKS_HOOK_REV env var overrides the built-in default rev."""
    monkeypatch.setenv("GITLEAKS_HOOK_REV", "v8.31.0")

    write_precommit_config(tmp_path)

    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)
    repos: list[Any] = config.get("repos", [])
    revs = [str(r.get("rev", "")) for r in repos if "gitleaks" in str(r.get("repo", ""))]
    assert revs == ["v8.31.0"], f"Expected env-var rev v8.31.0, got: {revs}"


def test_write_precommit_explicit_rev_beats_env_var(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Explicit gitleaks_rev arg takes priority over GITLEAKS_HOOK_REV env var."""
    monkeypatch.setenv("GITLEAKS_HOOK_REV", "v8.31.0")

    write_precommit_config(tmp_path, gitleaks_rev="v8.29.0")

    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)
    repos: list[Any] = config.get("repos", [])
    revs = [str(r.get("rev", "")) for r in repos if "gitleaks" in str(r.get("repo", ""))]
    assert revs == ["v8.29.0"], f"Expected explicit rev v8.29.0, got: {revs}"


def test_write_precommit_version_used_in_merge_append(tmp_path: Path) -> None:
    """When appending to an existing config, the provided rev is used."""
    existing = (
        "repos:\n"
        "  - repo: https://github.com/pre-commit/pre-commit-hooks\n"
        "    rev: v4.6.0\n"
        "    hooks:\n"
        "      - id: trailing-whitespace\n"
    )
    (tmp_path / ".pre-commit-config.yaml").write_text(existing, encoding="utf-8")

    result = write_precommit_config(tmp_path, gitleaks_rev="v8.28.0")

    assert result.written is True
    content = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(content)
    repos: list[Any] = config.get("repos", [])
    revs = [str(r.get("rev", "")) for r in repos if "gitleaks" in str(r.get("repo", ""))]
    assert revs == ["v8.28.0"], f"Expected appended rev v8.28.0, got: {revs}"
