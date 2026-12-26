"""A git failure part-way through history must be an error, never a clean scan.

gitleaks exits 0 or 1 when its internal ``git log`` or ``git diff`` dies. git is
real throughout. The first group also runs the real gitleaks and skips without
it; the second fakes gitleaks, so it needs no binary.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pytest_mock import MockerFixture
from typer.testing import CliRunner

from secret_scan.baseline import BaselineManager
from secret_scan.cli import app
from secret_scan.gitleaks_runner import (
    Finding,
    ScanResult,
    run_full_report,
    run_staged_scan,
)

_REAL_RUN: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run

real_gitleaks = pytest.mark.skipif(
    shutil.which("gitleaks") is None, reason="gitleaks not on PATH"
)

# Synthetic, non-live; assembled so that no literal key sits in this file.
_FAKE_KEY = "AKIA" + "QRSTUVWXYZABCDEF"

_STDERR_MARKER = "stderr-text-that-must-not-be-echoed"
# The shape of gitleaks' coloured log lines.
_ERR_STDERR = f"\x1b[90m7:59PM\x1b[0m \x1b[31mERR\x1b[0m \x1b[1m[git] {_STDERR_MARKER}\x1b[0m\n"
# Log lines that leave the history fully scanned.
_HARMLESS_STDERR = (
    "\x1b[90m7:59PM\x1b[0m \x1b[33mWRN\x1b[0m \x1b[1mleaks found: 0\x1b[0m\n"
    "7:59PM ERR Could not load baseline. The format is not supported\n"
)


@pytest.fixture(autouse=True)
def isolated_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "gitconfig"
    config.write_text("[user]\n\tname = t\n\temail = t@example.com\n", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _git(repo: Path, *args: str) -> str:
    return _REAL_RUN(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _commit(repo: Path, name: str, content: str) -> None:
    (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", name)
    _git(repo, "commit", "-m", name)


def _drop_object(repo: Path, rev: str) -> None:
    sha = _git(repo, "rev-parse", rev)
    (repo / ".git" / "objects" / sha[:2] / sha[2:]).unlink()


def _make_repo(path: Path, *, newer_secret: bool = False) -> Path:
    path.mkdir()
    _git(path, "init")
    _commit(path, "old.txt", f'key = "{_FAKE_KEY}"\n')
    if newer_secret:
        _commit(path, "new.txt", f'key = "{_FAKE_KEY}"\n')
    _commit(path, "last.txt", "last\n")
    return path


def _broken_repo(path: Path, *, newer_secret: bool = False) -> Path:
    """A repository whose oldest blob is gone, so ``git log -p`` dies after some commits."""
    repo = _make_repo(path, newer_secret=newer_secret)
    _drop_object(repo, "HEAD:old.txt")
    return repo


def _assert_audit_and_baseline_fail(repo: Path) -> None:
    result = run_full_report(repo)
    assert result.exit_code == 2
    assert result.error is not None

    audit = CliRunner().invoke(app, ["audit", str(repo)])
    assert audit.exit_code == 2
    assert "Audit error" in audit.output
    assert "Audit clean" not in audit.output

    baseline = BaselineManager().build_baseline(repo)
    assert baseline.error is not None

    cli_baseline = CliRunner().invoke(app, ["baseline", str(repo)])
    assert cli_baseline.exit_code == 1
    assert "Done" not in cli_baseline.output
    assert not (repo / ".gitleaksignore").exists()


# ---------------------------------------------------------------------------
# Real gitleaks
# ---------------------------------------------------------------------------


@real_gitleaks
@pytest.mark.e2e
@pytest.mark.parametrize("newer_secret", [False, True])
def test_real_missing_old_blob_is_an_error(tmp_path: Path, newer_secret: bool) -> None:
    _assert_audit_and_baseline_fail(_broken_repo(tmp_path / "r", newer_secret=newer_secret))


@real_gitleaks
@pytest.mark.e2e
def test_real_staged_scan_with_missing_blob_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    (repo / "last.txt").write_text("changed\n", encoding="utf-8")
    _git(repo, "add", "last.txt")
    _drop_object(repo, "HEAD:last.txt")
    monkeypatch.chdir(repo)

    result = run_staged_scan()

    assert result.exit_code == 2
    assert result.error is not None


@real_gitleaks
@pytest.mark.e2e
def test_real_healthy_repository_still_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")

    result = run_full_report(repo)
    assert (result.exit_code, result.error, len(result.findings)) == (1, None, 1)

    monkeypatch.chdir(repo)
    staged = run_staged_scan()
    assert (staged.exit_code, staged.error) == (0, None)


# ---------------------------------------------------------------------------
# Faked gitleaks, real git
# ---------------------------------------------------------------------------


def _events(*events: tuple[str, str, str | int]) -> str:
    """Trace2 lines from (event, sid, value): the value is a name or an exit code."""
    return "".join(
        json.dumps({"event": e, "sid": sid, "name" if e == "cmd_name" else "code": value}) + "\n"
        for e, sid, value in events
    )


def _finished(name: str) -> str:
    return _events(("cmd_name", "a", name), ("exit", "a", 0))


def _write_trace(argv: list[str], env: dict[str, str] | None, trace: str | None) -> None:
    """Do what git does under gitleaks: record how its log or diff ended."""
    path = (env or {}).get("GIT_TRACE2_EVENT")
    if path:
        name = "diff" if "--staged" in argv else "log"
        Path(path).write_text(_finished(name) if trace is None else trace, encoding="utf-8")


def _fake_gitleaks(
    mocker: MockerFixture,
    returncode: int = 0,
    stderr: str = "",
    *,
    trace: str | None = None,
    findings: int | None = None,
) -> None:
    """``trace=None`` records a git that finished; ``findings`` defaults to the exit code."""
    count = returncode if findings is None else findings

    def _run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[0] != "gitleaks":
            return _REAL_RUN(argv, **kwargs)
        _write_trace(argv, kwargs.get("env"), trace)
        report = Path(argv[argv.index("--report-path") + 1])
        if "sarif" in argv:
            body: object = {"runs": [{"results": [{"ruleId": "r"}] * count}]}
        else:
            body = [{"RuleID": "r", "Fingerprint": f"f{i}"} for i in range(count)]
        report.write_text(json.dumps(body), encoding="utf-8")
        return subprocess.CompletedProcess(argv, returncode, stdout="", stderr=stderr)

    mocker.patch("subprocess.run", side_effect=_run)
    mocker.patch("secret_scan.cli.check_gitleaks_presence")


@pytest.mark.parametrize("returncode", [0, 1])
def test_git_traversal_failure_is_an_error(
    tmp_path: Path, mocker: MockerFixture, returncode: int
) -> None:
    """Even if gitleaks says nothing at all."""
    repo = _broken_repo(tmp_path / "r")
    _fake_gitleaks(mocker, returncode)

    _assert_audit_and_baseline_fail(repo)


@pytest.mark.parametrize("returncode", [0, 1])
def test_gitleaks_error_line_is_an_error_and_is_not_echoed(
    tmp_path: Path, mocker: MockerFixture, caplog: pytest.LogCaptureFixture, returncode: int
) -> None:
    """Even if git now reads the history without trouble."""
    repo = _make_repo(tmp_path / "r")
    _fake_gitleaks(mocker, returncode, _ERR_STDERR)

    _assert_audit_and_baseline_fail(repo)

    output = CliRunner().invoke(app, ["audit", str(repo)]).output
    staged = run_staged_scan()
    assert staged.exit_code == 2
    assert _STDERR_MARKER not in f"{output}{staged.error}{caplog.text}"


def test_staged_diff_failure_is_an_error(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """gitleaks is silent and exits 0 outside a repository."""
    _fake_gitleaks(mocker)
    monkeypatch.chdir(tmp_path)

    result = run_staged_scan()

    assert result.exit_code == 2
    assert result.error is not None


def test_git_traversal_timeout_is_an_error(tmp_path: Path, mocker: MockerFixture) -> None:
    repo = _make_repo(tmp_path / "r")

    def _run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[0] == "gitleaks":
            _write_trace(argv, kwargs.get("env"), None)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if "log" in argv:
            raise subprocess.TimeoutExpired(argv, 1)
        return _REAL_RUN(argv, **kwargs)

    mocker.patch("subprocess.run", side_effect=_run)

    result = run_full_report(repo)

    assert result.exit_code == 2
    assert result.error is not None
    assert "could not check" in result.error


def test_shallow_clone_is_an_error(tmp_path: Path, mocker: MockerFixture) -> None:
    source = _make_repo(tmp_path / "source")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "--depth", "1", source.as_uri(), str(clone))
    _fake_gitleaks(mocker)

    _assert_audit_and_baseline_fail(clone)


def test_healthy_repository_with_harmless_log_lines_is_clean(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    _fake_gitleaks(mocker, stderr=_HARMLESS_STDERR)
    monkeypatch.chdir(repo)

    assert run_full_report(repo).error is None
    assert run_staged_scan().error is None
    assert "Audit clean" in CliRunner().invoke(app, ["audit", str(repo)]).output


# ---------------------------------------------------------------------------
# No proof that gitleaks' own git process finished
# ---------------------------------------------------------------------------

_NO_PROOF = {
    "nothing recorded": "",
    "killed": _events(("cmd_name", "a", "log"), ("cmd_name", "a", "diff")),
    "failed": _events(
        ("cmd_name", "a", "log"), ("exit", "a", 128), ("cmd_name", "b", "diff"), ("exit", "b", 128)
    ),
    "another command": _finished("ls-remote"),
    "another process exited": _events(
        ("cmd_name", "a", "log"), ("cmd_name", "a", "diff"), ("exit", "b", 0)
    ),
    "one of two killed": _finished("log")
    + _finished("diff")
    + _events(("cmd_name", "c", "log"), ("cmd_name", "d", "diff")),
    "unreadable": _finished("log") + _finished("diff") + "{cut off",
    "not an event": _finished("log") + _finished("diff") + "[1]\n",
}


@pytest.mark.parametrize("trace", _NO_PROOF.values(), ids=_NO_PROOF.keys())
def test_no_proof_that_gitleaks_git_finished_is_an_error(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch, trace: str
) -> None:
    """Even though git reads the history without trouble when run again."""
    repo = _make_repo(tmp_path / "r")
    _fake_gitleaks(mocker, stderr=_STDERR_MARKER, trace=trace)

    _assert_audit_and_baseline_fail(repo)
    monkeypatch.chdir(repo)
    staged = run_staged_scan()

    assert staged.exit_code == 2
    assert staged.error is not None
    assert _STDERR_MARKER not in f"{staged.error}{run_full_report(repo).error}"


def test_trace_file_that_vanished_is_an_error(tmp_path: Path, mocker: MockerFixture) -> None:
    repo = _make_repo(tmp_path / "r")

    def _run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[0] == "gitleaks":
            Path(kwargs["env"]["GIT_TRACE2_EVENT"]).unlink()
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return _REAL_RUN(argv, **kwargs)

    mocker.patch("subprocess.run", side_effect=_run)

    result = run_full_report(repo)

    assert result.exit_code == 2
    assert result.error is not None


def _kill_gitleaks_git_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> Path:
    """Put a git on PATH that SIGKILLs itself the first time it is asked for *command*."""
    real = shutil.which("git")
    assert real is not None
    shim = tmp_path / "bin"
    shim.mkdir()
    killed = tmp_path / "killed"
    (shim / "git").write_text(
        f'#!/bin/sh\nif [ "$3" = {command} ] && [ ! -e "{killed}" ]; then\n'
        f'  : > "{killed}"; kill -9 $$\nfi\nexec "{real}" "$@"\n',
        encoding="utf-8",
    )
    (shim / "git").chmod(0o755)
    monkeypatch.setenv("PATH", str(shim), prepend=":")
    return killed


@real_gitleaks
@pytest.mark.e2e
def test_real_killed_history_git_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    killed = _kill_gitleaks_git_once(tmp_path, monkeypatch, "log")

    result = run_full_report(repo)

    assert killed.exists()
    assert result.exit_code == 2
    assert result.error is not None


@real_gitleaks
@pytest.mark.e2e
def test_real_killed_staged_git_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    (repo / "new.txt").write_text(f'key = "{_FAKE_KEY}"\n', encoding="utf-8")
    _git(repo, "add", "new.txt")
    monkeypatch.chdir(repo)
    killed = _kill_gitleaks_git_once(tmp_path, monkeypatch, "diff")

    result = run_staged_scan()

    assert killed.exists()
    assert result.exit_code == 2
    assert result.error is not None


# ---------------------------------------------------------------------------
# Colour settings
# ---------------------------------------------------------------------------


def _set_colour(
    repo: Path, monkeypatch: pytest.MonkeyPatch, where: str, key: str
) -> None:
    if where == "user":
        _git(repo, "config", "--global", key, "always")
    elif where == "repo":
        _git(repo, "config", key, "always")
    else:  # what 'git -c key=always' hands down to a hook
        monkeypatch.setenv("GIT_CONFIG_PARAMETERS", f"'{key}'='always' 'core.abbrev'='11'")


_COLOUR = pytest.mark.parametrize(
    ("where", "key"),
    [("user", "color.ui"), ("repo", "color.ui"), ("user", "color.diff"), ("dash-c", "color.ui")],
)


@real_gitleaks
@pytest.mark.e2e
@_COLOUR
def test_real_colour_setting_does_not_hide_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, key: str
) -> None:
    repo = _make_repo(tmp_path / "r")
    (repo / "new.txt").write_text(f'key = "{_FAKE_KEY}"\n', encoding="utf-8")
    _git(repo, "add", "new.txt")
    _set_colour(repo, monkeypatch, where, key)
    monkeypatch.chdir(repo)

    history = run_full_report(repo)
    staged = run_staged_scan()

    assert (history.exit_code, history.error, len(history.findings)) == (1, None, 1)
    assert (staged.exit_code, staged.error, len(staged.findings)) == (1, None, 1)


@_COLOUR
def test_gitleaks_is_run_with_colour_off(
    tmp_path: Path,
    mocker: MockerFixture,
    monkeypatch: pytest.MonkeyPatch,
    where: str,
    key: str,
) -> None:
    repo = _make_repo(tmp_path / "r")
    _set_colour(repo, monkeypatch, where, key)
    monkeypatch.chdir(repo)
    seen: list[str] = []

    def _run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[0] != "gitleaks":
            return _REAL_RUN(argv, **kwargs)
        asked = _REAL_RUN(
            ["git", "-C", str(repo), "config", "--get", key],
            capture_output=True,
            text=True,
            env=kwargs.get("env"),
            check=False,
        )
        seen.append(asked.stdout.strip())
        if where == "dash-c":  # the rest of what was inherited is still there
            kept = _REAL_RUN(
                ["git", "-C", str(repo), "config", "--get", "core.abbrev"],
                capture_output=True,
                text=True,
                env=kwargs.get("env"),
                check=False,
            )
            assert kept.stdout.strip() == "11"
        return subprocess.CompletedProcess(argv, 2, stdout="", stderr="")

    mocker.patch("subprocess.run", side_effect=_run)

    run_full_report(repo)
    run_staged_scan()

    assert seen == ["false", "false"]


# ---------------------------------------------------------------------------
# gitleaks' own fatal errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("returncode", [0, 1])
def test_fatal_log_line_is_an_error_and_is_not_echoed(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    repo = _make_repo(tmp_path / "r")
    fatal = f"\x1b[90m7:59PM\x1b[0m \x1b[31mFTL\x1b[0m \x1b[1m{_STDERR_MARKER}\x1b[0m\n"
    _fake_gitleaks(mocker, returncode, fatal)

    _assert_audit_and_baseline_fail(repo)
    monkeypatch.chdir(repo)
    staged = run_staged_scan()

    assert staged.exit_code == 2
    assert _STDERR_MARKER not in f"{staged.error}{run_full_report(repo).error}"


def test_exit_1_without_findings_is_an_error(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    _fake_gitleaks(mocker, 1, findings=0)

    _assert_audit_and_baseline_fail(repo)
    monkeypatch.chdir(repo)

    assert run_staged_scan().exit_code == 2


@real_gitleaks
@pytest.mark.e2e
@pytest.mark.parametrize("how", ["invalid file", "missing GITLEAKS_CONFIG"])
def test_real_unloadable_config_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    repo = _make_repo(tmp_path / "r")
    if how == "invalid file":
        (repo / ".gitleaks.toml").write_text("not toml [[[\n", encoding="utf-8")
    else:
        monkeypatch.setenv("GITLEAKS_CONFIG", str(tmp_path / "no-such.toml"))

    _assert_audit_and_baseline_fail(repo)


# ---------------------------------------------------------------------------
# Odd bytes, odd paths, other branches
# ---------------------------------------------------------------------------


@real_gitleaks
@pytest.mark.e2e
def test_real_finding_that_is_not_utf8_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    (repo / "latin1.txt").write_bytes(b'caf\xe9 key = "' + _FAKE_KEY.encode() + b'"\n')
    _git(repo, "add", "latin1.txt")
    monkeypatch.chdir(repo)
    staged = run_staged_scan()
    _git(repo, "commit", "-m", "latin1")
    history = run_full_report(repo)

    assert (staged.exit_code, staged.error, len(staged.findings)) == (1, None, 1)
    assert (history.exit_code, history.error, len(history.findings)) == (1, None, 2)


def test_damage_only_on_another_branch_is_an_error(
    tmp_path: Path, mocker: MockerFixture
) -> None:
    """The second read of history covers every ref, as gitleaks does (``--all``)."""
    repo = _make_repo(tmp_path / "r")
    _git(repo, "checkout", "-b", "side")
    _commit(repo, "side.txt", "side\n")
    _commit(repo, "side.txt", "side again\n")
    _drop_object(repo, "HEAD~1:side.txt")
    _git(repo, "checkout", "-")
    _fake_gitleaks(mocker)

    _assert_audit_and_baseline_fail(repo)


def _cli(mocker: MockerFixture, command: str, directory: Path) -> Any:
    mocker.patch("secret_scan.cli.check_gitleaks_presence")
    return CliRunner().invoke(app, [command, str(directory)])


def test_audit_error_naming_a_bracketed_path_exits_2(
    tmp_path: Path, mocker: MockerFixture
) -> None:
    mocker.patch(
        "secret_scan.cli.run_full_scan",
        return_value=ScanResult(exit_code=2, error="cannot read /a/[/x]/r"),
    )

    result = _cli(mocker, "audit", tmp_path)

    assert result.exit_code == 2
    assert "[/x]" in result.output


def test_finding_in_a_bracketed_path_is_listed(tmp_path: Path, mocker: MockerFixture) -> None:
    finding = Finding(rule_id="r", file_path="d[/x].txt", start_line=1, message="")
    mocker.patch(
        "secret_scan.cli.run_full_scan",
        return_value=ScanResult(exit_code=1, findings=[finding]),
    )

    result = _cli(mocker, "audit", tmp_path)

    assert result.exit_code == 1
    assert "d[/x].txt" in result.output


def test_baseline_in_a_bracketed_path_reports_both_outcomes(
    tmp_path: Path, mocker: MockerFixture
) -> None:
    outcome = mocker.patch("secret_scan.cli.BaselineManager.build_baseline")
    outcome.return_value = mocker.Mock(error="cannot read /a/[/x]/r")
    failed = _cli(mocker, "baseline", tmp_path)
    outcome.return_value = mocker.Mock(error=None, count=0, output_path=Path("/a/[/x]/r"))
    done = _cli(mocker, "baseline", tmp_path)

    assert failed.exit_code == 1
    assert "[/x]" in failed.output
    assert done.exit_code == 0
    assert "[/x]" in done.output


# ---------------------------------------------------------------------------
# git settings that hide committed content from gitleaks
# ---------------------------------------------------------------------------

_HIDING_SETTINGS = {
    "log.showRoot": "false",
    "diff.relative": "true",
    "core.bigFileThreshold": "1",
    "core.attributesFile": "",  # filled in with a file holding '* -diff'
}


def _hide(repo: Path, tmp_path: Path, key: str) -> None:
    value = _HIDING_SETTINGS[key]
    if key == "core.attributesFile":
        attributes = tmp_path / "attributes"
        attributes.write_text("* -diff\n", encoding="utf-8")
        value = attributes.as_posix()
    _git(repo, "config", key, value)


@real_gitleaks
@pytest.mark.e2e
@pytest.mark.parametrize("key", _HIDING_SETTINGS)
def test_real_setting_does_not_hide_a_committed_key(tmp_path: Path, key: str) -> None:
    """The key is in the root commit, outside the subfolder that diff.relative audits."""
    repo = _make_repo(tmp_path / "r")
    (repo / "sub").mkdir()
    _commit(repo, "sub/plain.txt", "plain\n")
    _hide(repo, tmp_path, key)

    result = run_full_report(repo / "sub" if key == "diff.relative" else repo)

    assert (result.exit_code, result.error, len(result.findings)) == (1, None, 1)


def test_hiding_settings_are_overridden_for_gitleaks(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    for key in _HIDING_SETTINGS:
        _hide(repo, tmp_path, key)
    monkeypatch.chdir(repo)
    seen: list[list[str]] = []

    def _run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if argv[0] != "gitleaks":
            return _REAL_RUN(argv, **kwargs)
        seen.append(
            [
                _REAL_RUN(
                    ["git", "-C", str(repo), "config", "--get", key],
                    capture_output=True,
                    text=True,
                    env=kwargs["env"],
                    check=False,
                ).stdout.strip()
                for key in _HIDING_SETTINGS
            ]
        )
        return subprocess.CompletedProcess(argv, 2, stdout="", stderr="")

    mocker.patch("subprocess.run", side_effect=_run)

    run_full_report(repo)
    run_staged_scan()

    assert seen == [["true", "false", "512m", os.devnull]] * 2


# ---------------------------------------------------------------------------
# GIT_DIR and GIT_WORK_TREE must not redirect a scan of a named repository
# ---------------------------------------------------------------------------


@real_gitleaks
@pytest.mark.e2e
def test_real_git_dir_does_not_redirect_an_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path / "r")
    other = tmp_path / "clean"
    other.mkdir()
    _git(other, "init")
    _commit(other, "plain.txt", "plain\n")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other))

    result = run_full_report(repo)

    assert (result.exit_code, result.error, len(result.findings)) == (1, None, 1)


@pytest.mark.parametrize("broken", ["shallow", "missing blob"])
def test_git_dir_does_not_redirect_the_checks(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    healthy = _make_repo(tmp_path / "healthy")
    if broken == "shallow":
        repo = tmp_path / "clone"
        _git(tmp_path, "clone", "--depth", "1", healthy.as_uri(), str(repo))
    else:
        repo = _broken_repo(tmp_path / "r")
    _fake_gitleaks(mocker)
    monkeypatch.setenv("GIT_DIR", str(healthy / ".git"))

    result = run_full_report(repo)

    assert result.exit_code == 2
    assert result.error is not None


def test_only_the_staged_scan_keeps_git_dir(
    tmp_path: Path, mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A commit hook's staged scan must read the repository and index git points it at."""
    repo = _make_repo(tmp_path / "r")
    monkeypatch.chdir(repo)
    hook_env = {
        "GIT_DIR": str(repo / ".git"),
        "GIT_WORK_TREE": str(repo),
        "GIT_INDEX_FILE": str(repo / ".git" / "index"),
    }
    for name, value in hook_env.items():
        monkeypatch.setenv(name, value)
    seen: list[set[str]] = []

    def _run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        env = kwargs.get("env")
        if argv[0] == "gitleaks" or "log" in argv or "diff" in argv or "rev-parse" in argv:
            seen.append(set(hook_env) & set(os.environ if env is None else env))
        if argv[0] != "gitleaks":
            return _REAL_RUN(argv, **kwargs)
        _write_trace(argv, env, None)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    mocker.patch("subprocess.run", side_effect=_run)

    assert run_full_report(repo).error is None
    full, seen[:] = list(seen), []
    assert run_staged_scan().error is None

    assert full == [{"GIT_INDEX_FILE"}] * 4  # two preflights, gitleaks, the re-run
    assert seen == [set(hook_env)] * 2


# ---------------------------------------------------------------------------
# A repository path holding a Unicode line separator
# ---------------------------------------------------------------------------

_SEPARATORS = ["\u0085", "\u2028"]


@real_gitleaks
@pytest.mark.e2e
@pytest.mark.parametrize("separator", _SEPARATORS, ids=["U+0085", "U+2028"])
def test_real_path_with_a_line_separator_scans(tmp_path: Path, separator: str) -> None:
    repo = _make_repo(tmp_path / f"a{separator}b")

    result = run_full_report(repo)

    assert (result.exit_code, result.error, len(result.findings)) == (1, None, 1)


@pytest.mark.parametrize("separator", _SEPARATORS, ids=["U+0085", "U+2028"])
def test_line_separator_inside_a_trace_event_is_not_a_line_break(
    tmp_path: Path, mocker: MockerFixture, separator: str
) -> None:
    """git writes these characters into its trace2 JSON unescaped."""
    start = json.dumps({"event": "start", "sid": "a", "argv": [separator]}, ensure_ascii=False)
    _fake_gitleaks(mocker, trace=f"{start}\n{_finished('log')}\n")

    assert run_full_report(_make_repo(tmp_path / "r")).error is None
