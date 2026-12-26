"""gitleaks subprocess wrapper for staged-commit secret gating.

Implements the canonical staged-scan command:
    gitleaks git --pre-commit --redact --staged --verbose

Exit-code contract:
    0  -> clean, no findings
    1  -> one or more findings (commit should be blocked)
    other -> gitleaks internal error (fail-closed, treated as error)

SARIF output is written to a named temp file (--report-format sarif
--report-path <tmp>), read back, then deleted atomically in a finally
block.  Do NOT rely on stdout streaming (--report-path - is still unconfirmed).
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

logger = logging.getLogger(__name__)

# Minimum supported gitleaks version tuple.
_MIN_VERSION: tuple[int, int, int] = (8, 30, 1)
_MIN_VERSION_STR: str = "8.30.1"
_INSTALL_URL: str = "https://github.com/gitleaks/gitleaks/releases"

# Subprocess timeout in seconds.
_DEFAULT_TIMEOUT: int = 120

# The git commands gitleaks 8.30.1 runs internally (seen with GIT_TRACE). They are
# repeated here because gitleaks exits 0 or 1 when its own git command dies.
_GIT_HISTORY_ARGS: tuple[str, ...] = (
    "log", "-p", "-U0", "--full-history", "--all", "--diff-filter=tuxdb",
)
_GIT_STAGED_ARGS: tuple[str, ...] = ("diff", "-U0", "--no-ext-diff", "--staged", ".")

# gitleaks colours its log lines even when stderr is a pipe.
_ANSI_RE: re.Pattern[str] = re.compile(r"\x1b\[[0-9;]*m")
# The log lines that mean a scan cannot be trusted: any fatal error (for example a
# config that will not load, which exits 1 like a finding) or a broken git side.
# Other ERR lines (for example an unreadable --baseline-path report) leave the
# history fully scanned.
_FAILURE_LINE_RE: re.Pattern[str] = re.compile(
    r"^\S+ (?:FTL |ERR (?:\[git\] |.*(?:stderr is not empty|failed to scan)))", re.MULTILINE
)

# git settings that make gitleaks miss committed content: colour codes in git's
# output, no diff for the root commit, only the current folder, and files shown
# as binary because of their size or an attributes file of the user's own.
_FORCED_GIT_CONFIG: str = " ".join(
    f"'{setting}'"
    for setting in (
        "color.ui=false",
        "color.diff=false",
        "log.showroot=true",
        "diff.relative=false",
        "core.bigfilethreshold=512m",
        f"core.attributesfile={os.devnull}",
    )
)

# Either of these makes git read another repository than the one that was named.
_REDIRECTING_VARS: tuple[str, ...] = ("GIT_DIR", "GIT_WORK_TREE")

_NOTHING_FOUND_BUT_FAILED: str = (
    "gitleaks exited 1 but reported no finding, so it failed and nothing was checked "
    "(stderr omitted -- may contain unredacted content)"
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class GitleaksError(Exception):
    """Base class for gitleaks runner errors."""


class GitleaksNotFoundError(GitleaksError):
    """Raised when the gitleaks binary is not on PATH."""


class GitleaksVersionError(GitleaksError):
    """Raised when the installed gitleaks version is below the minimum floor."""


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """A single secret finding from a gitleaks SARIF result."""

    rule_id: str
    file_path: str
    start_line: int
    message: str  # Will be "REDACTED" when --redact is used.
    fingerprint: str | None = None  # composite key: commit:file:ruleId:startLine (from JSON report)


@dataclass
class ScanResult:
    """Result of a staged gitleaks scan."""

    exit_code: int
    findings: list[Finding] = field(default_factory=list[Finding])
    error: str | None = None


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _safe_int(value: object) -> int:
    """Coerce a JSON field to int, degrading to 0 on garbage.

    A single non-numeric ``startLine`` must NOT crash the whole parse (which a
    bare ``int('')`` would). The finding is still reported; only the line number
    degrades to 0. Genuine JSON corruption (an unparseable report) is handled
    separately and fails closed at the caller.
    """
    try:
        return int(value)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return 0


def _parse_sarif(sarif_path: Path) -> list[Finding]:
    """Parse findings from a SARIF v2.1.0 file (used by run_staged_scan).

    Returns an empty list if the file is absent, empty, or contains no results.
    Never raises on missing/empty file -- a clean run may produce no SARIF output.

    Note: The SARIF ``partialFingerprints.commitSha`` field contains ONLY the
    commit SHA, not the composite ``commit:file:ruleId:line`` key that
    ``.gitleaksignore`` entries require.  For baseline generation (where correct
    fingerprints are needed), use :func:`_parse_json_findings` instead.
    """
    if not sarif_path.exists():
        return []

    raw_text = sarif_path.read_text(encoding="utf-8")
    if not raw_text.strip():
        return []

    data: dict[str, Any] = cast(dict[str, Any], json.loads(raw_text))

    runs = cast(list[Any], data.get("runs", []))
    if not runs:
        return []

    results = cast(list[Any], runs[0].get("results", []))
    findings: list[Finding] = []

    for result in results:
        result_dict = cast(dict[str, Any], result)
        rule_id: str = str(result_dict.get("ruleId", ""))

        locations = cast(list[Any], result_dict.get("locations", []))
        file_path = ""
        start_line = 0
        if locations:
            loc = cast(dict[str, Any], locations[0])
            phys = cast(dict[str, Any], loc.get("physicalLocation", {}))
            artifact = cast(dict[str, Any], phys.get("artifactLocation", {}))
            file_path = str(artifact.get("uri", ""))
            region = cast(dict[str, Any], phys.get("region", {}))
            start_line = _safe_int(region.get("startLine", 0))

        message_obj = cast(dict[str, Any], result_dict.get("message", {}))
        message: str = str(message_obj.get("text", ""))

        findings.append(Finding(
            rule_id=rule_id,
            file_path=file_path,
            start_line=start_line,
            message=message,
            fingerprint=None,  # SARIF commitSha is not the composite .gitleaksignore key
        ))

    return findings


def _parse_json_findings(report_path: Path) -> list[Finding]:
    """Parse findings from a gitleaks JSON report (used by run_full_report).

    The JSON report is an array of ``Finding`` structs (Go PascalCase field names).
    The ``Fingerprint`` field contains the exact composite key that gitleaks matches
    against ``.gitleaksignore`` entries (format: ``commit:file:ruleId:startLine``
    for git-history scans, or ``file:ruleId:startLine`` for uncommitted findings).

    Returns an empty list if the file is absent, empty, null, or contains no findings.
    Never raises on missing/empty file.
    """
    if not report_path.exists():
        return []

    raw_text = report_path.read_text(encoding="utf-8")
    if not raw_text.strip():
        return []

    data: Any = json.loads(raw_text)

    # gitleaks writes [] for zero findings; may write null in edge cases.
    if not isinstance(data, list):
        return []

    findings: list[Finding] = []
    raw_items: list[Any] = cast(list[Any], data)
    for item in raw_items:
        item_dict = cast(dict[str, Any], item)
        # Go encodes struct fields with PascalCase when no json tag is present.
        rule_id: str = str(item_dict.get("RuleID", ""))
        file_path: str = str(item_dict.get("File", ""))
        start_line: int = _safe_int(item_dict.get("StartLine", 0))
        message: str = str(item_dict.get("Message", ""))
        fingerprint: str | None = (
            str(item_dict["Fingerprint"]) if item_dict.get("Fingerprint") else None
        )

        findings.append(Finding(
            rule_id=rule_id,
            file_path=file_path,
            start_line=start_line,
            message=message,
            fingerprint=fingerprint,
        ))

    return findings


def _parse_version(version_output: str) -> tuple[int, int, int] | None:
    """Extract a (major, minor, patch) tuple from a gitleaks version string.

    Searches for the first occurrence of ``d+.d+.d+`` anywhere in the output
    to be format-tolerant (handles optional 'v' prefix and extra metadata).
    Returns None if no match is found.
    """
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", version_output)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _new_temp_file(prefix: str, suffix: str) -> Path:
    """Create an empty, closed temp file (closed so that Windows lets others write it)."""
    handle = tempfile.NamedTemporaryFile(prefix=prefix, suffix=suffix, delete=False)
    handle.close()
    return Path(handle.name)


def _named_repo_env() -> dict[str, str]:
    """The environment for reading a repository that is named by its path."""
    return {name: value for name, value in os.environ.items() if name not in _REDIRECTING_VARS}


def _gitleaks_env(trace_path: Path, base: dict[str, str]) -> dict[str, str]:
    """*base* with the forced git settings, and git's trace2 events recorded.

    GIT_CONFIG_PARAMETERS is what ``git -c`` sets. It outranks every config file,
    and appending to it also outranks a ``-c`` inherited from a calling hook.
    """
    env = dict(base)
    inherited = env.get("GIT_CONFIG_PARAMETERS", "")
    env["GIT_CONFIG_PARAMETERS"] = f"{inherited} {_FORCED_GIT_CONFIG}".strip()
    env["GIT_TRACE2_EVENT"] = str(trace_path)
    return env


def check_gitleaks_presence() -> None:
    """Verify that a compatible gitleaks binary is available on PATH.

    Raises:
        GitleaksNotFoundError: if the gitleaks binary is absent.
        GitleaksVersionError: if the installed version is below 8.30.1.
    """
    binary = shutil.which("gitleaks")
    if binary is None:
        raise GitleaksNotFoundError(
            f"gitleaks binary not found on PATH.\n"
            f"Install gitleaks >= {_MIN_VERSION_STR} from: {_INSTALL_URL}"
        )

    ts = datetime.now(UTC).isoformat()
    logger.debug("[%s] gitleaks binary found at: %s", ts, binary)

    try:
        version_proc = subprocess.run(
            ["gitleaks", "version"],  # noqa: S607 - 'gitleaks' is the canonical binary name
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        version_output = version_proc.stdout.strip() or version_proc.stderr.strip()
    except subprocess.TimeoutExpired:
        raise GitleaksVersionError(
            "Timed out while running 'gitleaks version'; cannot verify minimum version."
        ) from None

    parsed = _parse_version(version_output)
    if parsed is None:
        raise GitleaksVersionError(
            f"Could not parse version from 'gitleaks version' output: {version_output!r}\n"
            f"Ensure gitleaks >= {_MIN_VERSION_STR} is installed."
        )

    if parsed < _MIN_VERSION:
        detected = ".".join(str(x) for x in parsed)
        raise GitleaksVersionError(
            f"gitleaks version {detected} is below the required minimum {_MIN_VERSION_STR}.\n"
            f"Install gitleaks >= {_MIN_VERSION_STR} from: {_INSTALL_URL}"
        )

    ts2 = datetime.now(UTC).isoformat()
    logger.debug("[%s] gitleaks version OK: %s", ts2, ".".join(str(x) for x in parsed))


def run_staged_scan(
    config_path: Path | None = None,
    baseline_path: Path | None = None,
    timeout: int = _DEFAULT_TIMEOUT,
) -> ScanResult:
    """Run gitleaks staged scan and return a structured ScanResult.

    NOTE: This is a **public library helper**, not the shipped commit gate. The
    actual pre-commit gate is delivered by the pinned upstream gitleaks hook in
    the generated `.pre-commit-config.yaml` (see config_writer); this function is
    provided for programmatic/embedding use and is intentionally not wired to a
    CLI subcommand. It is fully tested in isolation.

    Constructs and executes:
        gitleaks git --pre-commit --redact --staged --verbose
            [--config <config_path>]
            [--baseline-path <json_report>]  # JSON report file, not .gitleaksignore
            --report-format sarif --report-path <tempfile>

    The exit-code contract:
        0 -> clean; 1 -> findings; other -> error (all fail-closed).

    SARIF output is written to a named temp file, read back, and deleted
    in a finally block regardless of success or failure.

    Args:
        config_path: Optional path to a .gitleaks.toml config file.
        baseline_path: Optional path to a prior gitleaks **JSON report** file passed
            to ``--baseline-path``.  gitleaks compares the current findings against
            the baseline report and suppresses matching entries.  This is NOT a
            ``.gitleaksignore`` path — that file is auto-detected from the repo root
            separately and requires no argument.
        timeout: Subprocess timeout in seconds (default: 120).

    Returns:
        ScanResult with exit_code, findings (if any), and error (if any).
    """
    ts = datetime.now(UTC).isoformat()
    logger.info("[%s] Starting staged gitleaks scan", ts)

    # Build base argv -- canonical form.
    # 'protect --staged' is the deprecated pre-8.18 form and MUST NOT be used.
    argv: list[str] = [
        "gitleaks",
        "git",
        "--pre-commit",
        "--redact",
        "--staged",
        "--verbose",
    ]

    if config_path is not None:
        argv.extend(["--config", str(config_path)])

    if baseline_path is not None:
        argv.extend(["--baseline-path", str(baseline_path)])

    # Write SARIF to a named temp file; read and delete in finally.
    # '--report-path -' (stdout) is unconfirmed -- use temp file.
    tmp_sarif = tempfile.NamedTemporaryFile(
        suffix=".sarif",
        prefix="secret-scan-",
        delete=False,
    )
    tmp_path = Path(tmp_sarif.name)
    tmp_sarif.close()  # Close so gitleaks can write to it on Windows.

    argv.extend(["--report-format", "sarif", "--report-path", str(tmp_path)])
    trace_path = _new_temp_file("secret-scan-trace-", ".jsonl")

    ts2 = datetime.now(UTC).isoformat()
    logger.debug("[%s] gitleaks argv: %s", ts2, argv)

    try:
        proc = subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            # A commit hook's GIT_DIR and GIT_INDEX_FILE say what is staged: keep them.
            env=_gitleaks_env(trace_path, dict(os.environ)),
            timeout=timeout,
            check=False,
        )

        exit_code = proc.returncode
        ts3 = datetime.now(UTC).isoformat()
        logger.debug("[%s] gitleaks exited with code: %d", ts3, exit_code)

        if exit_code in (0, 1):
            incomplete = _incomplete_scan_error(
                Path("."), _GIT_STAGED_ARGS, proc.stderr, trace_path, timeout, dict(os.environ)
            )
            if incomplete is not None:
                logger.error("[%s] %s", datetime.now(UTC).isoformat(), incomplete)
                return ScanResult(exit_code=2, findings=[], error=incomplete)
            findings = _parse_sarif(tmp_path)
            if exit_code == 1 and not findings:
                logger.error("[%s] %s", datetime.now(UTC).isoformat(), _NOTHING_FOUND_BUT_FAILED)
                return ScanResult(exit_code=2, findings=[], error=_NOTHING_FOUND_BUT_FAILED)
            return ScanResult(exit_code=exit_code, findings=findings, error=None)

        else:
            # Any other exit code is treated as an error (fail-closed).
            # SECURITY: do NOT echo proc.stderr -- gitleaks' internal error
            # diagnostics are not guaranteed to be redacted and may contain an
            # unredacted secret value. The exit code is enough to diagnose.
            error_msg = (
                f"gitleaks exited with unexpected code {exit_code} "
                f"(stderr omitted -- may contain unredacted content)"
            )
            logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
            return ScanResult(exit_code=exit_code, findings=[], error=error_msg)

    except subprocess.TimeoutExpired as exc:
        error_msg = f"gitleaks timed out after {timeout}s: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except json.JSONDecodeError as exc:
        # Truncated/corrupt SARIF (gitleaks killed mid-write, disk full, ...).
        # Fail CLOSED: a secret scanner must never treat unreadable output as
        # "no findings". Surface as exit 2, not a silent empty result.
        error_msg = f"Malformed gitleaks SARIF output (fail-closed): {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except FileNotFoundError as exc:
        # Binary vanished between presence check and invocation.
        error_msg = f"gitleaks binary not found at invocation time: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except PermissionError as exc:
        error_msg = f"Permission denied running gitleaks: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except OSError as exc:
        error_msg = f"OS error running gitleaks: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    finally:
        # Always delete the temp files, regardless of success or failure.
        trace_path.unlink(missing_ok=True)
        if tmp_path.exists():
            tmp_path.unlink()
            ts_fin = datetime.now(UTC).isoformat()
            logger.debug("[%s] Deleted temp SARIF file: %s", ts_fin, tmp_path)


def _repo_error(repo_path: Path) -> str | None:
    """Return why *repo_path* cannot be scanned in full, or None if it can.

    gitleaks exits 0 when its own ``git log`` fails (not a repository, or git
    refusing the folder's owner), which would otherwise be reported as clean.
    A shallow clone reads without error but holds only part of the history.
    """
    try:
        proc = subprocess.run(  # noqa: S603
            ["git", "-C", str(repo_path), "rev-parse", "--verify", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            env=_named_repo_env(),
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            return (
                f"git cannot read a commit in {repo_path} (not a repository, no commits yet, "
                f"or git refuses its owner). Run 'git rev-parse --verify HEAD' there to see why."
            )
        shallow = subprocess.run(  # noqa: S603
            ["git", "-C", str(repo_path), "rev-parse", "--is-shallow-repository"],  # noqa: S607
            capture_output=True,
            text=True,
            env=_named_repo_env(),
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"could not run git: {exc}"
    if shallow.returncode != 0 or shallow.stdout.strip() != "false":
        return (
            f"{repo_path} is a shallow clone, so most of its history is not there to scan. "
            f"Run 'git fetch --unshallow' first."
        )
    return None


def _trace_error(trace_path: Path, subcommand: str) -> str | None:
    """Return None only if the trace proves gitleaks' own ``git <subcommand>`` exited 0.

    A git killed part-way (out of memory, say) makes gitleaks log nothing and exit
    0. It also leaves no ``exit`` event, so anything short of one with code 0 for
    every such process is an error.
    """
    try:
        # Not splitlines(): git writes U+0085 and U+2028 unescaped inside its JSON strings.
        lines = trace_path.read_text(encoding="utf-8", errors="replace").split("\n")
        events = [cast(dict[str, Any], json.loads(line)) for line in lines if line]
        started = {
            e["sid"] for e in events if e["event"] == "cmd_name" and e["name"] == subcommand
        }
        codes = {e["sid"]: e["code"] for e in events if e["event"] == "exit"}
        if started and all(codes.get(sid) == 0 for sid in started):
            return None
    except (OSError, ValueError, KeyError, TypeError):
        pass  # no readable proof is no proof
    return (
        f"there is no proof that the 'git {subcommand}' run by gitleaks finished successfully "
        f"(it was killed or failed, or git wrote no trace2 events), so the scan is incomplete."
    )


def _incomplete_scan_error(
    repo_path: Path,
    git_args: tuple[str, ...],
    gitleaks_stderr: str,
    trace_path: Path,
    timeout: int,
    env: dict[str, str],
) -> str | None:
    """Return why a gitleaks run that exited 0 or 1 cannot be trusted, or None.

    Three signals, because gitleaks' exit code shows none of them: an error line
    in its log, git's own record of the process gitleaks started, and the same git
    command run again, which must exit 0.
    Neither gitleaks' stderr nor git's output is ever included in the message.
    """
    command = "git " + " ".join(git_args)

    if _FAILURE_LINE_RE.search(_ANSI_RE.sub("", gitleaks_stderr)):
        return (
            f"gitleaks reported an error, so the scan is incomplete "
            f"(stderr omitted -- may contain unredacted content). "
            f"Check the gitleaks config (.gitleaks.toml, GITLEAKS_CONFIG), then "
            f"'{command}' and 'git fsck --full' in {repo_path.resolve()}."
        )

    trace_error = _trace_error(trace_path, git_args[0])
    if trace_error is not None:
        return trace_error

    try:
        proc = subprocess.run(  # noqa: S603
            ["git", "-C", str(repo_path), *git_args],  # noqa: S607
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"could not check that git can read everything to be scanned: {exc}"
    if proc.returncode != 0:
        return (
            f"git failed with exit code {proc.returncode} while reading what had to be scanned, "
            f"so the scan is incomplete. Run '{command}' in {repo_path.resolve()} to see why."
        )
    return None


def run_full_report(
    repo_path: Path,
    config_path: Path | None = None,
    baseline_path: Path | None = None,
    timeout: int = _DEFAULT_TIMEOUT,
) -> ScanResult:
    """Run a full-history gitleaks scan (no ``--staged``; no ``--pre-commit``).

    Used by the baseline manager and audit command.  Unlike :func:`run_staged_scan`,
    this scans the entire repository history, not just staged changes.

    Args:
        repo_path: Filesystem path to the target git repository.
        config_path: Optional path to a ``.gitleaks.toml`` config file.
        baseline_path: Optional path to a prior gitleaks **JSON report** file passed
            to ``--baseline-path``.  gitleaks computes the set-difference of current
            findings vs the baseline report and suppresses matching entries.  This is
            NOT a ``.gitleaksignore`` path — that file is auto-detected from the repo
            root separately (written by :class:`~secret_scan.baseline.BaselineManager`).
        timeout: Subprocess timeout in seconds (default: 120).

    Returns:
        ScanResult with exit_code, findings (fingerprints populated), and error.
    """
    ts = datetime.now(UTC).isoformat()
    logger.info("[%s] Starting full-history gitleaks report on: %s", ts, repo_path)

    repo_error = _repo_error(repo_path)
    if repo_error is not None:
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), repo_error)
        return ScanResult(exit_code=2, findings=[], error=repo_error)

    argv: list[str] = [
        "gitleaks",
        "git",
        "--redact",
        "--verbose",
    ]

    if config_path is not None:
        argv.extend(["--config", str(config_path)])

    if baseline_path is not None:
        argv.extend(["--baseline-path", str(baseline_path)])

    # Use JSON format (not SARIF) so that the ``Fingerprint`` field contains the
    # composite ``commit:file:ruleId:startLine`` key required for .gitleaksignore.
    # SARIF ``partialFingerprints.commitSha`` holds ONLY the SHA -- it cannot be
    # used to construct a byte-identical .gitleaksignore entry.
    tmp_path = _new_temp_file("secret-scan-full-", ".json")
    trace_path = _new_temp_file("secret-scan-trace-", ".jsonl")

    argv.extend(["--report-format", "json", "--report-path", str(tmp_path)])
    # Scan the given repo path
    argv.append(str(repo_path))

    ts2 = datetime.now(UTC).isoformat()
    logger.debug("[%s] gitleaks full-report argv: %s", ts2, argv)

    try:
        proc = subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env=_gitleaks_env(trace_path, _named_repo_env()),
            timeout=timeout,
            check=False,
        )

        exit_code = proc.returncode
        logger.debug("[%s] gitleaks exited with code: %d", datetime.now(UTC).isoformat(), exit_code)

        if exit_code in (0, 1):
            incomplete = _incomplete_scan_error(
                repo_path, _GIT_HISTORY_ARGS, proc.stderr, trace_path, timeout, _named_repo_env()
            )
            if incomplete is not None:
                logger.error("[%s] %s", datetime.now(UTC).isoformat(), incomplete)
                return ScanResult(exit_code=2, findings=[], error=incomplete)
            findings = _parse_json_findings(tmp_path)
            if exit_code == 1 and not findings:
                logger.error("[%s] %s", datetime.now(UTC).isoformat(), _NOTHING_FOUND_BUT_FAILED)
                return ScanResult(exit_code=2, findings=[], error=_NOTHING_FOUND_BUT_FAILED)
            return ScanResult(exit_code=exit_code, findings=findings, error=None)

        # SECURITY: stderr omitted -- may contain unredacted gitleaks diagnostics.
        error_msg = (
            f"gitleaks exited with unexpected code {exit_code} "
            f"(stderr omitted -- may contain unredacted content)"
        )
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=exit_code, findings=[], error=error_msg)

    except subprocess.TimeoutExpired as exc:
        error_msg = f"gitleaks timed out after {timeout}s: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except json.JSONDecodeError as exc:
        # Truncated/corrupt JSON report -> fail CLOSED (exit 2), never silent [].
        error_msg = f"Malformed gitleaks JSON output (fail-closed): {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except FileNotFoundError as exc:
        error_msg = f"gitleaks binary not found at invocation time: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except PermissionError as exc:
        error_msg = f"Permission denied running gitleaks: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    except OSError as exc:
        error_msg = f"OS error running gitleaks: {exc}"
        logger.error("[%s] %s", datetime.now(UTC).isoformat(), error_msg)
        return ScanResult(exit_code=2, findings=[], error=error_msg)

    finally:
        trace_path.unlink(missing_ok=True)
        if tmp_path.exists():
            tmp_path.unlink()
            ts_fin = datetime.now(UTC).isoformat()
            logger.debug("[%s] Deleted temp JSON report: %s", ts_fin, tmp_path)


# Audit command alias: same as run_full_report (no --staged, no --pre-commit).
run_full_scan = run_full_report
