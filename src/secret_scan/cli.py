"""secret-scan CLI entry point (Typer).

Provides four sub-commands:
  install  -- write .pre-commit-config.yaml + run 'pre-commit install'
  baseline -- run full-history gitleaks scan -> .gitleaksignore
  audit    -- full-history scan; exit 1 if findings
  verify   -- optional CI TruffleHog --only-verified (skip if absent)

On every invocation, gitleaks presence and minimum version (>= 8.30.1) are
verified before any sub-command body runs.  A missing or too-old gitleaks
prints a clear error and exits non-zero (fail-closed).
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from secret_scan.baseline import BaselineManager
from secret_scan.gitleaks_runner import (
    GitleaksNotFoundError,
    GitleaksVersionError,
    check_gitleaks_presence,
    run_full_scan,
)
from secret_scan.installer import Installer
from secret_scan.verify import VerifyRunner

app = typer.Typer(
    name="secret-scan",
    help="Thin gitleaks wrapper for staged-commit secret gating.",
    add_completion=False,
)

_console = Console(stderr=True)


def _check_gitleaks() -> None:
    """Run the gitleaks presence + version check; print guidance and exit on failure."""
    try:
        check_gitleaks_presence()
    except GitleaksNotFoundError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except GitleaksVersionError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


# ---------------------------------------------------------------------------
# Sub-commands
# ---------------------------------------------------------------------------


@app.command()
def install(
    repo_path: Path = typer.Argument(
        default=Path("."),
        help="Path to the git repository to install the hook into.",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
    global_template: bool = typer.Option(
        False,
        "--global",
        help="Also set git config --global init.templateDir for future clones.",
    ),
    version: str | None = typer.Option(
        None,
        "--version",
        help=(
            "Pin the gitleaks binary version to check/install (e.g. v8.29.0). "
            "Default: use the built-in pinned version."
        ),
    ),
    hook_rev: str | None = typer.Option(
        None,
        "--hook-rev",
        help=(
            "Override the gitleaks rev written into .pre-commit-config.yaml "
            "(e.g. v8.31.0). Overrides --version and the GITLEAKS_HOOK_REV env var. "
            "Has no effect if a gitleaks hook entry already exists in .pre-commit-config.yaml."
        ),
    ),
) -> None:
    """Write .pre-commit-config.yaml + run 'pre-commit install' in REPO_PATH."""
    _check_gitleaks()

    installer = Installer()
    result = installer.install_hook(repo_path, gitleaks_version=version, hook_rev=hook_rev)

    if not result.success:
        _console.print(f"[bold red]Install failed:[/bold red] {escape(str(result.error))}")
        raise typer.Exit(code=1)

    if global_template:
        template_dir = Path.home() / ".git-template"
        template_dir.mkdir(parents=True, exist_ok=True)
        gt_result = installer.install_global_template(template_dir)
        if not gt_result.success:
            _console.print(
                f"[yellow]Warning:[/yellow] global template failed: {escape(str(gt_result.error))}"
            )

    _console.print("[green]Done:[/green] gitleaks pre-commit hook installed.")


@app.command()
def baseline(
    repo_path: Path = typer.Argument(
        default=Path("."),
        help="Path to the git repository to build a baseline for.",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Path to write .gitleaksignore (default: <repo_path>/.gitleaksignore).",
    ),
) -> None:
    """Run full-history gitleaks scan and write fingerprints to .gitleaksignore."""
    _check_gitleaks()

    manager = BaselineManager()
    output_path: Path = output if output is not None else repo_path / ".gitleaksignore"
    result = manager.build_baseline(repo_path, output_path=output_path)

    if result.error is not None:
        _console.print(f"[bold red]Baseline failed:[/bold red] {escape(result.error)}")
        raise typer.Exit(code=1)

    _console.print(
        f"[green]Done:[/green] {result.count} fingerprints written to "
        f"{escape(str(result.output_path))}"
    )


@app.command()
def audit(
    repo_path: Path = typer.Argument(
        default=Path("."),
        help="Path to the git repository to audit.",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
) -> None:
    """Run a full-history gitleaks scan; exit 1 if findings."""
    _check_gitleaks()

    result = run_full_scan(repo_path)

    if result.error is not None:
        _console.print(f"[bold red]Audit error:[/bold red] {escape(result.error)}")
        raise typer.Exit(code=result.exit_code or 2)

    if result.exit_code == 0:
        _console.print("[green]Audit clean:[/green] no secrets found.")
        return

    _console.print(
        f"[bold red]Audit found {len(result.findings)} finding(s).[/bold red]"
    )
    for finding in result.findings:
        _console.print(
            f"  rule={escape(finding.rule_id)} file={escape(finding.file_path)} "
            f"line={finding.start_line}"
        )
    raise typer.Exit(code=1)


@app.command()
def verify(
    repo_path: Path = typer.Argument(
        default=Path("."),
        help="Path to the git repository to verify.",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
) -> None:
    """Run TruffleHog --only-verified if available; skip silently if absent."""
    _check_gitleaks()

    runner = VerifyRunner()
    result = runner.run_verify(repo_path)

    if result.skipped:
        _console.print("[yellow]Skipped:[/yellow] trufflehog not on PATH (optional).")
        return

    if result.exit_code == 0:
        _console.print("[green]Verify clean:[/green] no live credentials found.")
        return

    if result.error is not None:
        _console.print(f"[bold red]Verify error:[/bold red] {escape(result.error)}")
        raise typer.Exit(code=result.exit_code)

    _console.print("[bold red]Verify found live credentials![/bold red]")
    raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# Direct invocation entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app()
