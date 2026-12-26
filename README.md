# secret-scan

A thin Python wrapper around [gitleaks](https://github.com/gitleaks/gitleaks) that installs a
pre-commit secret gate, records a baseline and audits a repository's full history.

## Requirements

- Python 3.13+ and [uv](https://docs.astral.sh/uv/)
- gitleaks 8.30.1 or later on `PATH` ([install guide](docs/gitleaks-install.md)). Every command
  checks this first and stops if it is missing or too old.
- [pre-commit](https://pre-commit.com/) for `install`
- Optional: TruffleHog for `verify`

## Install

Run it from a clone. It is not published to PyPI, and a package of this name there is not this one.

```bash
git clone https://github.com/secopdotdev/secret-scan-public
cd secret-scan-public
uv sync
uv run secret-scan --help
```

## Commands

Each takes an optional repository path (default: the current directory).

| Command | What it does |
|---|---|
| `install` | Adds a gitleaks hook to `.pre-commit-config.yaml`, keeping existing hooks, and runs `pre-commit install`. Also writes `.gitleaks.toml` (the built-in gitleaks rules, no path exceptions) if there is none. Options: `--global`, `--version`, `--hook-rev`. |
| `baseline` | Scans the full history and writes the findings' fingerprints to `.gitleaksignore` (`--output` to change). Read the findings first: a baselined secret is not reported again. |
| `audit` | Scans the full history. Exit code 1 if anything is found, 2 if a failed scan is detected (see [Failed scans](#failed-scans)). Exit code 0 does not prove that all of history was read: see [Not covered](#not-covered). |
| `verify` | Runs `trufflehog --only-verified` if TruffleHog is on `PATH`, otherwise skips. Exit code 1 if a live credential is found, 2 if TruffleHog fails. |

## Failed scans

gitleaks can exit 0 or 1 although it, or the git it runs, failed part-way through. `audit` then
stops with exit code 2, and `baseline` with exit code 1 and nothing written, when:

- git cannot read HEAD, or the repository is a shallow clone (run `git fetch --unshallow`; in GitHub
  Actions, set `fetch-depth: 0` on `actions/checkout`);
- gitleaks logs a fatal error (for example, a `.gitleaks.toml` that does not load) or a git error,
  or exits 1 without reporting a finding;
- git's trace2 record does not show that the `git log` run by gitleaks exited 0, so a killed git
  counts as a failure; or
- `git log -p -U0 --full-history --all --diff-filter=tuxdb`, the command gitleaks runs itself, does
  not exit 0 when run again. This reads the history a second time.

gitleaks is run with `color.ui` and `color.diff` off, because coloured git output hides findings
from it, and with `log.showRoot`, `diff.relative`, `core.bigFileThreshold` and
`core.attributesFile` overridden, because each can keep a committed file out of the scan.

## Not covered

Run `git fsck --full` first and continue only if it exits 0. The checks above do not catch every
damaged repository: an object missing from a change made by a merge commit passes `audit`.

`audit` also exits 0 when the only copy of a secret is (each tried with gitleaks 8.30.1 and git
2.43.0):

- in a change made by a merge commit itself;
- in the change that turns a symlink into a regular file;
- in a file that a committed `.gitattributes` marks `-diff` or `binary`;
- in a file that the repository's `.git/info/attributes` marks `-diff` (for example `* -diff`);
- in a UTF-16 file; or
- in a file or tree reachable only from a tag, not from a commit.

## The pre-commit hook

The hook added by `install` runs gitleaks directly, so neither the checks nor the forced git
settings above apply to it. `gitleaks git --pre-commit --redact --staged` can exit 0 although a
staged file holds a secret when `color.ui` or `color.diff` is `always`, when
`core.bigFileThreshold` is very small (tried with `1`), or when `core.attributesFile` or
`.git/info/attributes` marks the file `-diff`. Remove such settings where the hook is used.

## Development

```bash
uv run pytest            # the e2e tests need gitleaks on PATH
uv run pytest -m "not e2e"
uv run ruff check .
uv run pyright
```

## License

[MIT](LICENSE)
