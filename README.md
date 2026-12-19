# 🔒 lockfile-json-scanner

![Tests](https://github.com/binamra-lex/lockfile-json-scanner/actions/workflows/tests.yml/badge.svg)

A zero-dependency Python CLI that scans `package-lock.json` for signs of a supply-chain attack, by diffing it against a saved snapshot from the last scan.

Every `npm install` changes your lockfile, and almost nobody reviews those diffs. This tool does, automatically, looking for the patterns real npm supply-chain attacks actually use: new dependencies slipping into the tree, typosquatted package names, packages republished under the same version number, suspiciously large version jumps, and install scripts that run code the moment `npm install` finishes.

> Inspired by [lockcheck](https://github.com/DhanushNehru/lockcheck), a Node.js tool that does the same job for the npm ecosystem. This is an independent Python implementation — its own lockfile parser, its own Levenshtein distance function, its own semver comparator — built to understand the problem, not to port the original's code.

## What it detects

| Check | What it catches |
|---|---|
| `new_dependency` | Any package version added since the baseline. A package that merely moved folder (npm's normal hoisting) is **not** reported |
| `version_downgrade` | A dependency moving to an older version than last recorded |
| `large_version_jump` | A minor-version jump far bigger than normal release cadence (e.g. `4.17.21 → 4.99.0`), a known trick for republishing a hijacked package under a version number that looks newer |
| `typosquat` | New package names one typo away from a popular package (`1odash`, `reqest`, `lodahs`, `node_fetch`), or a scope that imitates a popular one (`@babe1/core`). Very short names and well-known look-alikes (`ms`, `preact`, `mysql2`) are not flagged |
| `integrity_changed` | The same version resolving to a different content hash: a sign of republishing |
| `integrity_removed` / `integrity_weakened` | An entry that lost its integrity hash (npm stops verifying it), or whose hash algorithm got weaker |
| `resolved_changed` | A package that now downloads from a different host, or drops from https to http. A whole-registry switch is summarised in one finding |
| `install_script` | A new package that runs `preinstall`/`install`/`postinstall`, **or an existing package that gained one**: the most common way a supply-chain attack actually executes code |

## Install

Requires Python 3.8+. Zero runtime dependencies — nothing to get supply-chain attacked through, matching the design philosophy of the tool this is inspired by.

```bash
git clone https://github.com/binamra-lex/lockfile-json-scanner.git
cd lockfile-json-scanner
pip install -e .
```

That installs a `lockfile-json-scanner` command. You can also skip installing entirely and run it straight from a clone, since it only uses the Python standard library:

```bash
python -m lockfile_json_scanner
```

## Usage

```bash
# Scan the current directory's package-lock.json
lockfile-json-scanner
# or, without installing:
python -m lockfile_json_scanner

# Scan a specific project
lockfile-json-scanner ./my-app

# CI/CD mode: read-only, JSON report, exit code 1 on warnings too (needs a committed baseline)
lockfile-json-scanner --check --json report.json --strict

# Suppress terminal output (exit code only)
lockfile-json-scanner --silent
```

### How it works

1. **Parse**: reads `package-lock.json`, supporting lockfileVersion 1, 2, and 3. Workspace links are ignored.
2. **Baseline**: on the first run, saves `.lockfile-json-scanner-snapshot.json` next to the lockfile and exits cleanly; there is nothing to compare against yet.
3. **Diff**: later runs match every package against the baseline (by path, then by name and version, so npm moving a package is not mistaken for a new one).
4. **Analyze**: runs every check above against the diff.
5. **Report**: terminal output with severity levels, plus optional JSON for CI.
6. **Baseline update**: the baseline only moves forward when the scan found **nothing at warning level or above**. If something needs review, the baseline is left alone and the same findings are reported again on the next run, until you review them and accept with `--update-baseline`.
7. **Exit**: `0` clean, `1` issues found (criticals always, warnings too with `--strict`), `2` runtime error (missing or malformed lockfile, unreadable baseline, unexpected failure). A crash never exits `1`.

See [`examples/sample_report.md`](examples/sample_report.md) for real output from a run against lockfiles with planted issues.

### Options

| Flag | Description |
|---|---|
| `--json PATH` | Write a JSON report to this path (also written on the first run, with `"baseline_created": true`) |
| `--strict` | Exit with code 1 on warnings too, not just criticals |
| `--silent` | Suppress terminal output (exit code only) |
| `--check` | CI mode: never writes any file, and exits `2` if there is no baseline, instead of silently passing |
| `--update-baseline` | Accept the current lockfile as the new baseline, even if findings were reported. Also replaces an unreadable baseline. Cannot be combined with `--check` |
| `--version` | Show version number |

### Using it day to day

```bash
lockfile-json-scanner                    # after `npm install`: scan, advance the baseline if clean
lockfile-json-scanner --update-baseline  # you reviewed the findings and they are fine: accept them
```

### Using it in CI

The baseline has to exist in the CI checkout, so **commit `.lockfile-json-scanner-snapshot.json`** (make sure it is not in your `.gitignore`). Then CI compares each pull request against it and never writes anything:

```yaml
name: Lockfile Security
on:
  pull_request:
    paths:
      - 'package-lock.json'
      - '.lockfile-json-scanner-snapshot.json'
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -e .
      - run: lockfile-json-scanner --check --strict
```

If a pull request fails on a finding you have reviewed and accept, run `lockfile-json-scanner --update-baseline` locally and commit the updated snapshot with it.

## Why this exists as a separate project from `lockcheck`

`lockcheck` already solves this well for Node.js projects, with a registry-freshness check this doesn't (yet) have. This project exists because:

- **It's a from-scratch Python implementation**, not a translation — the lockfile parser, Levenshtein function, and semver comparator here are all original code, written by working through what `package-lock.json` actually looks like across three incompatible schema versions.
- **It fits a Python-based security-tooling portfolio** — a consistent language across multiple projects, rather than a one-off Node CLI, says more about depth in one stack.
- **The two tools' analyzer sets differ slightly**, reflecting different judgment calls about what's worth flagging (this one's "large version jump" heuristic and its install-script/typosquat scoping to newly-added packages only are specific to this implementation).

## Known limitations

- **lockfileVersion 1 can't report install scripts.** That information lives in each package's own `package.json`, not in a v1 lockfile — `has_install_script` is `None` for v1-parsed packages, and the `install_script` analyzer correctly has nothing to say about them. This is a real gap in v1 lockfiles themselves, not something this tool works around.
- **No registry freshness/download-count check yet.** This would need live calls to the npm registry API, including rate-limit handling — a natural v0.2 feature, intentionally left out of a first version.
- **The semver comparator is intentionally minimal.** It parses the `X.Y.Z` numeric prefix and ignores pre-release/build metadata (`-beta.1`, `+build5`) for comparison purposes, since lockfiles almost always pin exact release versions. A version string that doesn't start with three dot-separated numbers is treated as unparseable and silently skipped by the version-jump analyzer, rather than guessed at.
- **Typosquat detection is deliberately conservative.** It compares new package names against a ~60-name built-in list and a short list of popular scopes, skips names under 4 characters (too ambiguous), allows one typo for short targets and two for long ones, and never flags names in `KNOWN_LEGITIMATE` (`popular_packages.py`). If a legitimate package is flagged, review it, then accept it with `--update-baseline`. Expanding the lists is the cheapest way to improve coverage.
- **`--strict`'s warning threshold and the typosquat analyzer's severity are judgment calls**, not objective facts — a `critical` typosquat finding and a `warning` version-downgrade finding both deserve scrutiny, but react to them differently in CI as you see fit.

## Project layout

```
lockfile_json_scanner/
  parsers/npm.py            # lockfileVersion 1/2/3 parser
  diff.py                   # matches packages across lockfiles (survives npm moving them)
  analyzers/                # one file per concern: new deps, version jumps, integrity,
                            # download source, install scripts, typosquats
  levenshtein.py            # hand-rolled edit distance (plus a transposition-aware variant)
  semver.py                 # minimal version comparison, no dependency
  popular_packages.py       # built-in typosquat targets, popular scopes, known-legitimate names
  snapshot.py               # baseline save (atomic) / load (validated)
  scan.py                   # orchestrates all analyzers
  report.py                 # terminal (unicode or plain ASCII) + JSON output
  cli.py                    # argparse entry point
tests/
  fixtures/                 # real before/after lockfiles for v1, v2, v3
examples/
  sample_report.md          # real output from a planted-issue scan
pyproject.toml              # packaging + console script entry point
.github/workflows/tests.yml # CI: lint + full suite on Python 3.8, 3.10, 3.12
```

## Demo

Want to see it catch something without using a real project? `demo/auto_demo.py` sets up a sample lockfile, scans it clean, tampers with it (typosquat + install script + a suspicious version jump), and scans it again — all in one command:

```bash
pip install -e .
python demo/auto_demo.py
```

`demo/simulate_attack.py` is the same idea but lets you choose one attack pattern at a time (`typosquat`, `install-script`, `version-jump`, `integrity-change`, `resolved-change`, or `all`) against any lockfile you point it at — useful for testing a specific detector. Both are demo-only helpers, not part of the installed package.

## Tests

156 tests, 99% line coverage, including end-to-end CLI tests that scan real lockfile fixtures across all three lockfileVersion formats, and regression tests (`tests/test_regressions.py`, `tests/test_cli_regressions.py`) for each bug found in a review of v0.1.0.

```bash
pip install -r requirements-dev.txt
pytest -q
pytest -q --cov=lockfile_json_scanner --cov-report=term-missing
flake8 --max-line-length=110 --select=E9,F lockfile_json_scanner tests
```

## Roadmap

- **v0.2:** npm registry freshness check (newly published + low download count), expanded popular-packages list
- **v0.3:** yarn.lock and pnpm-lock.yaml support

## License

MIT
