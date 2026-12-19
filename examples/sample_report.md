<!--
  This is real output from running `lockfile-json-scanner` against
  tests/fixtures/lockfile_v2_before.json and lockfile_v2_after.json:
  a baseline scan followed by a scan of a lockfile with planted issues
  (a typosquatted package, an oversized version jump, and a new
  package with an install script). Committed here so you can see
  actual scanner output without running it yourself.
-->

# lockfile-json-scanner sample run

## First run (establishing the baseline)

```
[*] No baseline found. Saved a snapshot of 3 package(s).
[*] Run this again after your next `npm install` to start detecting changes.
```

Exit code: `0`

## Second run: after `npm install` pulled in two new packages and bumped express

```
┌─────────────────────────────────────────────────┐
│ lockfile-json-scanner                           │
│ Supply chain security scanner for npm lockfiles │
└─────────────────────────────────────────────────┘


  🔴 CRITICAL
  ──────────────────────────────────────────────────
  🔴 Possible typosquat: reqest resembles "request"
    Edit distance 1 from the popular package "request". Verify this is the package you intended to install.

  ⚠️  WARNING
  ──────────────────────────────────────────────────
  ⚠️  Unusually large version jump: express 4.18.2 → 4.30.2
    The minor version number jumped further than a normal release cadence. This pattern has been used to republish hijacked packages under a version number designed to look newer and more trustworthy.
  ⚠️  New dependency has install scripts: sketchy-lib@1.0.0
    This package runs a preinstall, install, or postinstall script, which executes arbitrary code during `npm install`. Review it before trusting it.

  ℹ️  INFO
  ──────────────────────────────────────────────────
  ℹ️  New dependency: reqest@1.0.0
    Production dependency added since the last scan.
  ℹ️  New dependency: sketchy-lib@1.0.0
    Production dependency added since the last scan.

┌──────────────────────┐
│ 5 package(s) scanned │
│ 1 critical           │
│ 2 warning            │
│ 2 info               │
└──────────────────────┘

[+] JSON report: /tmp/demo/report.json
[!] Baseline NOT updated: there are warning/critical findings to review. They will be reported again until you run with --update-baseline.
```

Exit code: `1`. A critical finding (the typosquat) was detected.

Because this run has warning/critical findings, the baseline was **not** advanced: running the
same command again reports the same findings until a person has reviewed them. After you have,
accept the lockfile as the new baseline with:

```bash
lockfile-json-scanner --update-baseline
```
