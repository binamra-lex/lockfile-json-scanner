# Examples

- **`sample_package-lock.json`** — a small lockfileVersion 2 file you can use to try the scanner yourself:
  ```bash
  python -m lockfile_json_scanner examples/   # first run: creates a baseline, no findings yet
  ```
  Then edit `sample_package-lock.json` (bump a version, add a package) and run it again to see a real diff.

- **`sample_report.md` / `sample_report.json`** — real output from a scan of `tests/fixtures/lockfile_v2_before.json` followed by `lockfile_v2_after.json`, which has a planted typosquat, an oversized version jump, and a new package with an install script. This is what the scanner actually produces, not a mockup.
