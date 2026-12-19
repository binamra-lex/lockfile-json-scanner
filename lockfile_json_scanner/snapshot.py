"""The snapshot is a saved copy of the last-accepted lockfile's normalized
package map, written to .lockfile-json-scanner-snapshot.json next to the
lockfile. Each scan diffs the current lockfile against this baseline.

The baseline only moves forward when a scan is clean (or when you explicitly
accept it with --update-baseline), so a finding that needs review keeps being
reported until a person has dealt with it. Commit the snapshot to git so CI
scans the same baseline you do."""
from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path

from .models import PackageInfo, SnapshotError

SNAPSHOT_FILENAME = ".lockfile-json-scanner-snapshot.json"
_FIELDS = {f.name for f in dataclasses.fields(PackageInfo)}
_REQUIRED = ("path", "name", "version")


def snapshot_path(lockfile_path: str) -> Path:
    return Path(lockfile_path).resolve().parent / SNAPSHOT_FILENAME


def load_snapshot(lockfile_path: str) -> dict[str, PackageInfo] | None:
    """Returns the saved baseline, or None if this is the first scan (no
    snapshot exists yet). Raises SnapshotError if the file exists but can't
    be trusted: it is never silently treated as 'no baseline'."""
    path = snapshot_path(lockfile_path)
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            raise ValueError("the top level is not an object")
        packages = {}
        for key, info in raw.items():
            if not isinstance(info, dict) or any(field not in info for field in _REQUIRED):
                raise ValueError(f"entry {key!r} is malformed")
            # Ignore fields this version doesn't know, so a snapshot from a newer
            # or older release still loads.
            packages[key] = PackageInfo(**{k: v for k, v in info.items() if k in _FIELDS})
        return packages
    except (ValueError, TypeError) as exc:
        raise SnapshotError(
            f"The baseline snapshot {path} is unreadable ({exc}). Check it, or run with "
            "--update-baseline to replace it with the current lockfile."
        ) from exc


def save_snapshot(lockfile_path: str, packages: dict[str, PackageInfo]) -> None:
    """Writes atomically (temp file, then rename) so an interrupted write can
    never leave a half-written baseline behind."""
    path = snapshot_path(lockfile_path)
    serializable = {p: dataclasses.asdict(info) for p, info in packages.items()}
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text(json.dumps(serializable, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()
