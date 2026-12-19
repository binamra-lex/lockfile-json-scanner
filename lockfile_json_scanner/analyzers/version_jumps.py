from __future__ import annotations

from ..diff import Diff, diff_packages
from ..models import Finding, PackageInfo
from ..semver import jump_kind, parse_version

LARGE_MINOR_JUMP_THRESHOLD = 10  # e.g. 4.17.21 -> 4.99.0 in one scan is not a normal release cadence


def find_version_jumps(
    old: dict[str, PackageInfo], new: dict[str, PackageInfo], diff: Diff | None = None
) -> list[Finding]:
    """Flags two patterns on packages that already existed before this scan:
    a version *downgrade* (unusual outside an explicit rollback), and a
    minor-version jump so large it doesn't match normal release pacing —
    a known trick for republishing a hijacked package under a version number
    that looks newer and more trustworthy than it is."""
    diff = diff or diff_packages(old, new)
    findings = []
    for old_info, new_info in diff.pairs:
        path = new_info.path
        if old_info.version == new_info.version:
            continue

        kind = jump_kind(old_info.version, new_info.version)
        if kind == "downgrade":
            findings.append(Finding(
                check="version_downgrade",
                title=f"Version downgrade: {new_info.name} {old_info.version} \u2192 {new_info.version}",
                severity="warning",
                package=new_info.name,
                detail="A dependency moved to an older version than the last scan recorded. "
                       "Confirm this was intentional.",
                evidence={"path": path, "from": old_info.version, "to": new_info.version},
            ))
        elif kind == "minor":
            old_parts = parse_version(old_info.version)
            new_parts = parse_version(new_info.version)
            if old_parts and new_parts and (new_parts[1] - old_parts[1]) >= LARGE_MINOR_JUMP_THRESHOLD:
                findings.append(Finding(
                    check="large_version_jump",
                    title=f"Unusually large version jump: {new_info.name} "
                          f"{old_info.version} \u2192 {new_info.version}",
                    severity="warning",
                    package=new_info.name,
                    detail="The minor version number jumped further than a normal release cadence. "
                           "This pattern has been used to republish hijacked packages under a "
                           "version number designed to look newer and more trustworthy.",
                    evidence={"path": path, "from": old_info.version, "to": new_info.version},
                ))
    return findings
