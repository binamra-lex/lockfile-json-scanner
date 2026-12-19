from __future__ import annotations

from ..diff import Diff, diff_packages
from ..models import Finding, PackageInfo


def find_new_dependencies(
    old: dict[str, PackageInfo], new: dict[str, PackageInfo], diff: Diff | None = None
) -> list[Finding]:
    """Every package (name + version) present now that wasn't in the baseline.
    This is the primary attack surface: an attacker who can get a package added
    to the dependency tree (directly or transitively) gets code execution on
    every machine that runs `npm install`.

    A package that merely moved to a different folder (npm's normal hoisting)
    is not new, so it isn't reported here."""
    diff = diff or diff_packages(old, new)
    findings = []
    for path, info in diff.added.items():
        findings.append(Finding(
            check="new_dependency",
            title=f"New dependency: {info.name}@{info.version}",
            severity="info",
            package=info.name,
            detail=f"{'Dev' if info.dev else 'Production'} dependency added since the last scan.",
            evidence={"path": path, "version": info.version, "dev": info.dev},
        ))
    return findings
