from __future__ import annotations

from urllib.parse import urlparse

from ..diff import Diff, diff_packages
from ..models import Finding, PackageInfo

AGGREGATE_ABOVE = 5   # more changes than this are summarised in one finding instead of one each


def _origin(resolved: str | None):
    """(scheme, host) of a download URL, or None for local paths / unknown."""
    if not resolved:
        return None
    parsed = urlparse(resolved)
    if parsed.scheme and parsed.netloc:
        return parsed.scheme.lower(), parsed.netloc.lower()
    return None


def find_resolved_changes(
    old: dict[str, PackageInfo], new: dict[str, PackageInfo], diff: Diff | None = None
) -> list[Finding]:
    """Flags a package that now downloads from a different host (or drops from
    https to http). A lockfile that quietly points one package at another server
    is a known way to get malicious code in without touching package.json.
    Switching registries moves *every* package at once, so a large batch is
    reported as a single summary rather than hundreds of lines."""
    diff = diff or diff_packages(old, new)
    changes = []
    for old_info, new_info in diff.pairs:
        before, after = _origin(old_info.resolved), _origin(new_info.resolved)
        if before and after and before != after:
            downgrade = before[0] == "https" and after[0] == "http"
            changes.append((new_info, before, after, downgrade))

    if len(changes) > AGGREGATE_ABOVE:
        examples = [f"{n.name} ({b[1]} -> {a[1]})" for n, b, a, _ in changes[:5]]
        return [Finding(
            check="resolved_changed",
            title=f"{len(changes)} packages now download from a different host",
            severity="critical" if any(c[3] for c in changes) else "warning",
            package="(multiple)",
            detail="Examples: " + "; ".join(examples) + ". If you changed registry or mirror on "
                   "purpose this is expected; otherwise review the lockfile diff.",
            evidence={"count": len(changes), "examples": examples},
        )]

    return [Finding(
        check="resolved_changed",
        title=f"Download source changed: {n.name}@{n.version}",
        severity="critical" if downgrade else "warning",
        package=n.name,
        detail=f"This package used to download from {b[0]}://{b[1]} and now downloads from "
               f"{a[0]}://{a[1]}." + (" That is a downgrade from https to http." if downgrade else ""),
        evidence={"path": n.path, "from": f"{b[0]}://{b[1]}", "to": f"{a[0]}://{a[1]}"},
    ) for n, b, a, downgrade in changes]
