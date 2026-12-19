from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}


class ScannerError(Exception):
    """An expected, user-facing failure (bad input, unreadable baseline).
    The CLI reports these and exits with code 2 instead of crashing."""


class LockfileError(ScannerError):
    """The lockfile is valid JSON but not a lockfile this tool understands."""


class SnapshotError(ScannerError):
    """The saved baseline can't be read (corrupt, or written by an incompatible version)."""


@dataclass
class PackageInfo:
    """One resolved package entry from a lockfile, normalized across
    lockfileVersion 1, 2, and 3."""
    path: str            # e.g. "node_modules/lodash" or "node_modules/foo/node_modules/lodash"
    name: str
    version: str
    resolved: str | None = None
    integrity: str | None = None
    dev: bool = False
    has_install_script: bool | None = None  # None = unknown (v1 lockfiles don't record this)


@dataclass
class Finding:
    check: str
    title: str
    severity: str           # info | warning | critical
    package: str
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]
