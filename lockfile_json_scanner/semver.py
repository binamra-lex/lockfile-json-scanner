"""A deliberately small semver parser: just enough to compare two version
strings and classify the jump between them. This is not a full semver
implementation — pre-release/build metadata is stripped rather than ranked,
since lockfiles almost always pin exact release versions. See README for
this limitation.
"""
from __future__ import annotations

import re

VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def parse_version(version: str) -> tuple[int, int, int] | None:
    """Returns (major, minor, patch), or None if the string doesn't start
    with a recognizable X.Y.Z numeric version."""
    match = VERSION_RE.match(version or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def compare(old: str, new: str) -> int | None:
    """Returns -1 if new < old (downgrade), 0 if equal, 1 if new > old
    (upgrade), or None if either version couldn't be parsed."""
    old_parts = parse_version(old)
    new_parts = parse_version(new)
    if old_parts is None or new_parts is None:
        return None
    if new_parts == old_parts:
        return 0
    return 1 if new_parts > old_parts else -1


def jump_kind(old: str, new: str) -> str | None:
    """Classifies the kind of version jump: 'downgrade', 'major', 'minor',
    'patch', or None if unparseable or unchanged."""
    old_parts = parse_version(old)
    new_parts = parse_version(new)
    if old_parts is None or new_parts is None or old_parts == new_parts:
        return None
    if new_parts < old_parts:
        return "downgrade"
    if new_parts[0] != old_parts[0]:
        return "major"
    if new_parts[1] != old_parts[1]:
        return "minor"
    return "patch"
