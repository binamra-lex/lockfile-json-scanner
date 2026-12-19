from __future__ import annotations

import re

from ..levenshtein import damerau_levenshtein
from ..models import Finding, PackageInfo
from ..popular_packages import (
    KNOWN_LEGITIMATE,
    POPULAR_PACKAGES,
    POPULAR_SCOPED_PACKAGES,
    POPULAR_SCOPES,
)

# Very short names are all within an edit or two of each other ("ms", "qs",
# "ws", "pg"), so comparing them only produces false alarms. Names and targets
# below this length are skipped.
MIN_NAME_LENGTH = 4
MIN_TARGET_LENGTH = 4
# Short targets allow one edit; long ones ("request", "express") allow two.
LONG_TARGET_LENGTH = 7

_SEPARATORS = re.compile(r"[-_.]")


def _normalize(name: str) -> str:
    return _SEPARATORS.sub("", name.lower())


def _closest_popular(name: str):
    """Best match among popular packages as (popular, distance), or None.
    Deterministic: ties go to the closest, then alphabetically."""
    if len(name) < MIN_NAME_LENGTH:
        return None
    normalized = _normalize(name)
    best = None
    for popular in sorted(POPULAR_PACKAGES):
        if len(popular) < MIN_TARGET_LENGTH:
            continue
        if normalized == _normalize(popular):
            return popular, 0     # e.g. "react_dom" for "react-dom": same name, different punctuation
        limit = 2 if len(popular) >= LONG_TARGET_LENGTH else 1
        if abs(len(name) - len(popular)) > limit:
            continue
        distance = damerau_levenshtein(name, popular)
        if 1 <= distance <= limit and (best is None or distance < best[1]):
            best = (popular, distance)
    return best


def _closest_scope(name: str):
    """For '@scope/pkg': does the scope look like a popular one ('@babe1' vs '@babel')?"""
    scope = name.split("/", 1)[0].lower()
    if scope in POPULAR_SCOPES or len(scope) - 1 < 5:
        return None
    for popular in sorted(POPULAR_SCOPES):
        if damerau_levenshtein(scope, popular) == 1:
            return popular, 1
    return None


def _closest_scoped_package(name: str):
    """For '@scope/pkg' where scope is already a recognized, legitimate
    scope: is pkg itself a near-miss of a known package under that scope
    ("@babel/croe" vs "@babel/core")? Checking the scope alone (see
    _closest_scope) misses exactly this case, since a squat on the package
    name inside a trusted scope leaves the scope untouched."""
    scope, sep, pkg = name.partition("/")
    if not sep:
        return None
    scope = scope.lower()
    if scope not in POPULAR_SCOPES or len(pkg) < MIN_NAME_LENGTH:
        return None
    candidates = [full for full in POPULAR_SCOPED_PACKAGES
                  if full.split("/", 1)[0].lower() == scope]
    best = None
    for full in sorted(candidates):
        candidate_pkg = full.split("/", 1)[1]
        if len(candidate_pkg) < MIN_TARGET_LENGTH:
            continue
        if _normalize(pkg) == _normalize(candidate_pkg):
            return full, 0
        limit = 2 if len(candidate_pkg) >= LONG_TARGET_LENGTH else 1
        if abs(len(pkg) - len(candidate_pkg)) > limit:
            continue
        distance = damerau_levenshtein(pkg, candidate_pkg)
        if 1 <= distance <= limit and (best is None or distance < best[1]):
            best = (full, distance)
    return best


def find_typosquats(
    added: dict[str, PackageInfo], known_names: frozenset | set = frozenset()
) -> list[Finding]:
    """Compares each newly added package name against a built-in list of
    popular packages. A name one typo away from a popular package ("1odash",
    "expres", "lodahs") is a classic typosquatting pattern: developers mistype
    it, or it gets pulled in by a typo in someone else's dependency declaration.

    `known_names` are names that were already in the tree at the last scan; a
    new *version* of an established package isn't a squat. Scoped packages
    (@babel/core) are checked two ways: against popular *scopes* ("@babe1/core"
    squats "@babel"), and, when the scope itself is already a recognized
    legitimate one, against known packages within that scope ("@babel/croe"
    squats "@babel/core"). They are never checked against the unscoped list,
    because comparing "@babel/core" to names like "core-js" is exactly what
    made real packages look like squats."""
    findings = []
    for path, info in added.items():
        name = info.name
        if (name in POPULAR_PACKAGES or name in KNOWN_LEGITIMATE
                or name in POPULAR_SCOPED_PACKAGES or name in known_names):
            continue

        if name.startswith("@"):
            match, kind = _closest_scope(name), "scope"
            if not match:
                match, kind = _closest_scoped_package(name), "scoped_package"
        else:
            match, kind = _closest_popular(name), "name"
        if not match:
            continue

        popular, distance = match
        what = "scope" if kind == "scope" else "package"
        reason = ("It is the same name apart from punctuation. " if distance == 0
                  else f"Edit distance {distance} from the popular {what} \"{popular}\". ")
        findings.append(Finding(
            check="typosquat",
            title=f"Possible typosquat: {name} resembles \"{popular}\"",
            severity="critical",
            package=name,
            detail=reason + "Verify this is the package you intended to install.",
            evidence={"path": path, "resembles": popular, "edit_distance": distance, "kind": kind},
        ))
    return findings
