"""Parses package-lock.json into a flat, normalized map of PackageInfo,
regardless of which lockfileVersion produced it.

Why this isn't trivial:

- lockfileVersion 1 (npm 5-6) stores dependencies as a *nested tree* under a
  "dependencies" key: each entry can itself have a "dependencies" key for
  transitive deps that couldn't be deduped to the top level. It never
  records whether a package has install scripts — that information lives in
  the package's own package.json, which isn't part of the lockfile.

- lockfileVersion 2 (npm 7-8) is a transitional hybrid: it has a flat
  "packages" map (keyed by install path, e.g. "node_modules/foo/node_modules/bar")
  *and* a legacy "dependencies" tree for backwards compatibility with tools
  that only understand v1. We only need "packages" here.

- lockfileVersion 3 (npm 9+) drops the legacy tree entirely and has only the
  flat "packages" map.

To make all three comparable, every package here gets a normalized "path"
key in the same "node_modules/a/node_modules/b" shape that npm itself uses,
even when parsed out of a v1 tree.
"""
from __future__ import annotations

from ..models import LockfileError, PackageInfo

SUPPORTED_LOCKFILE_VERSIONS = (1, 2, 3)


def parse_lockfile(data: dict) -> dict[str, PackageInfo]:
    """Returns {path: PackageInfo}, one entry per installed package.
    The project's own root entry (path "") is excluded."""
    if not isinstance(data, dict):
        raise LockfileError("The lockfile must contain a JSON object at the top level.")
    version = data.get("lockfileVersion", 1)
    if (isinstance(version, bool) or not isinstance(version, int)
            or version not in SUPPORTED_LOCKFILE_VERSIONS):
        # Rejecting outright (rather than guessing a future format is close
        # enough to v2/v3) matters here: a format we don't understand yet
        # could easily hide dependency changes under keys we don't look at.
        raise LockfileError(f"Unsupported lockfileVersion {version!r}: expected the number 1, 2 or 3.")
    if version >= 2 and "packages" in data:
        if not isinstance(data["packages"], dict):
            raise LockfileError('"packages" must be an object.')
        return _parse_packages_map(data["packages"])
    tree = data.get("dependencies")
    if tree is None:
        tree = {}
    if not isinstance(tree, dict):
        raise LockfileError('"dependencies" must be an object.')
    return _parse_v1_tree(tree, prefix="")


def _parse_packages_map(packages: dict) -> dict[str, PackageInfo]:
    result = {}
    for path, entry in packages.items():
        if path == "" or not isinstance(entry, dict):
            continue  # "" is the project root itself, not a dependency
        if entry.get("link") or "node_modules/" not in path:
            # Workspace packages: "node_modules/x" with link=true is just a symlink to
            # local code, and a path outside node_modules is that local code itself.
            # Neither is something installed from the registry.
            continue
        raw_name = entry.get("name")
        # A "name" field that isn't a usable string (missing, wrong type,
        # empty) is recovered from the path instead of trusted as-is: the
        # path is always there and always a string, so this never leaves us
        # with a name that breaks the name/version-as-text assumptions the
        # analyzers make (e.g. using it as a dict key).
        name = raw_name if isinstance(raw_name, str) and raw_name else _name_from_path(path)
        raw_version = entry.get("version", "")
        # Same idea for "version": a non-string value (an array, a number)
        # is treated as unknown rather than trusted, so a single corrupted
        # entry degrades gracefully instead of crashing the whole scan.
        version = raw_version if isinstance(raw_version, str) else ""
        result[path] = PackageInfo(
            path=path,
            name=name,
            version=version,
            resolved=entry.get("resolved"),
            integrity=entry.get("integrity"),
            dev=bool(entry.get("dev", False)),
            has_install_script=bool(entry.get("hasInstallScript", False)),
        )
    return result


def _parse_v1_tree(tree: dict, prefix: str) -> dict[str, PackageInfo]:
    result = {}
    for name, entry in tree.items():
        if not isinstance(entry, dict):
            continue
        raw_version = entry.get("version", "")
        version = raw_version if isinstance(raw_version, str) else ""
        path = f"{prefix}node_modules/{name}"
        result[path] = PackageInfo(
            path=path,
            name=name,
            version=version,
            resolved=entry.get("resolved"),
            integrity=entry.get("integrity"),
            dev=bool(entry.get("dev", False)),
            has_install_script=None,  # v1 lockfiles don't record this
        )
        nested = entry.get("dependencies")
        if isinstance(nested, dict):
            result.update(_parse_v1_tree(nested, prefix=f"{path}/"))
    return result


def _name_from_path(path: str) -> str:
    """Fallback for a 'packages' entry with no explicit 'name' field:
    the package name is the last node_modules/<name> segment, with scoped
    packages (@scope/name) kept together."""
    parts = path.split("node_modules/")
    last = parts[-1]
    return last.rstrip("/")
