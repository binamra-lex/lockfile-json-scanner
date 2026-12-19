"""Works out which package in the new lockfile is the same package as which
one in the old lockfile.

Matching purely by install path breaks on completely normal npm behaviour:
`npm dedupe` (or just adding a dependency) can hoist a package from
node_modules/a/node_modules/lodash up to node_modules/lodash. Same package,
same version, different path. Treating that as 'a brand-new dependency' makes
the scanner cry wolf (and re-flags install scripts on packages that have
always had them), so packages are matched in this order:

  1. same path and same name
  2. same name and version somewhere else (the package moved)
  3. same name, exactly one candidate on each side (moved *and* upgraded)

Whatever is left over in the new lockfile is genuinely new.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import PackageInfo


@dataclass
class Diff:
    pairs: list = field(default_factory=list)   # [(old PackageInfo, new PackageInfo)]
    added: dict = field(default_factory=dict)   # path -> PackageInfo, never seen before


def diff_packages(old: dict[str, PackageInfo], new: dict[str, PackageInfo]) -> Diff:
    pairs: list = []
    unmatched: list[PackageInfo] = []
    used_old: set[str] = set()

    for path, n in new.items():
        o = old.get(path)
        if o is not None and o.name == n.name:
            pairs.append((o, n))
            used_old.add(path)
        else:
            unmatched.append(n)

    leftover_old = [o for path, o in old.items() if path not in used_old]
    by_name_version: dict[tuple, list[PackageInfo]] = {}
    by_name: dict[str, list[PackageInfo]] = {}
    for o in leftover_old:
        by_name_version.setdefault((o.name, o.version), []).append(o)
        by_name.setdefault(o.name, []).append(o)
    known_versions = {(o.name, o.version): o for o in old.values()}

    still_unmatched: list[PackageInfo] = []
    for n in unmatched:
        candidates = by_name_version.get((n.name, n.version))
        if candidates:                                   # the package moved
            o = candidates.pop(0)
            by_name[n.name].remove(o)
            pairs.append((o, n))
        elif (n.name, n.version) in known_versions:      # an extra copy of a version we already had
            pairs.append((known_versions[(n.name, n.version)], n))
        else:
            still_unmatched.append(n)

    new_by_name: dict[str, list[PackageInfo]] = {}
    for n in still_unmatched:
        new_by_name.setdefault(n.name, []).append(n)

    added: dict[str, PackageInfo] = {}
    for name, news in new_by_name.items():
        olds = by_name.get(name, [])
        if len(news) == 1 and len(olds) == 1:            # moved and upgraded in one go
            pairs.append((olds[0], news[0]))
        else:
            for n in news:
                added[n.path] = n
    return Diff(pairs=pairs, added=added)
