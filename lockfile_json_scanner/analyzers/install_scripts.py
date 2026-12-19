from __future__ import annotations

from ..diff import Diff, diff_packages
from ..models import Finding, PackageInfo


def find_install_scripts(
    added: dict[str, PackageInfo], trusted_names: frozenset | set = frozenset()
) -> list[Finding]:
    """Flags newly added packages that declare a preinstall/install/postinstall
    script. These run arbitrary code the moment `npm install` finishes, with
    no further action from anyone: the single most common way a supply-chain
    attack actually executes.

    `trusted_names` are packages that already had install scripts at the last
    scan (a native module that's always had a build step); a new copy or
    version of one of those isn't news.

    Only lockfileVersion 2/3 record whether a package has install scripts
    (the 'hasInstallScript' flag). lockfileVersion 1 doesn't carry this
    information at all, since it lived in each package's own package.json,
    not the lockfile: has_install_script is None in that case, and this
    analyzer can't say anything about it.
    """
    findings = []
    for path, info in added.items():
        if info.has_install_script and info.name not in trusted_names:
            findings.append(Finding(
                check="install_script",
                title=f"New dependency has install scripts: {info.name}@{info.version}",
                severity="warning",
                package=info.name,
                detail="This package runs a preinstall, install, or postinstall script, which "
                       "executes arbitrary code during `npm install`. Review it before trusting it.",
                evidence={"path": path, "version": info.version},
            ))
    return findings


def find_install_script_gains(
    old: dict[str, PackageInfo], new: dict[str, PackageInfo], diff: Diff | None = None
) -> list[Finding]:
    """The classic account-takeover pattern: an existing, trusted package
    publishes a new release that suddenly has an install script. The package
    isn't *new*, so the check above never sees it. Only fires when the old
    entry is known to have had no script (False), never when it was unknown
    (a v1 lockfile)."""
    diff = diff or diff_packages(old, new)
    findings = []
    for old_info, new_info in diff.pairs:
        if new_info.has_install_script and old_info.has_install_script is False:
            move = (f"{old_info.version} \u2192 {new_info.version}"
                    if old_info.version != new_info.version else new_info.version)
            findings.append(Finding(
                check="install_script",
                title=f"Existing dependency gained install scripts: {new_info.name} {move}",
                severity="warning",
                package=new_info.name,
                detail="This package had no install script at the last scan but has one now. "
                       "A compromised release adding a postinstall script is a common way supply-chain "
                       "attacks run code. Review what changed before trusting it.",
                evidence={"path": new_info.path, "from": old_info.version, "to": new_info.version},
            ))
    return findings
