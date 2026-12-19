from __future__ import annotations

from .analyzers.install_scripts import find_install_script_gains, find_install_scripts
from .analyzers.integrity_anomalies import find_integrity_anomalies
from .analyzers.new_dependencies import find_new_dependencies
from .analyzers.resolved_changes import find_resolved_changes
from .analyzers.typosquat import find_typosquats
from .analyzers.version_jumps import find_version_jumps
from .diff import diff_packages
from .models import Finding, PackageInfo


def run_scan(old: dict[str, PackageInfo], new: dict[str, PackageInfo]) -> list[Finding]:
    """Runs every analyzer against the diff between two package snapshots.

    Packages are first matched up across the two lockfiles (see diff.py), so
    npm moving a package to a different folder doesn't look like a new
    dependency. Analyzers that compare an old and a new version of the same
    package (version jumps, integrity, download source, gained install
    scripts) work on those matched pairs. Analyzers about *new* packages
    (new dependency, typosquat, install scripts) only look at what is
    genuinely new since the baseline: a package that has sat in the tree
    unchanged for ten scans doesn't need to be re-flagged every time.
    """
    diff = diff_packages(old, new)
    old_names = {info.name for info in old.values()}
    names_with_scripts = {info.name for info in old.values() if info.has_install_script}

    findings: list[Finding] = []
    findings += find_new_dependencies(old, new, diff)
    findings += find_version_jumps(old, new, diff)
    findings += find_integrity_anomalies(old, new, diff)
    findings += find_resolved_changes(old, new, diff)
    findings += find_install_script_gains(old, new, diff)
    findings += find_typosquats(diff.added, known_names=old_names)
    findings += find_install_scripts(diff.added, trusted_names=names_with_scripts)
    return findings
