from __future__ import annotations

from ..diff import Diff, diff_packages
from ..models import Finding, PackageInfo

# Higher is stronger. Anything unrecognised ranks 0.
ALGORITHM_RANK = {"sha1": 1, "sha256": 2, "sha384": 3, "sha512": 4}


def _hashes(integrity: str | None) -> dict[str, str]:
    """Splits an npm integrity string ('sha512-AAA sha1-BBB') into {algorithm: digest}."""
    out: dict[str, str] = {}
    for token in (integrity or "").split():
        algorithm, _, digest = token.partition("-")
        if digest:
            out[algorithm.lower()] = digest
        else:
            out[""] = token   # no algorithm prefix: compare the raw string
    return out


def _strength(hashes: dict[str, str]) -> int:
    return max((ALGORITHM_RANK.get(a, 0) for a in hashes), default=0)


def find_integrity_anomalies(
    old: dict[str, PackageInfo], new: dict[str, PackageInfo], diff: Diff | None = None
) -> list[Finding]:
    """Checks the content hash npm uses to verify each download.

    - The same version with a different hash (same algorithm) means the
      published contents changed underneath a version tag: critical.
    - A hash that disappears means npm no longer verifies that download.
    - A hash that gets weaker (sha512 -> sha1) is a downgrade worth a look.
    - A change of *algorithm* alone (sha1 -> sha512, which happens whenever a
      lockfile is regenerated with a newer npm) can't be compared and is not
      treated as tampering."""
    diff = diff or diff_packages(old, new)
    findings = []
    for old_info, new_info in diff.pairs:
        old_hashes, new_hashes = _hashes(old_info.integrity), _hashes(new_info.integrity)
        if not old_hashes:
            continue
        evidence = {"path": new_info.path, "version": new_info.version,
                    "old_integrity": old_info.integrity, "new_integrity": new_info.integrity}

        if not new_hashes:
            findings.append(Finding(
                check="integrity_removed",
                title=f"Integrity hash removed: {new_info.name}@{new_info.version}",
                severity="warning",
                package=new_info.name,
                detail="This entry used to carry an integrity hash and no longer does, so npm "
                       "will not verify what it downloads for this package.",
                evidence=evidence,
            ))
            continue

        if old_info.version == new_info.version and any(
                old_hashes[a] != new_hashes[a] for a in old_hashes.keys() & new_hashes.keys()):
            findings.append(Finding(
                check="integrity_changed",
                title=f"Integrity hash changed without a version change: {new_info.name}@{new_info.version}",
                severity="critical",
                package=new_info.name,
                detail="The same version now has a different content hash than the last scan "
                       "recorded. This can indicate the package was republished.",
                evidence=evidence,
            ))
        elif _strength(new_hashes) < _strength(old_hashes):
            findings.append(Finding(
                check="integrity_weakened",
                title=f"Weaker integrity hash: {new_info.name}@{new_info.version}",
                severity="warning",
                package=new_info.name,
                detail="The hash algorithm for this package got weaker than the one recorded "
                       "at the last scan.",
                evidence=evidence,
            ))
    return findings
