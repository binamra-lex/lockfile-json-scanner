#!/usr/bin/env python3
"""
simulate_attack.py

Injects a fake supply-chain-attack pattern into a package-lock.json so you
can demo / screenshot lockfile-json-scanner catching it, without hand-editing
JSON every time.

This is a DEMO-ONLY helper. It is not part of the scanner itself — just drop
it anywhere (e.g. your scanner-demo folder) and run it against a lockfile.

Usage:
    python simulate_attack.py package-lock.json --attack typosquat
    python simulate_attack.py package-lock.json --attack install-script
    python simulate_attack.py package-lock.json --attack version-jump
    python simulate_attack.py package-lock.json --attack integrity-change
    python simulate_attack.py package-lock.json --attack resolved-change
    python simulate_attack.py package-lock.json --attack all

Each run makes a .bak copy of the original file first (unless --no-backup),
so you can restore and try a different attack type.
"""

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Optional


def load(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save(path: Path, data: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def pick_existing_package(data: dict) -> Optional[str]:
    """Return the first real (non-root) package key, if any."""
    for key in data.get("packages", {}):
        if key and key.startswith("node_modules/"):
            return key
    return None


def attack_typosquat(data: dict) -> str:
    """New dependency with a name one typo away from a popular package."""
    data.setdefault("packages", {})["node_modules/lodahs"] = {
        "version": "1.0.0",
        "resolved": "https://registry.npmjs.org/lodahs/-/lodahs-1.0.0.tgz",
        "integrity": "sha512-fakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfQ==",
    }
    return "Added fake package 'lodahs' (typosquat of 'lodash')"


def attack_install_script(data: dict) -> str:
    """New dependency that runs code on install — the classic payload delivery."""
    data.setdefault("packages", {})["node_modules/totally-legit-utils"] = {
        "version": "2.3.1",
        "resolved": "https://registry.npmjs.org/totally-legit-utils/-/totally-legit-utils-2.3.1.tgz",
        "integrity": "sha512-fakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfQ==",
        "hasInstallScript": True,
    }
    return "Added fake package 'totally-legit-utils' with hasInstallScript: true"


def attack_version_jump(data: dict) -> str:
    """Bump an existing package version way past normal release cadence."""
    pkgs = data.get("packages", {})
    key = pick_existing_package(data)
    if not key:
        return "SKIPPED: no existing package found to bump"
    old_version = pkgs[key].get("version", "0.0.0")
    try:
        major, minor = (int(p) for p in old_version.split(".")[:2])
    except ValueError:
        major, minor = 1, 0
    new_version = f"{major}.{minor + 80}.0"
    pkgs[key]["version"] = new_version
    pkgs[key]["resolved"] = pkgs[key].get("resolved", "").replace(old_version, new_version)
    return f"Bumped {key} from {old_version} to {new_version} (suspiciously large jump)"


def attack_integrity_change(data: dict) -> str:
    """Same version, different integrity hash — a sign of republishing."""
    pkgs = data.get("packages", {})
    key = pick_existing_package(data)
    if not key:
        return "SKIPPED: no existing package found to tamper with"
    pkgs[key]["integrity"] = (
        "sha512-REPUBLISHEDhashREPUBLISHEDhashREPUBLISHEDhashREPUBLISHEDfQ=="
    )
    return f"Swapped integrity hash on {key} (same version, different content)"


def attack_resolved_change(data: dict) -> str:
    """Download source moved off the registry (or http instead of https)."""
    pkgs = data.get("packages", {})
    key = pick_existing_package(data)
    if not key:
        return "SKIPPED: no existing package found to retarget"
    name = key.split("node_modules/")[-1]
    pkgs[key]["resolved"] = f"http://totally-not-npm.example.com/{name}.tgz"
    return f"Pointed {key}'s 'resolved' at a non-registry http host"


ATTACKS = {
    "typosquat": attack_typosquat,
    "install-script": attack_install_script,
    "version-jump": attack_version_jump,
    "integrity-change": attack_integrity_change,
    "resolved-change": attack_resolved_change,
}


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("lockfile", help="Path to the package-lock.json to tamper with")
    parser.add_argument(
        "--attack",
        choices=[*ATTACKS.keys(), "all"],
        default="typosquat",
        help="Which attack pattern to inject (default: typosquat)",
    )
    parser.add_argument("--no-backup", action="store_true", help="Skip writing a .bak copy first")
    args = parser.parse_args()

    path = Path(args.lockfile)
    if not path.exists():
        print(f"[!] No such file: {path}", file=sys.stderr)
        return 1

    if not args.no_backup:
        backup_path = path.with_suffix(path.suffix + ".bak")
        shutil.copy2(path, backup_path)
        print(f"[*] Backed up original to {backup_path}")

    try:
        data = load(path)
    except json.JSONDecodeError as exc:
        print(f"[!] Could not parse {path} as JSON: {exc}", file=sys.stderr)
        return 1

    if not isinstance(data, dict):
        print(f"[!] {path} does not contain a JSON object at the top level", file=sys.stderr)
        return 1

    if args.attack == "all":
        for name, fn in ATTACKS.items():
            msg = fn(data)
            print(f"[*] ({name}) {msg}")
    else:
        msg = ATTACKS[args.attack](data)
        print(f"[*] {msg}")

    save(path, data)
    print(f"[*] Wrote tampered lockfile to {path}")
    print("[*] Now run: lockfile-json-scanner")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
