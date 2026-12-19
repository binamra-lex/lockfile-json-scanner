#!/usr/bin/env python3
"""
auto_demo.py

Fully automatic demo. Just run:

    python auto_demo.py

It will:
  1. Create a ./scanner-demo folder with a sample package-lock.json
  2. Run the scanner to establish a baseline        <- screenshot this
  3. Tamper with the lockfile (simulate an attack)
  4. Run the scanner again so it catches the attack  <- screenshot this

No flags, no setup. Run it from anywhere once lockfile-json-scanner is
installed (pip install -e . in your project folder).
"""

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

DEMO_DIR = Path("./scanner-demo")

SAMPLE_LOCKFILE = {
    "name": "demo-app",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "packages": {
        "": {
            "name": "demo-app",
            "version": "1.0.0",
            "dependencies": {"lodash": "^4.17.21", "express": "^4.18.2"},
        },
        "node_modules/lodash": {
            "version": "4.17.21",
            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
            "integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4GcKjFOxxQxNXHDkVmQPxg8R+qa5cZYcVNRfrg==",
        },
        "node_modules/express": {
            "version": "4.18.2",
            "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
            "integrity": "sha512-5PsL6iGPdfQlKM1UuielYgv3BUoJfz1aUwU9vHZ+J7gyvwdQfEBIEIaxeGfQ==",
        },
    },
}


def banner(text: str) -> None:
    print()
    print("=" * 70)
    print(text)
    print("=" * 70)


def check_scanner_available() -> None:
    """Fail loudly up front if the package isn't installed, instead of letting
    every scan silently fail later."""
    if shutil.which("lockfile-json-scanner"):
        return
    if importlib.util.find_spec("lockfile_json_scanner") is not None:
        return
    print("[!] lockfile-json-scanner isn't installed in this Python environment.")
    print("    Run this first, from inside your project folder:")
    print("        pip install -e .")
    sys.exit(1)


def run_scanner(cwd: Path) -> int:
    """Run the installed CLI, falling back to `python -m` if not on PATH."""
    cmd = shutil.which("lockfile-json-scanner")
    if cmd:
        result = subprocess.run([cmd], cwd=cwd)
    else:
        result = subprocess.run([sys.executable, "-m", "lockfile_json_scanner"], cwd=cwd)
    return result.returncode


def inject_attack(lockfile_path: Path) -> None:
    with open(lockfile_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Typosquatted package with an install script — the two highest-signal
    # findings this tool reports, in one package.
    data["packages"]["node_modules/lodahs"] = {
        "version": "1.0.0",
        "resolved": "https://registry.npmjs.org/lodahs/-/lodahs-1.0.0.tgz",
        "integrity": "sha512-fakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfakeHASHfQ==",
        "hasInstallScript": True,
    }

    # Also bump an existing package's version suspiciously far, and swap its
    # integrity hash, so the screenshot shows several different finding types.
    lodash = data["packages"]["node_modules/lodash"]
    lodash["version"] = "4.97.0"
    lodash["resolved"] = lodash["resolved"].replace("4.17.21", "4.97.0")
    lodash["integrity"] = (
        "sha512-REPUBLISHEDhashREPUBLISHEDhashREPUBLISHEDhashREPUBLISHEDfQ=="
    )

    with open(lockfile_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def main() -> None:
    check_scanner_available()

    if DEMO_DIR.exists():
        shutil.rmtree(DEMO_DIR)
    DEMO_DIR.mkdir(parents=True)

    lockfile_path = DEMO_DIR / "package-lock.json"
    with open(lockfile_path, "w", encoding="utf-8") as f:
        json.dump(SAMPLE_LOCKFILE, f, indent=2)
        f.write("\n")

    banner("STEP 1: baseline scan (clean lockfile) — screenshot this")
    run_scanner(DEMO_DIR)

    inject_attack(lockfile_path)

    banner("STEP 2: scan after a simulated attack — screenshot this")
    exit_code = run_scanner(DEMO_DIR)

    banner("Done.")
    print(f"Demo files are in: {DEMO_DIR.resolve()}")
    print("Re-run `python auto_demo.py` any time to reset and do it again.")
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
