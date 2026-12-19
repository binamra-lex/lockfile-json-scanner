from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .models import ScannerError, SnapshotError, at_least
from .parsers.npm import parse_lockfile
from .report import to_json, to_terminal
from .scan import run_scan
from .snapshot import SNAPSHOT_FILENAME, load_snapshot, save_snapshot

EXIT_CLEAN = 0
EXIT_ISSUES_FOUND = 1
EXIT_RUNTIME_ERROR = 2


def build_parser():
    p = argparse.ArgumentParser(
        prog="lockfile-json-scanner",
        description="Scan a package-lock.json for signs of a supply-chain attack, "
                    "by diffing it against a saved baseline from an earlier scan.",
    )
    p.add_argument("path", nargs="?", default=".",
                   help="Directory containing package-lock.json, or the file itself (default: .)")
    p.add_argument("--json", dest="json_out", help="Write a JSON report to this path")
    p.add_argument("--strict", action="store_true",
                   help="Exit with code 1 on warnings too, not just criticals")
    p.add_argument("--silent", action="store_true", help="Suppress terminal output (exit code only)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true",
                      help="CI mode: never write any file, and fail (exit 2) if there is no "
                           f"committed baseline ({SNAPSHOT_FILENAME}) to compare against")
    mode.add_argument("--update-baseline", action="store_true",
                      help="Accept the current lockfile as the new baseline, even if findings "
                           "were reported. Use it after you have reviewed them")
    p.add_argument("--version", action="version", version=__version__)
    return p


def resolve_lockfile_path(path_arg: str) -> Path:
    path = Path(path_arg)
    if path.is_dir():
        path = path / "package-lock.json"
    return path


def _stream_supports_unicode(stream) -> bool:
    """Can this output stream print the emoji and box-drawing characters?
    Not when output is piped or redirected under a legacy Windows code page."""
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        "\u2500\u2502\U0001F534\u26A0\uFE0F\u2192".encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def _emit(text: str) -> None:
    """print() that can never crash on an unencodable character."""
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "ascii"
        print(text.encode(encoding, errors="replace").decode(encoding))


def _write_json(path_arg: str, text: str) -> None:
    out = Path(path_arg)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")


def _run(args) -> int:
    say = (lambda msg: None) if args.silent else _emit
    lockfile_path = resolve_lockfile_path(args.path)

    if not lockfile_path.exists():
        if not args.silent:
            print(f"[!] No lockfile found at {lockfile_path}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR

    try:
        # utf-8-sig so a file saved with a byte-order mark (some Windows tools) still parses
        data = json.loads(lockfile_path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        if not args.silent:
            print(f"[!] Could not parse {lockfile_path}: {exc}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR

    new_packages = parse_lockfile(data)

    try:
        baseline = load_snapshot(str(lockfile_path))
    except SnapshotError as exc:
        if not args.update_baseline:
            raise
        say(f"[!] {exc}")
        say("[*] --update-baseline given: replacing the unreadable baseline.")
        baseline = None

    if baseline is None:
        if args.check:
            if not args.silent:
                print(f"[!] No baseline to compare against. --check never creates one. Run "
                      f"`lockfile-json-scanner` once locally and commit {SNAPSHOT_FILENAME}.",
                      file=sys.stderr)
            return EXIT_RUNTIME_ERROR
        if args.json_out:
            _write_json(args.json_out,
                        to_json(str(lockfile_path), [], len(new_packages), baseline_created=True))
        save_snapshot(str(lockfile_path), new_packages)
        say(f"[*] No baseline found. Saved a snapshot of {len(new_packages)} package(s).")
        say("[*] Run this again after your next `npm install` to start detecting changes.")
        return EXIT_CLEAN

    findings = run_scan(baseline, new_packages)

    # Report first, save last: if anything below fails, the baseline has not
    # moved and the findings will simply show up again next time.
    if not args.silent:
        _emit(to_terminal(str(lockfile_path), findings, len(new_packages),
                          unicode=_stream_supports_unicode(sys.stdout)))
    if args.json_out:
        _write_json(args.json_out, to_json(str(lockfile_path), findings, len(new_packages)))
        say(f"\n[+] JSON report: {args.json_out}")

    needs_review = any(at_least(f.severity, "warning") for f in findings)
    if not args.check:
        if args.update_baseline:
            save_snapshot(str(lockfile_path), new_packages)
            say(f"[+] Baseline updated to the current lockfile ({len(new_packages)} package(s)).")
        elif needs_review:
            say("[!] Baseline NOT updated: there are warning/critical findings to review. They will be "
                "reported again until you run with --update-baseline.")
        else:
            save_snapshot(str(lockfile_path), new_packages)

    threshold = "warning" if args.strict else "critical"
    if any(at_least(f.severity, threshold) for f in findings):
        return EXIT_ISSUES_FOUND
    return EXIT_CLEAN


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    except ScannerError as exc:
        if not args.silent:
            print(f"[!] {exc}", file=sys.stderr)
    except OSError as exc:
        if not args.silent:
            print(f"[!] File error: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001  safety net: see below
        # Python's own exit code for a crash is 1, which this tool uses to mean
        # "issues found". A crash must never look like a finding, so it is
        # reported as a runtime error (2) instead.
        if not args.silent:
            print(f"[!] Unexpected error ({type(exc).__name__}): {exc}", file=sys.stderr)
    return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
