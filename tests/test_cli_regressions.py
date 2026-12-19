"""CLI-level regression tests for bugs found in a review of v0.1.0."""
import io
import json
import sys

import pytest

from lockfile_json_scanner.cli import main
from lockfile_json_scanner.snapshot import SNAPSHOT_FILENAME

SNAPSHOT = SNAPSHOT_FILENAME


def lock(pkgs):
    """pkgs: {name: (version, integrity, has_install_script)} -> lockfileVersion 3 dict."""
    packages = {"": {"name": "app"}}
    for name, (version, integrity, script) in pkgs.items():
        entry = {"version": version, "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"}
        if integrity:
            entry["integrity"] = integrity
        if script:
            entry["hasInstallScript"] = True
        packages[f"node_modules/{name}"] = entry
    return {"name": "app", "lockfileVersion": 3, "packages": packages}


def write_lock(directory, pkgs):
    (directory / "package-lock.json").write_text(json.dumps(lock(pkgs)))


GOOD = {"lodash": ("4.17.21", "sha512-AAA", False)}
# a typosquat (critical) plus a tampered hash on an existing package
BAD = {"lodash": ("4.17.21", "sha512-EVIL", False), "1odash": ("1.0.0", "sha512-BBB", True)}


def snapshot_text(directory):
    return (directory / SNAPSHOT).read_text()


# ---------------------------------------------------------------- baseline policy

def test_findings_that_need_review_do_not_become_the_new_baseline(tmp_path):
    write_lock(tmp_path, GOOD)
    assert main([str(tmp_path), "--silent"]) == 0
    before = snapshot_text(tmp_path)

    write_lock(tmp_path, BAD)
    assert main([str(tmp_path), "--silent"]) == 1
    assert snapshot_text(tmp_path) == before          # baseline did not move

    # The original bug: scanning the same lockfile again used to return 0.
    assert main([str(tmp_path), "--silent"]) == 1


def test_update_baseline_accepts_reviewed_findings(tmp_path):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])
    write_lock(tmp_path, BAD)
    assert main([str(tmp_path), "--silent", "--update-baseline"]) == 1   # this run still reports them
    assert "1odash" in snapshot_text(tmp_path)                             # ...and accepts them
    assert main([str(tmp_path), "--silent"]) == 0


def test_info_only_changes_advance_the_baseline(tmp_path):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])
    write_lock(tmp_path, {**GOOD, "some-new-lib": ("1.0.0", "sha512-CCC", False)})
    assert main([str(tmp_path), "--silent"]) == 0
    assert "some-new-lib" in snapshot_text(tmp_path)


def test_user_is_told_when_the_baseline_was_not_updated(tmp_path, capsys):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path)])
    write_lock(tmp_path, BAD)
    main([str(tmp_path)])
    assert "Baseline NOT updated" in capsys.readouterr().out


# ---------------------------------------------------------------- --check (CI mode)

def test_check_without_a_baseline_fails_loudly_instead_of_passing(tmp_path, capsys):
    write_lock(tmp_path, BAD)
    assert main([str(tmp_path), "--check", "--strict"]) == 2
    assert not (tmp_path / SNAPSHOT).exists()          # --check never creates one
    assert "No baseline" in capsys.readouterr().err


def test_check_detects_problems_against_a_committed_baseline(tmp_path):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])                   # the baseline you would commit
    write_lock(tmp_path, BAD)
    assert main([str(tmp_path), "--check", "--strict", "--silent"]) == 1


def test_check_never_writes_the_snapshot(tmp_path):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])
    before = snapshot_text(tmp_path)
    write_lock(tmp_path, {**GOOD, "some-new-lib": ("1.0.0", "sha512-CCC", False)})
    assert main([str(tmp_path), "--check", "--silent"]) == 0
    assert snapshot_text(tmp_path) == before


def test_check_and_update_baseline_cannot_be_combined(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main([str(tmp_path), "--check", "--update-baseline"])
    assert exc.value.code == 2


# ---------------------------------------------------------------- first-run report

def test_first_run_still_writes_the_json_report(tmp_path):
    write_lock(tmp_path, GOOD)
    report = tmp_path / "out" / "report.json"
    assert main([str(tmp_path), "--silent", "--json", str(report)]) == 0
    payload = json.loads(report.read_text())
    assert payload["baseline_created"] is True
    assert payload["findings"] == []
    assert payload["packages_scanned"] == 1


def test_later_runs_report_baseline_created_false(tmp_path):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])
    report = tmp_path / "report.json"
    main([str(tmp_path), "--silent", "--json", str(report)])
    assert json.loads(report.read_text())["baseline_created"] is False


# ---------------------------------------------------------------- crashes are exit 2, never 1

@pytest.mark.parametrize("content", [
    "[]",
    '{"lockfileVersion": "3", "packages": {}}',
    '{"lockfileVersion": 3, "packages": []}',
    '"just a string"',
])
def test_unusable_lockfiles_exit_2_not_1(tmp_path, content, capsys):
    (tmp_path / "package-lock.json").write_text(content)
    assert main([str(tmp_path)]) == 2
    assert capsys.readouterr().err.startswith("[!]")


def test_corrupt_snapshot_exits_2_and_can_be_replaced(tmp_path, capsys):
    write_lock(tmp_path, GOOD)
    (tmp_path / SNAPSHOT).write_text('{"node_modules/lodash": {"path":')
    assert main([str(tmp_path)]) == 2
    assert "--update-baseline" in capsys.readouterr().err

    assert main([str(tmp_path), "--silent", "--update-baseline"]) == 0
    assert json.loads(snapshot_text(tmp_path))["node_modules/lodash"]["version"] == "4.17.21"
    assert main([str(tmp_path), "--silent"]) == 0


def test_snapshot_from_another_version_still_works(tmp_path):
    write_lock(tmp_path, GOOD)
    (tmp_path / SNAPSHOT).write_text(json.dumps({"node_modules/lodash": {
        "path": "node_modules/lodash", "name": "lodash", "version": "4.17.21",
        "integrity": "sha512-AAA", "brand_new_field": True}}))
    assert main([str(tmp_path), "--silent"]) == 0


def test_json_report_path_that_cannot_be_written_exits_2_and_keeps_the_baseline(tmp_path):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])
    before = snapshot_text(tmp_path)
    blocker = tmp_path / "blocker"
    blocker.write_text("i am a file, not a folder")
    write_lock(tmp_path, {**GOOD, "some-new-lib": ("1.0.0", "sha512-CCC", False)})
    assert main([str(tmp_path), "--silent", "--json", str(blocker / "report.json")]) == 2
    assert snapshot_text(tmp_path) == before            # report failed -> baseline did not move


def test_lockfile_with_a_utf8_bom_is_accepted(tmp_path):
    (tmp_path / "package-lock.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(lock(GOOD)).encode())
    assert main([str(tmp_path), "--silent"]) == 0


# ---------------------------------------------------------------- output encoding

def test_non_unicode_output_does_not_crash_and_does_not_lose_the_findings(tmp_path, monkeypatch):
    """Redirected/piped output under a legacy Windows code page can't encode emoji."""
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])
    write_lock(tmp_path, BAD)

    raw = io.BytesIO()
    legacy = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", legacy)
    exit_code = main([str(tmp_path)])
    legacy.flush()

    text = raw.getvalue().decode("cp1252")
    assert exit_code == 1
    assert "typosquat" in text.lower()      # the findings were printed, not lost
    assert "[x]" in text                    # ASCII icon instead of the emoji
    assert "\U0001F534" not in text


def test_terminal_boxes_are_aligned(tmp_path, capsys):
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])
    main([str(tmp_path)])
    box_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln and ln[0] in "\u250C\u2502\u2514"]
    assert box_lines and len({len(ln) for ln in box_lines}) == 2   # one width per box (header, summary)


# ---------------------------------------------------------------- safety net

def test_unexpected_internal_error_exits_2_not_1(tmp_path, monkeypatch, capsys):
    """Python's own exit code for a crash is 1, which means 'issues found' here."""
    from lockfile_json_scanner import cli
    write_lock(tmp_path, GOOD)
    main([str(tmp_path), "--silent"])

    def boom(*_a, **_k):
        raise RuntimeError("something nobody anticipated")
    monkeypatch.setattr(cli, "run_scan", boom)
    assert main([str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert "Unexpected error (RuntimeError)" in err and "Traceback" not in err


def test_file_system_errors_exit_2(tmp_path, monkeypatch, capsys):
    from lockfile_json_scanner import cli
    write_lock(tmp_path, GOOD)

    def denied(*_a, **_k):
        raise PermissionError("read-only file system")
    monkeypatch.setattr(cli, "save_snapshot", denied)
    assert main([str(tmp_path)]) == 2
    assert "File error" in capsys.readouterr().err


def test_silent_mode_also_silences_errors(tmp_path, capsys):
    (tmp_path / "package-lock.json").write_text("[]")
    assert main([str(tmp_path), "--silent"]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_emit_survives_an_unencodable_character(monkeypatch):
    from lockfile_json_scanner.cli import _emit
    raw = io.BytesIO()
    legacy = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", legacy)
    _emit("danger \U0001F534 \u2192 done")
    legacy.flush()
    assert raw.getvalue().decode("cp1252").startswith("danger")


def test_failed_snapshot_write_leaves_no_temp_file(tmp_path, monkeypatch):
    import os
    from lockfile_json_scanner.models import PackageInfo
    from lockfile_json_scanner.snapshot import save_snapshot

    def fail(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        save_snapshot(str(tmp_path / "package-lock.json"),
                      {"node_modules/a": PackageInfo(path="node_modules/a", name="a", version="1.0.0")})
    assert list(tmp_path.iterdir()) == []


def test_integrity_strings_without_an_algorithm_prefix_still_compare():
    from lockfile_json_scanner.analyzers.integrity_anomalies import find_integrity_anomalies
    from lockfile_json_scanner.models import PackageInfo
    old = {"node_modules/a": PackageInfo(path="node_modules/a", name="a", version="1.0.0", integrity="abc")}
    new = {"node_modules/a": PackageInfo(path="node_modules/a", name="a", version="1.0.0", integrity="def")}
    assert find_integrity_anomalies(old, new)[0].check == "integrity_changed"
