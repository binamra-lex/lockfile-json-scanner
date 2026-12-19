import json
import shutil
from pathlib import Path

import pytest

from lockfile_json_scanner.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def project_dir(tmp_path):
    """A scratch directory holding a package-lock.json the CLI can scan."""
    return tmp_path


def copy_fixture_as_lockfile(fixture_name, project_dir):
    dest = project_dir / "package-lock.json"
    shutil.copy(FIXTURES / fixture_name, dest)
    return dest


def test_first_run_creates_baseline_and_reports_no_issues(project_dir, capsys):
    copy_fixture_as_lockfile("lockfile_v2_before.json", project_dir)
    exit_code = main([str(project_dir)])
    out = capsys.readouterr().out

    assert exit_code == 0
    assert "baseline" in out.lower()
    assert (project_dir / ".lockfile-json-scanner-snapshot.json").exists()


def test_second_run_detects_planted_issues_in_v2_fixture(project_dir):
    # First scan: establish baseline from the "before" lockfile.
    copy_fixture_as_lockfile("lockfile_v2_before.json", project_dir)
    main([str(project_dir)])

    # Second scan: swap in the "after" lockfile with planted issues.
    copy_fixture_as_lockfile("lockfile_v2_after.json", project_dir)
    json_out = project_dir / "report.json"
    exit_code = main([str(project_dir), "--json", str(json_out)])

    payload = json.loads(json_out.read_text())
    checks_found = {f["check"] for f in payload["findings"]}

    assert "new_dependency" in checks_found       # reqest, sketchy-lib
    assert "typosquat" in checks_found             # reqest -> request
    assert "install_script" in checks_found        # sketchy-lib
    assert "large_version_jump" in checks_found    # express 4.18.2 -> 4.30.2
    assert exit_code == 1                          # typosquat is critical, so default threshold trips


def test_v1_lockfile_detects_republished_package_and_typosquat(project_dir):
    copy_fixture_as_lockfile("lockfile_v1_before.json", project_dir)
    main([str(project_dir)])

    copy_fixture_as_lockfile("lockfile_v1_after.json", project_dir)
    json_out = project_dir / "report.json"
    main([str(project_dir), "--json", str(json_out)])

    payload = json.loads(json_out.read_text())
    checks_found = {f["check"] for f in payload["findings"]}
    assert "integrity_changed" in checks_found   # lodash hash changed, same version
    assert "typosquat" in checks_found           # lodahs -> lodash
    # v1 lockfiles can't record install scripts, so this must never appear here.
    assert "install_script" not in checks_found


def test_v3_lockfile_detects_downgrade(project_dir):
    copy_fixture_as_lockfile("lockfile_v3_before.json", project_dir)
    main([str(project_dir)])

    copy_fixture_as_lockfile("lockfile_v3_after.json", project_dir)
    json_out = project_dir / "report.json"
    main([str(project_dir), "--json", str(json_out)])

    payload = json.loads(json_out.read_text())
    checks_found = {f["check"] for f in payload["findings"]}
    assert "version_downgrade" in checks_found


def test_clean_rescan_of_unchanged_lockfile_has_no_findings(project_dir):
    copy_fixture_as_lockfile("lockfile_v2_before.json", project_dir)
    main([str(project_dir)])

    json_out = project_dir / "report.json"
    exit_code = main([str(project_dir), "--json", str(json_out)])

    payload = json.loads(json_out.read_text())
    assert payload["findings"] == []
    assert exit_code == 0


def test_missing_lockfile_returns_runtime_error_exit_code(project_dir):
    exit_code = main([str(project_dir)])
    assert exit_code == 2


def test_malformed_json_returns_runtime_error_exit_code(project_dir):
    (project_dir / "package-lock.json").write_text("{not valid json")
    exit_code = main([str(project_dir)])
    assert exit_code == 2


def test_can_point_directly_at_the_lockfile_file_not_just_a_directory(project_dir):
    lockfile = copy_fixture_as_lockfile("lockfile_v2_before.json", project_dir)
    exit_code = main([str(lockfile)])
    assert exit_code == 0


def test_strict_mode_fails_on_warnings_not_just_criticals(project_dir):
    copy_fixture_as_lockfile("lockfile_v3_before.json", project_dir)
    main([str(project_dir)])
    copy_fixture_as_lockfile("lockfile_v3_after.json", project_dir)  # only a downgrade (warning)

    non_strict_exit = main([str(project_dir)])
    # re-run from the same baseline for a clean strict comparison
    copy_fixture_as_lockfile("lockfile_v3_before.json", project_dir)
    main([str(project_dir)])
    copy_fixture_as_lockfile("lockfile_v3_after.json", project_dir)
    strict_exit = main([str(project_dir), "--strict"])

    assert non_strict_exit == 0   # a downgrade alone is a warning, not critical
    assert strict_exit == 1       # --strict treats warnings as failing


def test_silent_mode_suppresses_terminal_output(project_dir, capsys):
    copy_fixture_as_lockfile("lockfile_v2_before.json", project_dir)
    main([str(project_dir), "--silent"])
    out = capsys.readouterr().out
    assert out == ""
