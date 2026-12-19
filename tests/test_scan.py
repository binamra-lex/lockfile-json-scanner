from lockfile_json_scanner.models import PackageInfo
from lockfile_json_scanner.scan import run_scan


def pkg(name, version, **kw):
    return PackageInfo(path=f"node_modules/{name}", name=name, version=version, **kw)


def test_run_scan_aggregates_findings_from_every_analyzer():
    old = {
        "node_modules/lodash": pkg("lodash", "4.17.21", integrity="sha512-A"),
        "node_modules/express": pkg("express", "4.17.0", has_install_script=False),
    }
    new = {
        # unchanged
        "node_modules/lodash": pkg("lodash", "4.17.21", integrity="sha512-A"),
        # large minor jump
        "node_modules/express": pkg("express", "4.99.0", has_install_script=False),
        # new + typosquat
        "node_modules/1odash": pkg("1odash", "1.0.0", has_install_script=False),
        # new + install script
        "node_modules/sketchy-lib": pkg("sketchy-lib", "1.0.0", has_install_script=True),
    }
    findings = run_scan(old, new)
    checks_seen = {f.check for f in findings}
    assert "large_version_jump" in checks_seen
    assert "new_dependency" in checks_seen
    assert "typosquat" in checks_seen
    assert "install_script" in checks_seen
    assert "integrity_changed" not in checks_seen  # lodash's integrity never changed


def test_run_scan_on_identical_snapshots_returns_no_findings():
    pkgs = {"node_modules/lodash": pkg("lodash", "4.17.21", integrity="sha512-A")}
    assert run_scan(pkgs, pkgs) == []


def test_run_scan_does_not_typosquat_check_unchanged_packages():
    # A package that's always been named "1odash" shouldn't get re-flagged
    # every single scan just for existing.
    pkgs = {"node_modules/1odash": pkg("1odash", "1.0.0")}
    assert run_scan(pkgs, pkgs) == []
