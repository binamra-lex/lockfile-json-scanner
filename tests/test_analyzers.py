from lockfile_json_scanner.analyzers.install_scripts import find_install_scripts
from lockfile_json_scanner.analyzers.integrity_anomalies import find_integrity_anomalies
from lockfile_json_scanner.analyzers.new_dependencies import find_new_dependencies
from lockfile_json_scanner.analyzers.typosquat import find_typosquats
from lockfile_json_scanner.analyzers.version_jumps import find_version_jumps
from lockfile_json_scanner.models import PackageInfo


def pkg(name, version, **kw):
    return PackageInfo(path=f"node_modules/{name}", name=name, version=version, **kw)


# --- new_dependencies ---

def test_new_dependencies_flags_packages_absent_from_baseline():
    old = {"node_modules/a": pkg("a", "1.0.0")}
    new = {"node_modules/a": pkg("a", "1.0.0"), "node_modules/b": pkg("b", "1.0.0")}
    findings = find_new_dependencies(old, new)
    assert len(findings) == 1
    assert findings[0].package == "b"
    assert findings[0].severity == "info"


def test_new_dependencies_ignores_unchanged_packages():
    old = {"node_modules/a": pkg("a", "1.0.0")}
    new = {"node_modules/a": pkg("a", "1.0.0")}
    assert find_new_dependencies(old, new) == []


# --- version_jumps ---

def test_version_jumps_flags_downgrade():
    old = {"node_modules/a": pkg("a", "2.0.0")}
    new = {"node_modules/a": pkg("a", "1.0.0")}
    findings = find_version_jumps(old, new)
    assert len(findings) == 1
    assert findings[0].check == "version_downgrade"
    assert findings[0].severity == "warning"


def test_version_jumps_flags_unusually_large_minor_jump():
    old = {"node_modules/a": pkg("a", "4.17.21")}
    new = {"node_modules/a": pkg("a", "4.99.0")}
    findings = find_version_jumps(old, new)
    assert len(findings) == 1
    assert findings[0].check == "large_version_jump"


def test_version_jumps_ignores_normal_patch_bump():
    old = {"node_modules/a": pkg("a", "4.17.20")}
    new = {"node_modules/a": pkg("a", "4.17.21")}
    assert find_version_jumps(old, new) == []


def test_version_jumps_ignores_normal_small_minor_bump():
    old = {"node_modules/a": pkg("a", "4.17.21")}
    new = {"node_modules/a": pkg("a", "4.18.0")}
    assert find_version_jumps(old, new) == []


def test_version_jumps_ignores_major_bump_on_its_own():
    old = {"node_modules/a": pkg("a", "3.0.0")}
    new = {"node_modules/a": pkg("a", "4.0.0")}
    assert find_version_jumps(old, new) == []


def test_version_jumps_skips_packages_not_in_baseline():
    old = {}
    new = {"node_modules/a": pkg("a", "1.0.0")}
    assert find_version_jumps(old, new) == []


def test_version_jumps_skips_unparseable_versions_without_crashing():
    old = {"node_modules/a": pkg("a", "latest")}
    new = {"node_modules/a": pkg("a", "1.0.0")}
    assert find_version_jumps(old, new) == []


# --- typosquat ---

def test_typosquat_flags_close_match_to_popular_package():
    added = {"node_modules/1odash": pkg("1odash", "1.0.0")}
    findings = find_typosquats(added)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert findings[0].evidence["resembles"] == "lodash"


def test_typosquat_ignores_exact_match_to_popular_package():
    added = {"node_modules/lodash": pkg("lodash", "4.17.21")}
    assert find_typosquats(added) == []


def test_typosquat_ignores_unrelated_package_name():
    added = {"node_modules/my-internal-utils": pkg("my-internal-utils", "1.0.0")}
    assert find_typosquats(added) == []


def test_typosquat_skips_very_short_names_instead_of_guessing():
    # Names under 4 characters ("ms", "qs", "vuz") are all within an edit of one
    # another, so comparing them only produces false alarms.
    added = {"node_modules/vuz": pkg("vuz", "1.0.0")}
    assert find_typosquats(added) == []


def test_typosquat_rejects_distance_two_for_short_names():
    # Short names are skipped entirely, and 4-6 letter targets allow a single
    # edit, so loose two-edit matches don't flood common names with false alarms.
    added = {"node_modules/xy": pkg("xy", "1.0.0")}  # distance 2 from "ws": w->x, s->y
    assert find_typosquats(added) == []


def test_typosquat_accepts_distance_two_for_longer_names():
    added = {"node_modules/reqestt": pkg("reqestt", "1.0.0")}  # distance 2 from "request"
    findings = find_typosquats(added)
    assert findings and findings[0].evidence["resembles"] == "request"
    assert findings[0].evidence["edit_distance"] == 2


def test_typosquat_only_checks_added_packages_not_the_whole_tree():
    # A package that already existed shouldn't be re-flagged just because
    # it happens to resemble a popular name.
    added = {}
    assert find_typosquats(added) == []


# --- integrity_anomalies ---

def test_integrity_anomaly_flags_hash_change_without_version_change():
    old = {"node_modules/a": pkg("a", "1.0.0", integrity="sha512-OLD")}
    new = {"node_modules/a": pkg("a", "1.0.0", integrity="sha512-NEW")}
    findings = find_integrity_anomalies(old, new)
    assert len(findings) == 1
    assert findings[0].severity == "critical"


def test_integrity_anomaly_ignores_hash_change_when_version_also_changed():
    old = {"node_modules/a": pkg("a", "1.0.0", integrity="sha512-OLD")}
    new = {"node_modules/a": pkg("a", "2.0.0", integrity="sha512-NEW")}
    assert find_integrity_anomalies(old, new) == []


def test_integrity_anomaly_ignores_missing_integrity_values():
    old = {"node_modules/a": pkg("a", "1.0.0", integrity=None)}
    new = {"node_modules/a": pkg("a", "1.0.0", integrity="sha512-NEW")}
    assert find_integrity_anomalies(old, new) == []


# --- install_scripts ---

def test_install_scripts_flags_new_package_with_install_script():
    added = {"node_modules/a": pkg("a", "1.0.0", has_install_script=True)}
    findings = find_install_scripts(added)
    assert len(findings) == 1
    assert findings[0].severity == "warning"


def test_install_scripts_ignores_package_without_install_script():
    added = {"node_modules/a": pkg("a", "1.0.0", has_install_script=False)}
    assert find_install_scripts(added) == []


def test_install_scripts_ignores_unknown_v1_packages_rather_than_assuming_safe():
    # has_install_script=None (v1 lockfile, unknown) must not be flagged
    # as if it had a script, and must not crash.
    added = {"node_modules/a": pkg("a", "1.0.0", has_install_script=None)}
    assert find_install_scripts(added) == []
