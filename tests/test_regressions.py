"""Regression tests for bugs found in a review of v0.1.0. Each test here
fails against the original code and passes against the fixed code."""
import json

import pytest

from lockfile_json_scanner.analyzers.install_scripts import find_install_script_gains, find_install_scripts
from lockfile_json_scanner.analyzers.integrity_anomalies import find_integrity_anomalies
from lockfile_json_scanner.analyzers.resolved_changes import find_resolved_changes
from lockfile_json_scanner.analyzers.typosquat import find_typosquats
from lockfile_json_scanner.diff import diff_packages
from lockfile_json_scanner.levenshtein import damerau_levenshtein
from lockfile_json_scanner.models import LockfileError, PackageInfo, SnapshotError
from lockfile_json_scanner.parsers.npm import parse_lockfile
from lockfile_json_scanner.scan import run_scan
from lockfile_json_scanner.snapshot import load_snapshot, save_snapshot, snapshot_path

REGISTRY = "https://registry.npmjs.org/x/-/x-1.0.0.tgz"


def pkg(name, version, path=None, **kw):
    path = path or f"node_modules/{name}"
    return PackageInfo(path=path, name=name, version=version, **kw)


def by_path(*pkgs):
    return {p.path: p for p in pkgs}


# ---------------------------------------------------------------- typosquat accuracy

@pytest.mark.parametrize("name", [
    "ms", "qs", "@babel/core", "@types/node", "@angular/core", "color", "preact",
    "mysql2", "vuex", "nuxt", "globby", "uuidv4", "react-is", "lodash-es",
])
def test_legitimate_popular_packages_are_not_flagged_as_typosquats(name):
    assert find_typosquats(by_path(pkg(name, "1.0.0"))) == []


@pytest.mark.parametrize("name,target", [
    ("1odash", "lodash"),        # substituted character
    ("expres", "express"),       # dropped character
    ("lodahs", "lodash"),        # swapped neighbours
    ("node_fetch", "node-fetch"),  # same name, different punctuation
    ("reactdom", "react-dom"),
    ("body.parser", "body-parser"),
])
def test_real_typosquat_patterns_are_still_caught(name, target):
    findings = find_typosquats(by_path(pkg(name, "1.0.0")))
    assert len(findings) == 1
    assert findings[0].evidence["resembles"] == target
    assert findings[0].severity == "critical"


def test_scope_lookalike_is_flagged_but_the_real_scope_is_not():
    assert find_typosquats(by_path(pkg("@babe1/core", "1.0.0")))[0].evidence["resembles"] == "@babel"
    assert find_typosquats(by_path(pkg("@babel/core", "1.0.0"))) == []


@pytest.mark.parametrize("name,target", [
    ("@babel/croe", "@babel/core"),       # swapped neighbours, legitimate scope
    ("@types/nide", "@types/node"),       # substituted character, legitimate scope
])
def test_typosquat_inside_a_legitimate_scope_is_still_caught(name, target):
    # A squat on the scope itself ("@babe1/core") was already caught; a squat
    # on the package *name* while the scope is a real, trusted one was not,
    # because the scope check alone short-circuits before the name is ever
    # compared against anything.
    findings = find_typosquats(by_path(pkg(name, "1.0.0")))
    assert len(findings) == 1
    assert findings[0].evidence["resembles"] == target
    assert findings[0].evidence["kind"] == "scoped_package"


@pytest.mark.parametrize("name", ["@babel/core", "@types/node", "@angular/cli"])
def test_known_scoped_packages_are_not_flagged(name):
    assert find_typosquats(by_path(pkg(name, "1.0.0"))) == []


def test_typosquat_result_is_deterministic():
    # The original iterated an unordered set, so which popular name got
    # reported could differ from one run to the next.
    results = {find_typosquats(by_path(pkg("expresss", "1.0.0")))[0].evidence["resembles"]
               for _ in range(20)}
    assert results == {"express"}


def test_new_version_of_an_established_package_is_not_a_typosquat():
    added = by_path(pkg("1odash", "2.0.0"))
    assert find_typosquats(added, known_names={"1odash"}) == []


def test_damerau_counts_a_swap_as_one_edit():
    assert damerau_levenshtein("lodahs", "lodash") == 1
    assert damerau_levenshtein("kitten", "sitting") == 3
    assert damerau_levenshtein("", "abc") == 3 and damerau_levenshtein("abc", "abc") == 0


# ---------------------------------------------------------------- hoisting is not "new"

def test_hoisted_package_is_matched_not_reported_as_new():
    old = by_path(pkg("lodash", "4.17.21", path="node_modules/a/node_modules/lodash"))
    new = by_path(pkg("lodash", "4.17.21"))
    diff = diff_packages(old, new)
    assert diff.added == {}
    assert len(diff.pairs) == 1
    assert run_scan(old, new) == []


def test_hoisted_package_with_an_install_script_is_not_reflagged():
    nested = "node_modules/vite/node_modules/esbuild"
    old = by_path(pkg("esbuild", "0.19.0", path=nested, has_install_script=True))
    new = by_path(pkg("esbuild", "0.19.0", has_install_script=True))
    assert run_scan(old, new) == []


def test_package_that_moved_and_upgraded_is_paired_by_name():
    old = by_path(pkg("foo", "1.0.0", path="node_modules/a/node_modules/foo"))
    new = by_path(pkg("foo", "1.0.1"))
    diff = diff_packages(old, new)
    assert diff.added == {} and len(diff.pairs) == 1


def test_a_genuinely_new_package_is_still_reported_as_added():
    diff = diff_packages(by_path(pkg("a", "1.0.0")), by_path(pkg("a", "1.0.0"), pkg("b", "1.0.0")))
    assert list(diff.added) == ["node_modules/b"]


def test_extra_copy_of_a_known_version_is_not_new():
    old = by_path(pkg("a", "1.0.0"))
    new = by_path(pkg("a", "1.0.0"), pkg("a", "1.0.0", path="node_modules/x/node_modules/a"))
    assert diff_packages(old, new).added == {}


def test_path_reused_by_a_different_package_is_treated_as_new():
    old = by_path(pkg("foo", "1.0.0"))
    new = {"node_modules/foo": PackageInfo(path="node_modules/foo", name="bar", version="9.9.9")}
    assert list(diff_packages(old, new).added) == ["node_modules/foo"]


# ---------------------------------------------------------------- install-script gain

def test_existing_package_that_gains_an_install_script_is_flagged():
    old = by_path(pkg("foo", "1.0.0", has_install_script=False))
    new = by_path(pkg("foo", "1.0.1", has_install_script=True))
    findings = run_scan(old, new)
    gained = [f for f in findings if f.check == "install_script"]
    assert len(gained) == 1
    assert "gained install scripts" in gained[0].title


def test_unknown_previous_state_is_not_reported_as_a_gain():
    # A v1 baseline can't say whether the package had a script, so don't claim it gained one.
    old = by_path(pkg("foo", "1.0.0", has_install_script=None))
    new = by_path(pkg("foo", "1.0.1", has_install_script=True))
    assert find_install_script_gains(old, new) == []


def test_package_that_always_had_a_script_is_not_flagged_on_upgrade():
    old = by_path(pkg("foo", "1.0.0", has_install_script=True))
    new = by_path(pkg("foo", "1.0.1", has_install_script=True))
    assert find_install_script_gains(old, new) == []


def test_trusted_script_names_are_skipped_for_new_copies():
    added = by_path(pkg("esbuild", "0.20.0", has_install_script=True))
    assert find_install_scripts(added, trusted_names={"esbuild"}) == []
    assert len(find_install_scripts(added)) == 1


# ---------------------------------------------------------------- integrity

def test_removed_integrity_hash_is_flagged():
    old = by_path(pkg("foo", "1.0.0", integrity="sha512-AAA"))
    new = by_path(pkg("foo", "1.0.0", integrity=None))
    findings = find_integrity_anomalies(old, new)
    assert [f.check for f in findings] == ["integrity_removed"]
    assert findings[0].severity == "warning"


def test_hash_algorithm_change_alone_is_not_tampering():
    # Regenerating a lockfile with a newer npm turns sha1 into sha512 with identical content.
    old = by_path(pkg("foo", "1.0.0", integrity="sha1-AAA"))
    new = by_path(pkg("foo", "1.0.0", integrity="sha512-ZZZ"))
    assert find_integrity_anomalies(old, new) == []


def test_weaker_hash_algorithm_is_flagged():
    old = by_path(pkg("foo", "1.0.0", integrity="sha512-AAA"))
    new = by_path(pkg("foo", "1.0.0", integrity="sha1-BBB"))
    assert [f.check for f in find_integrity_anomalies(old, new)] == ["integrity_weakened"]


def test_multi_hash_integrity_compares_matching_algorithms():
    old = by_path(pkg("foo", "1.0.0", integrity="sha1-AAA sha512-BBB"))
    new = by_path(pkg("foo", "1.0.0", integrity="sha512-CCC"))
    assert find_integrity_anomalies(old, new)[0].check == "integrity_changed"


def test_moved_package_with_changed_hash_is_still_caught():
    old = by_path(pkg("foo", "1.0.0", path="node_modules/a/node_modules/foo", integrity="sha512-OLD"))
    new = by_path(pkg("foo", "1.0.0", integrity="sha512-NEW"))
    assert find_integrity_anomalies(old, new)[0].check == "integrity_changed"


# ---------------------------------------------------------------- download source

def test_package_downloading_from_a_new_host_is_flagged():
    old = by_path(pkg("foo", "1.0.0", resolved=REGISTRY))
    new = by_path(pkg("foo", "1.0.0", resolved="https://evil.example.com/foo-1.0.0.tgz"))
    findings = find_resolved_changes(old, new)
    assert len(findings) == 1 and findings[0].severity == "warning"


def test_https_to_http_downgrade_is_critical():
    old = by_path(pkg("foo", "1.0.0", resolved="https://registry.npmjs.org/foo.tgz"))
    new = by_path(pkg("foo", "1.0.0", resolved="http://registry.npmjs.org/foo.tgz"))
    assert find_resolved_changes(old, new)[0].severity == "critical"


def test_same_host_and_local_paths_are_not_flagged():
    old = by_path(pkg("a", "1.0.0", resolved=REGISTRY), pkg("b", "1.0.0", resolved="file:../b"))
    new = by_path(pkg("a", "1.0.1", resolved=REGISTRY), pkg("b", "1.0.0", resolved="file:../b2"))
    assert find_resolved_changes(old, new) == []


def test_registry_switch_is_summarised_in_one_finding():
    old = by_path(*[pkg(f"p{i}", "1.0.0", resolved=REGISTRY) for i in range(12)])
    new = by_path(*[pkg(f"p{i}", "1.0.0", resolved="https://mirror.corp.example/x.tgz") for i in range(12)])
    findings = find_resolved_changes(old, new)
    assert len(findings) == 1
    assert findings[0].evidence["count"] == 12


# ---------------------------------------------------------------- parser input handling

@pytest.mark.parametrize("bad", [[], "text", 5, None])
def test_non_object_lockfile_raises_lockfile_error(bad):
    with pytest.raises(LockfileError):
        parse_lockfile(bad)


@pytest.mark.parametrize("version", ["3", None, 2.5, True])
def test_non_integer_lockfile_version_raises_lockfile_error(version):
    with pytest.raises(LockfileError):
        parse_lockfile({"lockfileVersion": version, "packages": {}})


def test_malformed_packages_section_raises_lockfile_error():
    with pytest.raises(LockfileError):
        parse_lockfile({"lockfileVersion": 3, "packages": []})
    with pytest.raises(LockfileError):
        parse_lockfile({"lockfileVersion": 1, "dependencies": []})


@pytest.mark.parametrize("version", [0, 4, 5, 99, -1])
def test_unsupported_lockfile_version_number_is_rejected(version):
    # Versions 1-3 are the only ones this parser understands. A future npm
    # format (or a hand-edited file) claiming a version we don't recognize
    # must not be silently parsed as if it were v2/v3 — the "packages" key
    # existing is not enough to assume compatibility.
    with pytest.raises(LockfileError):
        parse_lockfile({"lockfileVersion": version, "packages": {
            "": {}, "node_modules/lodash": {"version": "4.17.21"},
        }})


@pytest.mark.parametrize("entry,expected_name", [
    ({"name": ["not", "a", "string"], "version": "1.0.0"}, "bad"),
    ({"name": 5, "version": "1.0.0"}, "bad"),
])
def test_malformed_name_falls_back_to_path_derived_name(entry, expected_name):
    # A non-string "name" field used to be trusted as-is and later crashed
    # an analyzer (used as a dict key). It's now recovered from the path,
    # the same fallback already used when "name" is absent entirely.
    data = {"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/bad": entry,
    }}
    result = parse_lockfile(data)
    assert result["node_modules/bad"].name == expected_name
    find_typosquats(result)  # must not raise


@pytest.mark.parametrize("entry", [
    {"version": ["1", "0", "0"]},
    {"version": 123},
])
def test_malformed_version_does_not_crash_the_scan(entry):
    # A non-string "version" field used to raise TypeError deep in the
    # analyzers instead of being treated as unknown. One corrupted entry
    # must not crash the whole scan, and must not silently disappear either.
    data = {"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/bad": entry, "node_modules/good": {"version": "1.0.0"},
    }}
    result = parse_lockfile(data)
    assert result["node_modules/bad"].version == ""
    assert result["node_modules/good"].version == "1.0.0"
    find_typosquats(result)  # must not raise


def test_workspace_links_and_sources_are_not_treated_as_dependencies():
    data = {"lockfileVersion": 3, "packages": {
        "": {"name": "mono"},
        "node_modules/shared": {"resolved": "packages/shared", "link": True},
        "packages/shared": {"name": "shared", "version": "1.0.0"},
        "packages/shared/node_modules/left-pad": {"version": "1.3.0"},
        "node_modules/@scope/pkg": {"version": "2.0.0"},
    }}
    expected = {"packages/shared/node_modules/left-pad", "node_modules/@scope/pkg"}
    assert set(parse_lockfile(data)) == expected


# ---------------------------------------------------------------- snapshot robustness

def test_corrupt_snapshot_raises_snapshot_error_not_a_raw_exception(tmp_path):
    lock = tmp_path / "package-lock.json"
    snapshot_path(str(lock)).write_text('{"node_modules/a": {"path":')
    with pytest.raises(SnapshotError):
        load_snapshot(str(lock))


@pytest.mark.parametrize("content", ['[]', '{"node_modules/a": 5}', '{"node_modules/a": {"name": "a"}}'])
def test_structurally_wrong_snapshot_raises_snapshot_error(tmp_path, content):
    lock = tmp_path / "package-lock.json"
    snapshot_path(str(lock)).write_text(content)
    with pytest.raises(SnapshotError):
        load_snapshot(str(lock))


def test_snapshot_with_unknown_extra_fields_still_loads(tmp_path):
    lock = tmp_path / "package-lock.json"
    entry = {"path": "node_modules/a", "name": "a", "version": "1.0.0", "from_the_future": 1}
    snapshot_path(str(lock)).write_text(json.dumps({"node_modules/a": entry}))
    assert load_snapshot(str(lock))["node_modules/a"].version == "1.0.0"


def test_save_snapshot_leaves_no_temp_file_behind(tmp_path):
    lock = tmp_path / "package-lock.json"
    save_snapshot(str(lock), by_path(pkg("a", "1.0.0")))
    assert sorted(p.name for p in tmp_path.iterdir()) == [".lockfile-json-scanner-snapshot.json"]
