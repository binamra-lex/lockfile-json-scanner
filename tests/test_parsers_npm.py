import json
from pathlib import Path

from lockfile_json_scanner.parsers.npm import parse_lockfile

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    return json.loads((FIXTURES / name).read_text())


def test_v1_parses_top_level_dependency():
    packages = parse_lockfile(load("lockfile_v1_before.json"))
    assert "node_modules/lodash" in packages
    assert packages["node_modules/lodash"].name == "lodash"
    assert packages["node_modules/lodash"].version == "4.17.21"


def test_v1_parses_nested_transitive_dependency_with_npm_style_path():
    packages = parse_lockfile(load("lockfile_v1_before.json"))
    # debug is nested under express in the v1 tree; the normalized path
    # should match npm's own node_modules/x/node_modules/y convention.
    assert "node_modules/express/node_modules/debug" in packages
    assert packages["node_modules/express/node_modules/debug"].name == "debug"


def test_v1_has_install_script_is_unknown_not_false():
    packages = parse_lockfile(load("lockfile_v1_before.json"))
    # v1 lockfiles never record this; must be None, not a false negative.
    assert packages["node_modules/lodash"].has_install_script is None


def test_v2_parses_flat_packages_map():
    packages = parse_lockfile(load("lockfile_v2_before.json"))
    assert "node_modules/lodash" in packages
    assert "node_modules/express" in packages
    assert packages["node_modules/express"].has_install_script is False


def test_v2_excludes_the_project_root_entry():
    packages = parse_lockfile(load("lockfile_v2_before.json"))
    assert "" not in packages


def test_v2_handles_scoped_package_names():
    packages = parse_lockfile(load("lockfile_v2_before.json"))
    assert "node_modules/@babel/core" in packages
    assert packages["node_modules/@babel/core"].name == "@babel/core"
    assert packages["node_modules/@babel/core"].dev is True


def test_v2_ignores_legacy_dependencies_tree_and_uses_packages_map():
    # The v2 fixture's legacy "dependencies" block has stale versions;
    # the parser must prefer "packages", which is what npm 7/8 actually uses.
    packages = parse_lockfile(load("lockfile_v2_after.json"))
    assert packages["node_modules/express"].version == "4.30.2"


def test_v3_parses_flat_packages_map_with_no_legacy_tree():
    data = load("lockfile_v3_before.json")
    assert "dependencies" not in data  # confirms the fixture is genuinely v3-shaped
    packages = parse_lockfile(data)
    assert packages["node_modules/mypkg"].version == "2.0.0"


def test_v3_has_install_script_defaults_to_false_when_absent():
    packages = parse_lockfile(load("lockfile_v3_before.json"))
    assert packages["node_modules/mypkg"].has_install_script is False


def test_unknown_lockfile_version_falls_back_to_v1_tree_parsing():
    data = {"lockfileVersion": 1, "dependencies": {"foo": {"version": "1.0.0"}}}
    packages = parse_lockfile(data)
    assert "node_modules/foo" in packages


def test_v1_malformed_entries_are_skipped_without_crashing():
    data = {
        "lockfileVersion": 1,
        "dependencies": {
            "good": {"version": "1.0.0"},
            "bad": "not-a-dict",
        },
    }
    packages = parse_lockfile(data)
    assert "node_modules/good" in packages
    assert "node_modules/bad" not in packages


def test_malformed_entries_are_skipped_without_crashing():
    data = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "root"},
            "node_modules/good": {"version": "1.0.0"},
            "node_modules/bad": "not-a-dict",
        },
    }
    packages = parse_lockfile(data)
    assert "node_modules/good" in packages
    assert "node_modules/bad" not in packages
