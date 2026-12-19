from lockfile_json_scanner.models import PackageInfo
from lockfile_json_scanner.snapshot import load_snapshot, save_snapshot, snapshot_path


def test_snapshot_path_sits_beside_the_lockfile(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    assert snapshot_path(str(lockfile)) == tmp_path / ".lockfile-json-scanner-snapshot.json"


def test_load_snapshot_returns_none_when_no_file_exists(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    assert load_snapshot(str(lockfile)) is None


def test_save_then_load_round_trips_package_info(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    original = {
        "node_modules/lodash": PackageInfo(
            path="node_modules/lodash", name="lodash", version="4.17.21",
            resolved="https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
            integrity="sha512-ABC", dev=False, has_install_script=False,
        ),
        "node_modules/@babel/core": PackageInfo(
            path="node_modules/@babel/core", name="@babel/core", version="7.22.0",
            resolved=None, integrity=None, dev=True, has_install_script=None,
        ),
    }
    save_snapshot(str(lockfile), original)
    loaded = load_snapshot(str(lockfile))

    assert loaded.keys() == original.keys()
    assert loaded["node_modules/lodash"] == original["node_modules/lodash"]
    assert loaded["node_modules/@babel/core"].has_install_script is None


def test_save_snapshot_overwrites_previous_snapshot(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    first = {"node_modules/a": PackageInfo(path="node_modules/a", name="a", version="1.0.0")}
    second = {"node_modules/b": PackageInfo(path="node_modules/b", name="b", version="1.0.0")}

    save_snapshot(str(lockfile), first)
    save_snapshot(str(lockfile), second)
    loaded = load_snapshot(str(lockfile))

    assert "node_modules/a" not in loaded
    assert "node_modules/b" in loaded
