from lockfile_json_scanner.semver import compare, jump_kind, parse_version


def test_parse_simple_version():
    assert parse_version("4.17.21") == (4, 17, 21)


def test_parse_version_with_prerelease_suffix_keeps_numeric_prefix():
    assert parse_version("1.0.0-beta.1") == (1, 0, 0)


def test_parse_unparseable_version_returns_none():
    assert parse_version("not-a-version") is None
    assert parse_version("") is None
    assert parse_version(None) is None


def test_compare_upgrade_patch():
    assert compare("4.17.20", "4.17.21") == 1


def test_compare_downgrade():
    assert compare("4.17.21", "4.17.20") == -1


def test_compare_equal():
    assert compare("4.17.21", "4.17.21") == 0


def test_compare_returns_none_if_unparseable():
    assert compare("garbage", "4.17.21") is None


def test_jump_kind_major():
    assert jump_kind("3.0.0", "4.0.0") == "major"


def test_jump_kind_minor():
    assert jump_kind("4.17.21", "4.18.0") == "minor"


def test_jump_kind_patch():
    assert jump_kind("4.17.20", "4.17.21") == "patch"


def test_jump_kind_downgrade_takes_priority_over_major_minor_label():
    assert jump_kind("4.99.0", "4.17.21") == "downgrade"


def test_jump_kind_unchanged_returns_none():
    assert jump_kind("4.17.21", "4.17.21") is None
