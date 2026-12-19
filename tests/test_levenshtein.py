from lockfile_json_scanner.levenshtein import levenshtein


def test_identical_strings_have_distance_zero():
    assert levenshtein("lodash", "lodash") == 0


def test_empty_vs_nonempty_equals_length():
    assert levenshtein("", "abc") == 3
    assert levenshtein("abc", "") == 3


def test_single_substitution():
    assert levenshtein("lodash", "1odash") == 1


def test_single_deletion():
    assert levenshtein("express", "expres") == 1


def test_single_insertion():
    assert levenshtein("request", "requestt") == 1


def test_real_typosquat_examples_match_distance_one():
    # These are exactly the examples lockfile_json_scanner is meant to catch.
    assert levenshtein("1odash", "lodash") == 1
    assert levenshtein("reqest", "request") == 1
    assert levenshtein("epress", "express") == 1


def test_unrelated_strings_have_larger_distance():
    assert levenshtein("lodash", "banana") > 2


def test_is_symmetric():
    assert levenshtein("kitten", "sitting") == levenshtein("sitting", "kitten")
