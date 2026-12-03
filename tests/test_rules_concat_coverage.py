"""main._quick_dictionary_coverage and the label for --rules-concat chains."""

import pytest


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


def test_concat_chain_sets_the_flag(main_module):
    spec = main_module._quick_dictionary_coverage(
        "/h", "-r /r/a.rule -r /r/b.rule --rules-concat", ["/w"], False
    )
    assert spec.rule_files == ("/r/a.rule", "/r/b.rule")
    assert spec.rules_concat is True


def test_plain_chain_does_not(main_module):
    spec = main_module._quick_dictionary_coverage(
        "/h", "-r /r/a.rule -r /r/b.rule", ["/w"], False
    )
    assert spec.rules_concat is False


def test_label_shows_a_concatenation(main_module):
    spec = main_module._quick_dictionary_coverage(
        "/h", "-r /r/a.rule -r /r/b.rule --rules-concat", ["/w"], False
    )
    assert main_module._coverage_spec_label(spec) == "a.rule & b.rule"


def test_label_shows_a_chain(main_module):
    spec = main_module._quick_dictionary_coverage(
        "/h", "-r /r/a.rule -r /r/b.rule", ["/w"], False
    )
    assert main_module._coverage_spec_label(spec) == "a.rule + b.rule"
