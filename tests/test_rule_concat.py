"""hate_crack.rule_concat: joining rule files with hashcat --rules-concat."""

import re

from hate_crack import hashcat_paths, rule_concat

HELP = (
    "     --rules-concat              |      | Use the -r files as one list, "
    "not as a chain     |\n"
)


def _help(text):
    return lambda _bin, pattern: bool(re.search(pattern, text, re.MULTILINE))


def test_supports_rules_concat(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", _help(HELP))
    assert rule_concat.supports_rules_concat("hashcat") is True


def test_supports_rules_concat_false(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", _help("  -r, --rules-file\n"))
    assert rule_concat.supports_rules_concat("hashcat") is False


def test_supported_joins_into_one_chain():
    assert rule_concat.chains_for(["/r/a.rule", "/r/b.rule"], True) == [
        "-r /r/a.rule -r /r/b.rule --rules-concat"
    ]


def test_unsupported_runs_each_file_on_its_own():
    assert rule_concat.chains_for(["/r/a.rule", "/r/b.rule"], False) == [
        "-r /r/a.rule",
        "-r /r/b.rule",
    ]


def test_a_single_file_needs_no_flag():
    assert rule_concat.chains_for(["/r/a.rule"], True) == ["-r /r/a.rule"]


def test_no_paths_yields_no_chains():
    assert rule_concat.chains_for([], True) == []
    assert rule_concat.chains_for([], False) == []
