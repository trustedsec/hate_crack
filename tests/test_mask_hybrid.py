"""hate_crack.mask_hybrid: hashcat -a 12 (?w/?q) helpers."""

import re

import pytest

from hate_crack import hashcat_paths, mask_hybrid
from hate_crack.attack_coverage import read_entries


def _help(text):
    return lambda _bin, pattern: bool(re.search(pattern, text, re.MULTILINE))


@pytest.mark.parametrize(
    "line",
    [
        " 12 | Hybrid, the mask positions the word\n",
        " 12 | Hybrid, mask says where the word goes\n",
    ],
)
def test_supports_mask_hybrid_both_wordings(monkeypatch, line):
    monkeypatch.setattr(hashcat_paths, "help_mentions", _help(line))
    assert mask_hybrid.supports_mask_hybrid("hashcat") is True


def test_supports_mask_hybrid_false_on_7x(monkeypatch):
    monkeypatch.setattr(
        hashcat_paths, "help_mentions", _help("  7 | Hybrid Mask + Wordlist\n")
    )
    assert mask_hybrid.supports_mask_hybrid("hashcat") is False


@pytest.mark.parametrize(
    ("raw", "escaped"),
    [("?", "??"), (",", "\\,"), ("\\", "\\\\"), ("a-b", "a-b"), (" ", " ")],
)
def test_escape_hcmask_literal(raw, escaped):
    assert mask_hybrid.escape_hcmask_literal(raw) == escaped


def test_middle_lines_dedupes_and_escapes():
    assert mask_hybrid.middle_lines(["-", "2", ",", "-"]) == [
        "?w-?q",
        "?w2?q",
        "?w\\,?q",
    ]


def test_middle_lines_multi_character_separator_is_literal():
    assert mask_hybrid.middle_lines(["ab"]) == ["?wab?q"]


def test_middle_lines_drops_unusable_separators():
    assert mask_hybrid.middle_lines(["", "\n", "a\rb"]) == []


def test_thorough_lines_keep_the_legacy_order():
    """Plain first, then every left, every right, every both, as the -a 1
    loops ran them."""
    assert mask_hybrid.thorough_lines(["-", "!"]) == [
        "?w?q",
        "?w-?q",
        "?w!?q",
        "?w?q-",
        "?w?q!",
        "?w-?q-",
        "?w!?q!",
    ]


def test_write_hcmask_round_trips_through_read_entries(tmp_path):
    """Coverage reads the file back with read_entries; a trailing-space
    separator must survive both directions."""
    lines = mask_hybrid.thorough_lines([" ", "?", ","])
    path = tmp_path / "t.hcmask"
    mask_hybrid.write_hcmask(lines, str(path))
    assert read_entries(str(path)) == lines
