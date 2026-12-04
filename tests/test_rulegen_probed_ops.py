"""validate_rule with the probed rule functions AN"STR" and NnXY.

Every accept/reject case below was checked against hashcat v8.0.0-255 --stdout
on 2026-11-27 (see the plan's Verified facts); validate_rule must agree with
the binary on each, except a zero-function rule such as `A0""`, which
hashcat runs as a no-op and validate_rule rejects.
"""

import pytest

from hate_crack import rule_probe, rulegen

BOTH = frozenset({"A", "N"})

ACCEPTED = [
    'A0"abc"',
    'Az"2025"',
    'c Az"2025"',
    'cAz"2025"',
    'A3/a"b/',  # any delimiter; a quote is then an ordinary byte
    'AZ"x"',  # one byte at index 35 is the last addressable slot
    'AY"xy"',
    'A0"a\\x41b"',  # escapes decode inside STR
    'A\\x30"x"',  # ...and in the position
    'A0""$1',  # an empty string is zero functions, legal beside others
    'A0"' + "a" * 31 + '"',  # 31 bytes = 31 functions
    'Az"' + "a" * 31 + '"',
    "$1" * 29 + 'Az"ab"',  # 29 + 2 = 31
    "N0sS",
    "N1a@",
    "N0a@",
    "NZsS",
    'N0s"',
]

REJECTED = [
    'AZ"xy"',  # last byte would land at index 36
    'Ap"x"',  # position outside 0-9A-Z and not z
    'A-"x"',
    'A3"x',  # never closed
    'Az"ab',
    "A",
    "A3",
    'A0"a\\x22b"',  # an escaped delimiter still closes STR, leaving b"
    'A0"' + "a" * 32 + '"',  # 32 functions
    'Az"' + "a" * 32 + '"',
    "$1" * 30 + 'Az"ab"',  # 32 functions
    'A0""',  # zero functions in total: not a rule
    "Nzab",  # z is not an occurrence count
    "Np12",
    "N0s",
    "N0",
    "N",
]


@pytest.mark.parametrize("rule", ACCEPTED)
def test_accepted_when_the_binary_runs_both(rule):
    assert rulegen.validate_rule(rule, extra_ops=BOTH) is True


@pytest.mark.parametrize("rule", REJECTED)
def test_rejected_even_when_the_binary_runs_both(rule):
    assert rulegen.validate_rule(rule, extra_ops=BOTH) is False


@pytest.mark.parametrize("rule", ['A0"abc"', 'Az"2025"', "N0sS", "N1a@"])
def test_rejected_by_default(rule):
    """Today's behavior: a 7.x or 8.0.0 hashcat drops these silently."""
    assert rulegen.validate_rule(rule) is False


def test_each_op_is_gated_separately():
    assert rulegen.validate_rule("N0sS", extra_ops={"A"}) is False
    assert rulegen.validate_rule('Az"1"', extra_ops={"N"}) is False
    assert rulegen.validate_rule('Az"1"', extra_ops={"A"}) is True
    assert rulegen.validate_rule("N0sS", extra_ops={"N"}) is True


def test_unknown_extra_ops_bless_nothing():
    assert rulegen.validate_rule("Q", extra_ops={"Q"}) is False
    assert rulegen.validate_rule("h", extra_ops={"h"}) is False


def test_n_is_not_in_the_unconditional_table():
    assert "N" not in rulegen.RULE_OP_ARGS
    assert "A" not in rulegen.RULE_OP_ARGS
    assert rulegen.PROBED_OP_ARGS == {"N": "pcc"}


def test_probe_and_validator_cover_the_same_ops():
    assert set(rulegen.PROBED_OP_ARGS) | {"A"} == set(rule_probe.PROBED_OPS)


def test_existing_rules_unchanged_by_extra_ops():
    for rule in ["c$2$0$2$5", "i3x", "sao", "T3", ":"]:
        assert rulegen.validate_rule(rule, extra_ops=BOTH) is True
    for rule in ["QQQ", "$", "Ta", "M"]:
        assert rulegen.validate_rule(rule, extra_ops=BOTH) is False


def test_insert_string_span():
    assert rulegen._insert_string_span('A0"abc"', 0) == (7, 3)
    assert rulegen._insert_string_span('cAz"12"$1', 1) == (7, 2)
    assert rulegen._insert_string_span('A0""', 0) == (4, 0)
    assert rulegen._insert_string_span('A0"a\\x41"', 0) == (9, 2)
    assert rulegen._insert_string_span('A0"ab', 0) is None
    assert rulegen._insert_string_span('AZ"xy"', 0) is None


def test_derive_still_never_emits_a_or_n():
    """Scope decision: derive's output must stay runnable on 7.x."""
    for pw in ["alpha", "Alpha2024!", "!!Delta-99", "zorp.tangle9", "12345"]:
        _, rule = rulegen.derive(pw)
        assert rulegen.validate_rule(rule) is True, pw


def test_extra_ops_entries_are_not_substring_matched():
    assert rulegen.validate_rule("N0sS", extra_ops=["AN"]) is False
    assert rulegen.validate_rule("N0sS", extra_ops=["N"]) is True
