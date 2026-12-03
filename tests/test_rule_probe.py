"""hate_crack.rule_probe: does the configured hashcat run AN"STR" and NnXY?"""

import pytest

from hate_crack import hashcat_paths, rule_probe

V8_ANSWERS = {'A3"xy"': "pasxysword", "N1sS": "pasSword"}


class _FakeStdoutProbe:
    """Records calls; answers True when the rule's known answer matches."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, hcat_bin, args, expected, rule=None):
        self.calls.append((hcat_bin, args, expected, rule))
        return self.answers.get(rule) == expected

    def cache_clear(self):
        pass


@pytest.fixture
def fake(monkeypatch):
    probe = _FakeStdoutProbe(V8_ANSWERS)
    monkeypatch.setattr(hashcat_paths, "stdout_probe", probe)
    return probe


def test_known_answers_are_the_verified_ones():
    assert rule_probe.PROBE_WORD == "password"
    assert rule_probe.KNOWN_ANSWERS == {
        "A": ('A3"xy"', "pasxysword"),
        "N": ("N1sS", "pasSword"),
    }
    assert rule_probe.PROBED_OPS == frozenset({"A", "N"})


def test_supported_when_the_probe_says_true(fake):
    assert rule_probe.supports_rule_op("/x/hashcat", "A") is True
    assert rule_probe.supports_rule_op("/x/hashcat", "N") is True


def test_call_shape(fake):
    rule_probe.supports_rule_op("/x/hashcat", "N")
    assert fake.calls == [("/x/hashcat", ("-a", "3", "password"), "pasSword", "N1sS")]


def test_unsupported_when_the_probe_says_false(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "stdout_probe", _FakeStdoutProbe({}))
    assert rule_probe.supports_rule_op("/x/hashcat", "A") is False
    assert rule_probe.supports_rule_op("/x/hashcat", "N") is False


def test_empty_binary_and_unknown_op_never_probe(fake):
    assert rule_probe.supports_rule_op("", "A") is False
    assert rule_probe.supports_rule_op("/x/hashcat", "Q") is False
    assert fake.calls == []


def test_supported_rule_ops_collects_the_passing_ops(monkeypatch):
    monkeypatch.setattr(
        hashcat_paths, "stdout_probe", _FakeStdoutProbe({"N1sS": "pasSword"})
    )
    assert rule_probe.supported_rule_ops("/x/hashcat") == frozenset({"N"})


def test_reset_cache_clears_hashcat_paths_caches(monkeypatch):
    cleared = []
    monkeypatch.setattr(hashcat_paths, "reset_help_cache", lambda: cleared.append(1))
    rule_probe.reset_cache()
    assert cleared == [1]
