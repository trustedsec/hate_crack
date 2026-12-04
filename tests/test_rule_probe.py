"""hate_crack.rule_probe: does the configured hashcat run AN"STR" and NnXY?"""

import pytest

from hate_crack import hashcat_paths, rule_probe, rulegen
from tests._hashcat_oracle import HASHCAT_BIN, requires_hashcat, run_hashcat
from tests.test_rulegen_probed_ops import ACCEPTED, REJECTED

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


# The class is any zero-function A rule (A0"", Az""): validate_rule rejects a
# rule with no functions (a no-op duplicate of ":") while hashcat runs it.
# This is the one deliberate disagreement.
_DELIBERATE_DISAGREEMENTS = frozenset({'A0""'})


def _hashcat_runs_alone(rule, tmp_path):
    rule_file = tmp_path / "one.rule"
    rule_file.write_text(rule + "\n")
    word_file = tmp_path / "w.txt"
    word_file.write_text("password\n")
    proc = run_hashcat(
        [
            HASHCAT_BIN,
            "--stdout",
            "--potfile-disable",
            "-r",
            str(rule_file),
            str(word_file),
        ],
        ok_returncodes=tuple(range(256)) + (-1,),
        timeout=30,
    )
    return proc.returncode == 0 and "No valid rules left" not in (
        proc.stdout + proc.stderr
    )


@requires_hashcat
@pytest.mark.parametrize("rule", ACCEPTED + REJECTED)
def test_validate_rule_agrees_with_hashcat(rule, tmp_path):
    rule_probe.reset_cache()
    ops = rule_probe.supported_rule_ops(HASHCAT_BIN)
    if ops != rule_probe.PROBED_OPS:
        pytest.skip(f"{HASHCAT_BIN} lacks {sorted(rule_probe.PROBED_OPS - ops)}")
    accepted = rulegen.validate_rule(rule, extra_ops=ops)
    runs = _hashcat_runs_alone(rule, tmp_path)
    if rule in _DELIBERATE_DISAGREEMENTS:
        assert accepted is False
        assert runs is True
    else:
        assert accepted is runs
