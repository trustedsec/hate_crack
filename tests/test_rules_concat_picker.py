"""The interactive rule picker's & syntax (--rules-concat)."""

import os
from types import SimpleNamespace

import pytest

from hate_crack import attacks, rule_concat
from hate_crack.ui.plain import PlainUI


class _UI(PlainUI):
    def __init__(self, answers):
        self.answers = iter(answers)
        self.prompts = []
        self.warned = []

    def ask(self, prompt="", *, default="", choices=None):
        self.prompts.append(prompt)
        return next(self.answers)

    def warn(self, msg="", *_a, **_k):
        self.warned.append(msg)


@pytest.fixture
def ctx(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    for name in ("best64.rule", "d3ad0ne.rule"):
        (rules / name).write_text(":\n")
    return SimpleNamespace(
        rulesDirectory=str(rules),
        hcatBin="hashcat",
        list_rule_files=lambda d: ["best64.rule", "d3ad0ne.rule"],
    )


def _pick(ctx, monkeypatch, answer, supported):
    ui = _UI([answer])
    monkeypatch.setattr(attacks, "get_ui", lambda: ui)
    monkeypatch.setattr(rule_concat, "supports_rules_concat", lambda b: supported)
    return attacks._select_rules(ctx), ui


def test_amp_joins_into_one_concat_chain(ctx, monkeypatch):
    chains, _ = _pick(ctx, monkeypatch, "1&2", True)
    a = os.path.join(ctx.rulesDirectory, "best64.rule")
    b = os.path.join(ctx.rulesDirectory, "d3ad0ne.rule")
    assert chains == [f"-r {a} -r {b} --rules-concat"]


def test_amp_without_support_runs_each_file(ctx, monkeypatch):
    chains, ui = _pick(ctx, monkeypatch, "1&2", False)
    a = os.path.join(ctx.rulesDirectory, "best64.rule")
    b = os.path.join(ctx.rulesDirectory, "d3ad0ne.rule")
    assert chains == [f"-r {a}", f"-r {b}"]
    assert any("--rules-concat" in w for w in ui.warned)


def test_plus_still_chains(ctx, monkeypatch):
    chains, _ = _pick(ctx, monkeypatch, "1+2", True)
    a = os.path.join(ctx.rulesDirectory, "best64.rule")
    b = os.path.join(ctx.rulesDirectory, "d3ad0ne.rule")
    assert chains == [f" -r {a} -r {b}"]


def test_mixed_plus_and_amp_is_skipped_with_a_warning(ctx, monkeypatch):
    chains, ui = _pick(ctx, monkeypatch, "1+2&1,2", True)
    b = os.path.join(ctx.rulesDirectory, "d3ad0ne.rule")
    assert chains == [f"-r {b}"]
    assert any("both" in w for w in ui.warned)


def test_prompt_mentions_amp(ctx, monkeypatch):
    _, ui = _pick(ctx, monkeypatch, "1", True)
    assert "&" in ui.prompts[0]


def test_zero_piece_is_ignored_not_wrapped_to_last_file(ctx, monkeypatch):
    chains, ui = _pick(ctx, monkeypatch, "0&1", True)
    a = os.path.join(ctx.rulesDirectory, "best64.rule")
    assert chains == [f"-r {a}"]
    assert "--rules-concat" not in chains[0]
    assert any("'0'" in w for w in ui.warned)


def test_out_of_range_piece_is_ignored_with_a_warning(ctx, monkeypatch):
    chains, ui = _pick(ctx, monkeypatch, "1&9", True)
    a = os.path.join(ctx.rulesDirectory, "best64.rule")
    assert chains == [f"-r {a}"]
    assert any("'9'" in w for w in ui.warned)


def test_empty_piece_is_skipped_silently(ctx, monkeypatch):
    chains, ui = _pick(ctx, monkeypatch, "1&", True)
    a = os.path.join(ctx.rulesDirectory, "best64.rule")
    assert chains == [f"-r {a}"]
    assert ui.warned == []
