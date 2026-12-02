"""Rules in Corporate Masks and the Rosetta mask attack (item 13)."""

import os
from unittest.mock import patch

import pytest

from hate_crack import attack_coverage as ac


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


def _rule(tmp_path, text="c\n"):
    path = tmp_path / "x.rule"
    path.write_text(text)
    return str(path)


def _corporate(main_module, tmp_path, rule_file, supported=True):
    masks = tmp_path / "masks"
    masks.mkdir(exist_ok=True)
    (masks / "corp_8.hcmask").write_text("?u?l?l?l?l?l?d?d\n")
    hashes = tmp_path / "h.txt"
    hashes.write_text("8846f7eaee8fb117ad06bdd830b7586c\n")
    with (
        patch.object(main_module, "_corporate_masks_dir", str(masks)),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", ""),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch.object(main_module, "_optimized_kernel_disabled", True),
        patch.object(main_module, "generate_session_id", return_value="sess"),
        patch(
            "hate_crack.main.mask_rules.supports_mask_rules",
            return_value=supported,
        ),
        patch.object(main_module, "_run_hcat_cmd") as run,
    ):
        main_module.hcatCorporateMasks("1000", str(hashes), 8, 8, rule_file=rule_file)
    return run


class TestCorporateMasksRules:
    def test_rule_file_and_its_key(self, main_module, tmp_path):
        rule = _rule(tmp_path)
        run = _corporate(main_module, tmp_path, rule)
        cmd = run.call_args.args[0]
        assert cmd[cmd.index("-r") + 1] == rule
        assert "--debug-mode" not in cmd
        assert run.call_args.kwargs["coverage"].variant == ac.rules_identity((rule,))

    def test_no_rule_keeps_todays_key(self, main_module, tmp_path):
        run = _corporate(main_module, tmp_path, None)
        assert "-r" not in run.call_args.args[0]
        assert run.call_args.kwargs["coverage"].variant == ""

    def test_unsupported_build_runs_without_the_rule(
        self, main_module, tmp_path, capsys
    ):
        run = _corporate(main_module, tmp_path, _rule(tmp_path), supported=False)
        assert "-r" not in run.call_args.args[0]
        assert run.call_args.kwargs["coverage"].variant == ""
        assert "rule" in capsys.readouterr().out.lower()

    def test_unidentifiable_rule_file_means_no_coverage(self, main_module, tmp_path):
        run = _corporate(main_module, tmp_path, _rule(tmp_path, text="\n"))
        assert "-r" in run.call_args.args[0]
        assert run.call_args.kwargs["coverage"] is None


def _rosetta(main_module, tmp_path, rule_file, supported=True):
    hashes = tmp_path / "h.txt"
    hashes.write_text("8846f7eaee8fb117ad06bdd830b7586c\n")
    with (
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", ""),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch.object(main_module, "_optimized_kernel_disabled", True),
        patch.object(main_module, "generate_session_id", return_value="sess"),
        patch.object(main_module.llm, "generate_masks", return_value=["?d?d?d?d"]),
        patch.object(main_module.llm, "offsite_destination_warning", return_value=None),
        patch.object(main_module, "_valid_hcmask", return_value=True),
        patch(
            "hate_crack.main.mask_rules.supports_mask_rules",
            return_value=supported,
        ),
        patch.object(main_module, "_run_hcat_cmd") as run,
    ):
        main_module.hcatRosettaMask("0", str(hashes), "pins", rule_file=rule_file)
    return run


class TestRosettaMaskRules:
    def test_rule_file_is_passed(self, main_module, tmp_path):
        rule = _rule(tmp_path)
        run = _rosetta(main_module, tmp_path, rule)
        cmd = run.call_args.args[0]
        assert cmd[cmd.index("-r") + 1] == rule

    def test_unsupported_build_drops_it(self, main_module, tmp_path):
        run = _rosetta(main_module, tmp_path, _rule(tmp_path), supported=False)
        assert "-r" not in run.call_args.args[0]

    def test_still_no_coverage(self, main_module, tmp_path):
        run = _rosetta(main_module, tmp_path, _rule(tmp_path))
        assert run.call_args.kwargs.get("coverage") is None


from unittest.mock import MagicMock  # noqa: E402

from hate_crack import attacks  # noqa: E402


class _ScriptedUI:
    def __init__(self, answers):
        self.answers = list(answers)
        self.prompts = []
        self.warned = []

    def ask(self, prompt="", **_kwargs):
        self.prompts.append(prompt)
        if not self.answers:
            raise AssertionError(f"unexpected prompt: {prompt!r}")
        return self.answers.pop(0)

    def say(self, *_a, **_k):
        pass

    success = error = say

    def warn(self, msg="", *_a, **_k):
        self.warned.append(msg)


def _handler_ctx(tmp_path):
    ctx = MagicMock()
    ctx.hcatHashType = "1000"
    ctx.hcatHashFile = "/tmp/h.txt"
    ctx.hcatBin = "hashcat"
    ctx.rulesDirectory = str(tmp_path)
    ctx.hcatHybridlist = ["/wl/r.txt"]
    ctx._resolve_wordlist_path.side_effect = lambda wl, _base: wl
    ctx.CORPORATE_MASK_MIN_LEN = 8
    ctx.CORPORATE_MASK_MAX_LEN = 14
    ctx.CORPORATE_MASK_DEFAULT_MAX_LEN = 10
    return ctx


def _drive(handler, tmp_path, answers, supported=True, menu_choice=None):
    (tmp_path / "x.rule").write_text("c\n")
    ui = _ScriptedUI(answers)
    ctx = _handler_ctx(tmp_path)
    with (
        patch("hate_crack.attacks.get_ui", return_value=ui),
        patch("hate_crack.attacks._notify.prompt_notify_for_attack"),
        patch(
            "hate_crack.attacks.mask_rules.supports_mask_rules",
            return_value=supported,
        ),
        patch("hate_crack.attacks.interactive_menu", return_value=menu_choice),
    ):
        handler(ctx)
    return ctx, ui


class TestPromptMaskRuleFile:
    def test_not_asked_without_support(self, tmp_path):
        ctx, ui = _drive(attacks.hybrid_crack, tmp_path, [""], supported=False)
        ctx.hcatHybrid.assert_called_once_with("1000", "/tmp/h.txt", ["/wl/r.txt"])
        assert len(ui.prompts) == 1

    def test_hybrid_blank_means_no_rule(self, tmp_path):
        ctx, _ = _drive(attacks.hybrid_crack, tmp_path, ["", ""])
        ctx.hcatHybrid.assert_called_once_with("1000", "/tmp/h.txt", ["/wl/r.txt"])

    def test_hybrid_rule_name_resolves_in_rules_directory(self, tmp_path):
        ctx, _ = _drive(attacks.hybrid_crack, tmp_path, ["", "x.rule"])
        ctx.hcatHybrid.assert_called_once_with(
            "1000", "/tmp/h.txt", ["/wl/r.txt"], rule_file=str(tmp_path / "x.rule")
        )

    def test_cwd_relative_rule_resolves_against_cwd(self, tmp_path, monkeypatch):
        # The completer offers ./ and ../ paths; those mean the cwd, not the
        # rules directory.
        work = tmp_path / "work"
        work.mkdir()
        (work / "y.rule").write_text("c\n")
        monkeypatch.chdir(work)
        ctx, ui = _drive(attacks.hybrid_crack, tmp_path, ["", "./y.rule"])
        kwargs = ctx.hcatHybrid.call_args.kwargs
        assert os.path.samefile(kwargs["rule_file"], work / "y.rule")
        assert not ui.warned

    def test_rules_directory_wins_over_cwd(self, tmp_path, monkeypatch):
        work = tmp_path / "work"
        work.mkdir()
        (work / "x.rule").write_text("l\n")
        monkeypatch.chdir(work)
        ctx, _ = _drive(attacks.hybrid_crack, tmp_path, ["", "x.rule"])
        assert ctx.hcatHybrid.call_args.kwargs["rule_file"] == str(tmp_path / "x.rule")

    def test_missing_rule_warns_and_runs_without(self, tmp_path):
        ctx, ui = _drive(attacks.hybrid_crack, tmp_path, ["", "nope.rule"])
        ctx.hcatHybrid.assert_called_once_with("1000", "/tmp/h.txt", ["/wl/r.txt"])
        assert any("nope.rule" in w for w in ui.warned)

    def test_corporate_passes_the_rule(self, tmp_path):
        ctx, _ = _drive(attacks.corporate_masks_crack, tmp_path, ["", "", "x.rule"])
        ctx.hcatCorporateMasks.assert_called_once_with(
            "1000", "/tmp/h.txt", 8, 10, rule_file=str(tmp_path / "x.rule")
        )

    def test_rosetta_mask_passes_the_rule(self, tmp_path):
        ctx, _ = _drive(
            attacks.rosetta_attack,
            tmp_path,
            ["pins", "x.rule"],
            menu_choice="4",
        )
        ctx.hcatRosettaMask.assert_called_once_with(
            "1000", "/tmp/h.txt", "pins", rule_file=str(tmp_path / "x.rule")
        )
