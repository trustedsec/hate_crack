"""Rules in Corporate Masks and the Rosetta mask attack (item 13)."""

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
