"""Tests for the Association attack (menu 28): hcatAssociation and its handler."""

import os
from unittest.mock import patch

import pytest


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


class _ScriptedUI:
    def __init__(self, answers):
        self.answers = list(answers)
        self.prompts = []
        self.said = []
        self.warned = []
        self.errors = []

    def ask(self, prompt="", **_kwargs):
        self.prompts.append(prompt)
        if not self.answers:
            raise AssertionError(f"unexpected prompt: {prompt!r}")
        return self.answers.pop(0)

    def say(self, msg="", *_a, **_k):
        self.said.append(msg)

    def warn(self, msg="", *_a, **_k):
        self.warned.append(msg)

    def error(self, msg="", *_a, **_k):
        self.errors.append(msg)

    success = say


def _run(
    main_module,
    tmp_path,
    hash_type="5600",
    lines=("alice::CORP:11:22:33",),
    supported=True,
    run_error=None,
    **kwargs,
):
    hashes = tmp_path / "h.txt"
    hashes.write_text("".join(f"{line}\n" for line in lines))
    ui = _ScriptedUI([])
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = list(cmd)
        seen["kw"] = kw
        target = cmd[3]
        seen["target_text"] = open(target).read() if os.path.exists(target) else None
        if run_error is not None:
            raise run_error

    with (
        patch(
            "hate_crack.main.association.supports_association",
            return_value=supported,
        ),
        patch("hate_crack.main._run_hcat_cmd", side_effect=fake_run) as run,
        patch("hate_crack.main.get_ui", return_value=ui),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", "--force"),
        patch.object(main_module, "hcatPotfilePath", "/tmp/pot"),
        patch.object(main_module, "hcatUsernamePrefix", False),
        patch.object(main_module, "generate_session_id", return_value="sess"),
    ):
        try:
            result = main_module.hcatAssociation(hash_type, str(hashes), **kwargs)
        except RuntimeError:
            result = "raised"
    return result, run, ui, seen, hashes


class TestHcatAssociation:
    def test_extract_mode_runs_against_a_prefixed_copy(self, main_module, tmp_path):
        result, run, _, seen, hashes = _run(main_module, tmp_path)
        assert result is True
        cmd = seen["cmd"]
        assert cmd[:4] == ["hashcat", "-m", "5600", f"{hashes}.assoc"]
        a = cmd.index("-a")
        assert cmd[a : a + 3] == ["-a", "9", "phases=words,rules"]
        assert cmd[cmd.index("-o") + 1] == f"{hashes}.out"
        assert seen["target_text"] == "alice:alice::CORP:11:22:33\n"

    def test_copy_is_removed_afterwards(self, main_module, tmp_path):
        _, _, _, _, hashes = _run(main_module, tmp_path)
        assert not os.path.exists(f"{hashes}.assoc")

    def test_copy_is_removed_when_the_run_raises(self, main_module, tmp_path):
        result, _, _, _, hashes = _run(
            main_module, tmp_path, run_error=RuntimeError("boom")
        )
        assert result == "raised"
        assert not os.path.exists(f"{hashes}.assoc")

    def test_no_potfile_path_and_no_coverage(self, main_module, tmp_path):
        _, _, _, seen, hashes = _run(main_module, tmp_path)
        assert not any(arg.startswith("--potfile-path") for arg in seen["cmd"])
        assert seen["kw"]["attack_name"] == "Association"
        assert seen["kw"]["hash_file"] == str(hashes)
        assert seen["kw"].get("coverage") is None

    def test_native_mode_uses_the_hash_file(self, main_module, tmp_path):
        _, _, _, seen, hashes = _run(
            main_module, tmp_path, hash_type="22000", lines=("WPA*02*aa*bb*cc",)
        )
        assert seen["cmd"][3] == str(hashes)

    def test_rule_settings_pass_through(self, main_module, tmp_path):
        _, _, _, seen, _ = _run(
            main_module,
            tmp_path,
            phases=("words", "rules"),
            rule_file="/r/x.rule",
            rule_max=300,
        )
        a = seen["cmd"].index("-a")
        assert seen["cmd"][a + 2 : a + 5] == [
            "phases=words,rules",
            "rules.rulefile=/r/x.rule",
            "rules.rulemax=300",
        ]

    def test_unsalted_mode_is_refused(self, main_module, tmp_path):
        result, run, ui, _, _ = _run(
            main_module, tmp_path, hash_type="1000", lines=("8846f7ea",)
        )
        assert result is False
        run.assert_not_called()
        assert any("unsalted" in e for e in ui.errors)

    def test_unsupported_build_is_refused(self, main_module, tmp_path):
        result, run, ui, _, _ = _run(main_module, tmp_path, supported=False)
        assert result is False
        run.assert_not_called()
        assert any("2026-09-12" in e for e in ui.errors)

    def test_bad_phase_is_refused(self, main_module, tmp_path):
        result, run, ui, _, _ = _run(main_module, tmp_path, phases=("bogus",))
        assert result is False
        run.assert_not_called()
        assert any("bogus" in e for e in ui.errors)

    def test_no_usernames_is_refused(self, main_module, tmp_path):
        result, run, ui, _, hashes = _run(
            main_module, tmp_path, hash_type="5500", lines=("::5V4T:ada0:0556",)
        )
        assert result is False
        run.assert_not_called()
        assert ui.errors
        assert not os.path.exists(f"{hashes}.assoc")

    def test_skipped_lines_are_reported(self, main_module, tmp_path):
        _, _, ui, _, _ = _run(
            main_module,
            tmp_path,
            hash_type="5500",
            lines=("bob::CORP:aa:bb:cc", "::5V4T:ada0:0556"),
        )
        assert any("1 hash" in w for w in ui.warned)


def test_brain_is_never_added_to_association(main_module):
    """hashcat refuses --brain-client with -a 9 (exit 254)."""
    assert 9 in main_module._BRAIN_REFUSED_ATTACK_MODES
