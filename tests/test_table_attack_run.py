"""hcatTable (menu 29) and its handler."""

from unittest.mock import patch

import pytest

from hate_crack import attack_coverage as ac


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


class _ScriptedUI:
    def __init__(self, answers):
        self.answers = list(answers)
        self.prompts = []
        self.warned = []
        self.errors = []

    def ask(self, prompt="", **_kwargs):
        self.prompts.append(prompt)
        if not self.answers:
            raise AssertionError(f"unexpected prompt: {prompt!r}")
        return self.answers.pop(0)

    def say(self, *_a, **_k):
        pass

    success = say

    def warn(self, msg="", *_a, **_k):
        self.warned.append(msg)

    def error(self, msg="", *_a, **_k):
        self.errors.append(msg)


def _env(tmp_path):
    hashes = tmp_path / "h.txt"
    hashes.write_text("8846f7eaee8fb117ad06bdd830b7586c\n")
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n")
    leet = tmp_path / "leet.table"
    leet.write_text("a\t4\n")
    toggle = tmp_path / "toggle.table"
    toggle.write_text("a\tA\n")
    return str(hashes), str(wl), str(leet), str(toggle)


def _run(main_module, *args, supported=True, **kwargs):
    ui = _ScriptedUI([])
    with (
        patch("hate_crack.main.table_attack.supports_table", return_value=supported),
        patch("hate_crack.main._run_hcat_cmd") as run,
        patch("hate_crack.main.get_ui", return_value=ui),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", "--force"),
        patch.object(main_module, "hcatPotfilePath", "/tmp/pot"),
        patch.object(main_module, "generate_session_id", return_value="sess"),
    ):
        result = main_module.hcatTable(*args, **kwargs)
    return result, run, ui


class TestHcatTable:
    def test_command_shape(self, main_module, tmp_path):
        hashes, wl, leet, toggle = _env(tmp_path)
        result, run, _ = _run(main_module, "0", hashes, wl, [leet, toggle], cap=8)
        assert result is True
        cmd = run.call_args.args[0]
        assert cmd[:4] == ["hashcat", "-m", "0", hashes]
        a = cmd.index("-a")
        assert cmd[a : a + 6] == ["-a", "5", wl, leet, toggle, "cap=8"]
        assert cmd.index("--force") > a + 5
        assert "--potfile-path=/tmp/pot" in cmd
        assert cmd[cmd.index("-o") + 1] == f"{hashes}.out"
        assert "-O" not in cmd

    def test_coverage_keys_the_wordlist_under_the_table_variant(
        self, main_module, tmp_path
    ):
        hashes, wl, leet, _ = _env(tmp_path)
        _, run, _ = _run(main_module, "0", hashes, wl, [leet], cap=8)
        spec = run.call_args.kwargs["coverage"]
        assert spec.wordlists == (wl,)
        assert spec.hash_file == hashes
        assert spec.variant.startswith("table:")
        assert spec.variant.endswith("|cap=8")
        assert run.call_args.kwargs["attack_name"] == "Table"

    def test_a_repeat_is_covered_and_other_settings_are_not(
        self, main_module, tmp_path
    ):
        hashes, wl, leet, _ = _env(tmp_path)
        ac.reset_store()
        ac.clear_target_memo()
        try:
            _, run, _ = _run(main_module, "0", hashes, wl, [leet], cap=8)
            spec = run.call_args.kwargs["coverage"]
            plan = ac.plan_run(spec)
            ac.get_store(hashes).record(
                target=plan.target,
                kind=plan.kind,
                variant=plan.variant,
                attack="Table",
                wordlist_ids=plan.wordlist_ids,
                rows=plan.record_rows,
            )
            assert ac.plan_run(spec).skip
            _, run, _ = _run(main_module, "0", hashes, wl, [leet], cap=4)
            assert not ac.plan_run(run.call_args.kwargs["coverage"]).skip
        finally:
            ac.reset_store()
            ac.clear_target_memo()

    def test_unreadable_table_runs_without_coverage(self, main_module, tmp_path):
        hashes, wl, _, _ = _env(tmp_path)
        _, run, _ = _run(main_module, "0", hashes, wl, [str(tmp_path / "gone.table")])
        assert run.call_args.kwargs["coverage"] is None

    def test_unsupported_refuses(self, main_module, tmp_path):
        hashes, wl, leet, _ = _env(tmp_path)
        result, run, ui = _run(main_module, "0", hashes, wl, [leet], supported=False)
        assert result is False
        run.assert_not_called()
        assert any("5" in e for e in ui.errors)

    def test_bad_settings_refuse(self, main_module, tmp_path):
        hashes, wl, leet, _ = _env(tmp_path)
        result, run, ui = _run(
            main_module, "0", hashes, wl, [leet], single=True, identity=False
        )
        assert result is False
        run.assert_not_called()
        assert ui.errors

    def test_no_tables_refuses(self, main_module, tmp_path):
        hashes, wl, _, _ = _env(tmp_path)
        result, run, _ = _run(main_module, "0", hashes, wl, [])
        assert result is False
        run.assert_not_called()
