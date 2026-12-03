"""hcatTable (menu 29) and its handler."""

from unittest.mock import MagicMock, patch

import pytest

from hate_crack import attack_coverage as ac
from hate_crack.attacks import table_crack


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


TABLES = [
    ("layouts/ru", "/t/layouts/ru.table"),
    ("leetspeak-common", "/t/leetspeak-common.table"),
    ("toggle", "/t/toggle.table"),
]


def _drive(answers, tmp_path, supported=True, tables=TABLES):
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n")
    ui = _ScriptedUI(answers)
    ctx = MagicMock()
    ctx.hcatHashType = "0"
    ctx.hcatHashFile = "/tmp/h.txt"
    ctx.hcatBin = "hashcat"
    ctx.hcatPath = ""
    ctx.hcatWordlists = str(tmp_path)
    ctx._resolve_wordlist_path.side_effect = lambda raw, base: str(tmp_path / raw)
    with (
        patch("hate_crack.attacks.get_ui", return_value=ui),
        patch("hate_crack.attacks._notify.prompt_notify_for_attack"),
        patch("hate_crack.attacks.table_attack.supports_table", return_value=supported),
        patch("hate_crack.attacks.table_attack.list_tables", return_value=tables),
    ):
        table_crack(ctx)
    return ctx, ui, str(wl)


class TestTableHandler:
    def test_unsupported_returns_without_asking(self, tmp_path):
        ctx, ui, _ = _drive([], tmp_path, supported=False)
        assert ui.prompts == []
        assert ui.warned
        ctx.hcatTable.assert_not_called()

    def test_numbered_tables_and_cap(self, tmp_path):
        ctx, _, wl = _drive(["wl.txt", "2,3", "8", "n"], tmp_path)
        ctx.hcatTable.assert_called_once_with(
            "0",
            "/tmp/h.txt",
            wl,
            ["/t/leetspeak-common.table", "/t/toggle.table"],
            cap=8,
            single=False,
            identity=True,
        )

    def test_layout_offers_identity_off_and_skips_single(self, tmp_path):
        ctx, ui, wl = _drive(["wl.txt", "layouts/ru", "", ""], tmp_path)
        kwargs = ctx.hcatTable.call_args.kwargs
        assert kwargs["identity"] is False
        assert kwargs["single"] is False
        assert kwargs["cap"] is None
        assert len(ui.prompts) == 4

    def test_missing_wordlist_aborts(self, tmp_path):
        ctx, ui, _ = _drive(["nope.txt"], tmp_path)
        ctx.hcatTable.assert_not_called()
        assert ui.warned

    def test_blank_wordlist_says_it_is_required(self, tmp_path):
        ctx, ui, _ = _drive([""], tmp_path)
        ctx.hcatTable.assert_not_called()
        assert ui.warned == ["\t[!] A wordlist is required."]

    def test_unknown_table_aborts(self, tmp_path):
        ctx, ui, _ = _drive(["wl.txt", "klingon"], tmp_path)
        ctx.hcatTable.assert_not_called()
        assert any("klingon" in w for w in ui.warned)

    def test_bad_cap_aborts(self, tmp_path):
        ctx, ui, _ = _drive(["wl.txt", "3", "lots"], tmp_path)
        ctx.hcatTable.assert_not_called()
        assert ui.warned

    def test_no_tables_found_says_so(self, tmp_path):
        ctx, ui, _ = _drive(["wl.txt", ""], tmp_path, tables=[])
        ctx.hcatTable.assert_not_called()

    def test_wordlist_prompt_installs_a_completer_rooted_at_the_library(self, tmp_path):
        # The wordlist prompt must install a tab-completer anchored to
        # hcatWordlists; a bare ask() leaves Tab dead, the symptom combipow
        # and the rule picker had.
        wl = tmp_path / "rockyou.txt"
        wl.write_text("password\n")
        ui = _ScriptedUI(["rockyou.txt", "1", "", ""])
        ctx = MagicMock()
        ctx.hcatHashType = "0"
        ctx.hcatHashFile = "/tmp/h.txt"
        ctx.hcatBin = "hashcat"
        ctx.hcatPath = ""
        ctx.hcatWordlists = str(tmp_path)
        ctx._resolve_wordlist_path.side_effect = lambda raw, base: str(tmp_path / raw)
        captured = {}
        with (
            patch("hate_crack.attacks.get_ui", return_value=ui),
            patch("hate_crack.attacks._notify.prompt_notify_for_attack"),
            patch("hate_crack.attacks.table_attack.supports_table", return_value=True),
            patch(
                "hate_crack.attacks.table_attack.list_tables",
                return_value=[("leet", str(tmp_path / "leet.table"))],
            ),
            patch(
                "hate_crack.attacks._configure_readline",
                side_effect=lambda c: captured.setdefault("completer", c),
            ),
        ):
            table_crack(ctx)
        completer = captured.get("completer")
        assert completer is not None, "no completer was installed for the wordlist"
        # The completer resolves a bare prefix against the wordlist library.
        assert completer("rock", 0) == str(wl)
