"""Manual coverage reset: CLI `coverage reset` and menu 85 option 4."""

import types
from unittest.mock import patch

import pytest

from hate_crack import attack_coverage as ac
from hate_crack import menu as menu_module
from hate_crack.coverage_store import NO_WORDLIST, RESET_ATTACK


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def hashes(tmp_path):
    path = tmp_path / "target.txt"
    path.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    return str(path)


@pytest.fixture
def store(hashes):
    ac.reset_store()
    ac.clear_target_memo()
    s = ac.get_store(hashes)
    yield s
    ac.reset_store()
    ac.clear_target_memo()


def _seed(store, target):
    store.record(
        target=target,
        kind="rule",
        variant="",
        attack="Dictionary",
        wordlist_ids=(),
        rows=[(NO_WORDLIST, ac.entry_hash("rule", e)) for e in ("a", "b")],
    )
    store.log_run(target, attack="PRINCE")


def _covered(store, target):
    hashes = [ac.entry_hash("rule", e) for e in ("a", "b")]
    return store.covered(target, NO_WORDLIST, "", "rule", hashes)


def _args(**kw):
    return types.SimpleNamespace(**kw)


def test_reset_asks_first(main_module, store, hashes, capsys):
    target = ac.target_id(hashes)
    _seed(store, target)
    with patch("builtins.input", lambda *a: "n"):
        code = main_module._run_coverage_command(
            _args(coverage_command="reset", hashfile=hashes, yes=False)
        )
    assert code == 0
    assert "Left unchanged" in capsys.readouterr().out
    assert len(_covered(store, target)) == 2


def test_reset_yes_drops_coverage_and_keeps_generator_history(
    main_module, store, hashes, capsys
):
    target = ac.target_id(hashes)
    _seed(store, target)

    def explode(*a, **kw):
        raise AssertionError("--yes must not prompt")

    with patch("builtins.input", explode):
        code = main_module._run_coverage_command(
            _args(coverage_command="reset", hashfile=hashes, yes=True)
        )
    assert code == 0
    assert "Dropped 2" in capsys.readouterr().out
    assert _covered(store, target) == set()
    assert [row[0] for row in store.history(target)] == ["PRINCE", RESET_ATTACK]


def test_reset_end_to_end_through_main(main_module, store, hashes, monkeypatch):
    target = ac.target_id(hashes)
    _seed(store, target)
    monkeypatch.setattr(
        main_module.sys,
        "argv",
        ["hate_crack", "coverage", "reset", "--hashfile", hashes, "--yes"],
    )
    with pytest.raises(SystemExit) as excinfo:
        main_module.main()
    assert excinfo.value.code == 0
    assert _covered(store, target) == set()


def test_menu_option_4_resets_after_confirmation(
    main_module, store, hashes, monkeypatch, capsys
):
    target = ac.target_id(hashes)
    _seed(store, target)
    choices = iter(["4", "99"])
    monkeypatch.setattr(
        menu_module, "interactive_menu", lambda items, title=None, **kw: next(choices)
    )
    monkeypatch.setattr(main_module, "hcatHashFile", hashes)
    with patch("builtins.input", lambda *a: "y"):
        main_module.coverage_submenu()
    assert _covered(store, target) == set()
    assert "Dropped 2" in capsys.readouterr().out


def test_no_subcommand_message_lists_reset(main_module, store, hashes, capsys):
    main_module._run_coverage_command(_args(coverage_command=None, hashfile=hashes))
    assert "reset" in capsys.readouterr().out
