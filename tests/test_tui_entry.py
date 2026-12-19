"""The `hate_crack tui` entry point: parsing, dispatch, and the lazy import."""

from __future__ import annotations

import os
import subprocess
import sys
from unittest.mock import patch

import pytest

import hate_crack.main  # noqa: F401  (ensures the module is loaded)
from tests.test_ui_startup_wiring import _MAIN_WRITTEN_GLOBALS


def _hc():
    """The live module: other tests may have reloaded it since collection."""
    return sys.modules["hate_crack.main"]


def _snapshot_globals(monkeypatch):
    for name in _MAIN_WRITTEN_GLOBALS:
        if hasattr(_hc(), name):
            monkeypatch.setattr(_hc(), name, getattr(_hc(), name))
        else:
            monkeypatch.setattr(_hc(), name, None, raising=False)
            monkeypatch.delattr(_hc(), name)


def _hashfile(tmp_path, name="x.nt"):
    path = tmp_path / name
    path.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n")
    (tmp_path / (name + ".out")).write_text("")  # skip the potfile show run
    return path


def _drive(monkeypatch, tmp_path, argv):
    _snapshot_globals(monkeypatch)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(_hc().sys, "argv", ["hate_crack.py", *argv])
    with pytest.raises(SystemExit) as exc:
        _hc().main()
    return exc.value.code


def test_tui_subcommand_parses(monkeypatch, tmp_path):
    seen = {}

    def fake(hashfile, hashtype, coverage_text):
        seen["args"] = (hashfile, hashtype, coverage_text)
        return 0

    path = _hashfile(tmp_path)
    with patch("hate_crack.tui.run_tui", fake):
        code = _drive(monkeypatch, tmp_path, ["tui", str(path), "0"])
    assert code == 0
    assert seen["args"][0].endswith("x.nt")
    assert seen["args"][1] == "0"


def test_tui_dispatch_uses_preprocessed_hashfile(monkeypatch, tmp_path):
    seen = {}
    # username:hash form makes main() derive <file>.nt before the dispatch.
    path = tmp_path / "users.txt"
    path.write_text("alice:5f4dcc3b5aa765d61d8327deb882cf99\n")
    (tmp_path / "users.txt.nt.out").write_text("")

    def fake(hashfile, hashtype, coverage_text):
        seen["args"] = (hashfile, hashtype)
        return 7

    with patch("hate_crack.tui.run_tui", fake):
        code = _drive(monkeypatch, tmp_path, ["tui", str(path), "1000"])
    assert code == 7
    assert seen["args"][0].endswith("users.txt.nt")
    assert seen["args"][1] == "1000"
    assert not _hc().non_interactive


def _drop_tui_modules(monkeypatch):
    """Forget every cached textual and TUI module so the next import is real."""
    for name in list(sys.modules):
        if name == "textual" or name.startswith(("textual.", "hate_crack.tui.")):
            if name != "hate_crack.tui.__main__":
                monkeypatch.delitem(sys.modules, name)


def test_missing_textual_exits_1_with_hint(monkeypatch, capsys):
    from hate_crack.tui import run_tui

    _drop_tui_modules(monkeypatch)
    monkeypatch.setitem(sys.modules, "textual", None)  # import textual -> ImportError
    assert run_tui("h.txt", "1000", "") == 1
    assert "needs the tui extra" in capsys.readouterr().out


def test_non_textual_import_error_propagates(monkeypatch):
    import builtins

    from hate_crack.tui import run_tui

    _drop_tui_modules(monkeypatch)
    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "hate_crack.tui.runner":
            raise ImportError("our own bug", name="hate_crack.tui.runner")
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(ImportError, match="our own bug"):
        run_tui("h.txt", "1000", "")


def test_scripted_run_never_checks_for_updates(monkeypatch, tmp_path):
    path = _hashfile(tmp_path)
    wordlist = tmp_path / "w"
    wordlist.write_text("a\n")
    calls = []
    monkeypatch.setattr(_hc(), "SKIP_INIT", False)
    monkeypatch.setattr(_hc(), "check_for_updates_enabled", True)
    monkeypatch.setattr(_hc(), "check_for_updates", lambda: calls.append(1))
    monkeypatch.setattr(_hc(), "hcatQuickDictionary", lambda *a, **k: None)
    _drive(
        monkeypatch,
        tmp_path,
        ["quick", str(path), "1000", "--wordlist", str(wordlist)],
    )
    assert calls == []


def test_tui_parent_still_checks_for_updates(monkeypatch, tmp_path):
    path = _hashfile(tmp_path)
    calls = []
    monkeypatch.setattr(_hc(), "SKIP_INIT", False)
    monkeypatch.setattr(_hc(), "check_for_updates_enabled", True)
    monkeypatch.setattr(_hc(), "check_for_updates", lambda: calls.append(1))
    with patch("hate_crack.tui.run_tui", lambda *a: 0):
        _drive(monkeypatch, tmp_path, ["tui", str(path), "0"])
    assert calls == [1]


def test_rich_menu_never_imports_textual():
    env = dict(os.environ, HATE_CRACK_SKIP_INIT="1")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import hate_crack.main, sys; assert 'textual' not in sys.modules",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr


def test_scripted_child_does_not_rederive_nt_file(monkeypatch, tmp_path):
    path = _hashfile(tmp_path)
    seen = {}

    def fake_quick(*args, **kwargs):
        seen["args"] = args

    monkeypatch.setattr(_hc(), "hcatQuickDictionary", fake_quick)
    wordlist = tmp_path / "w"
    wordlist.write_text("a\n")
    code = _drive(
        monkeypatch, tmp_path, ["quick", str(path), "1000", "--wordlist", str(wordlist)]
    )
    assert code in (0, None)
    assert seen["args"][1].endswith("x.nt")
    assert not (tmp_path / "x.nt.nt").exists()


def test_console_script_inserts_tui(monkeypatch):
    from hate_crack.tui import __main__ as tui_main

    seen = {}
    monkeypatch.setattr(tui_main.sys, "argv", ["hate_crack-tui", "h.txt", "1000"])
    monkeypatch.setattr(
        tui_main, "_main", lambda: seen.setdefault("argv", list(sys.argv)) and None
    )
    assert tui_main.main() == 0
    assert seen["argv"] == ["hate_crack-tui", "tui", "h.txt", "1000"]
