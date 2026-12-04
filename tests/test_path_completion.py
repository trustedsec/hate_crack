"""The one canonical path completer and its install/teardown context manager.

These replace four byte-identical inline ``path_completer`` copies plus the
``_wordlist_path_completer`` factory and ``_rule_select_file``'s bespoke
``rule_completer``. The single seam is where the completion anchor
(``base_dir``) is chosen, so a prompt can no longer silently default to the
current directory the way combipow, the rule analyzer, and the table attack
each did.
"""

from __future__ import annotations

import readline

import pytest

from hate_crack.cli import make_path_completer, path_completion


def _collect(completer, text):
    out = []
    state = 0
    while True:
        m = completer(text, state)
        if m is None:
            return out
        out.append(m)
        state += 1


@pytest.fixture
def library(tmp_path):
    (tmp_path / "rockyou.txt").write_text("a\n")
    (tmp_path / "rockyou.rule").write_text("l\n")
    (tmp_path / "best64.rule").write_text("u\n")
    (tmp_path / "sub").mkdir()
    return tmp_path


def test_empty_text_lists_the_base_dir(library):
    completer = make_path_completer(str(library))
    got = set(_collect(completer, ""))
    assert str(library / "rockyou.txt") in got
    assert str(library / "sub") + "/" in got  # directories get a trailing slash


def test_prefix_completes_within_the_base_dir(library):
    completer = make_path_completer(str(library))
    got = _collect(completer, "rock")
    assert set(got) == {str(library / "rockyou.txt"), str(library / "rockyou.rule")}


def test_absolute_path_ignores_the_base_dir(library, tmp_path):
    other = tmp_path.parent / "elsewhere_xyz.txt"
    other.write_text("x\n")
    try:
        completer = make_path_completer(str(library))
        got = _collect(completer, str(other)[:-5])  # "...elsewhere_xyz" prefix
        assert str(other) in got
    finally:
        other.unlink()


def test_file_filter_keeps_only_matching_files_but_all_dirs(library):
    completer = make_path_completer(str(library), file_filter=".rule")
    got = set(_collect(completer, ""))
    assert str(library / "rockyou.rule") in got
    assert str(library / "best64.rule") in got
    assert str(library / "rockyou.txt") not in got  # filtered out
    assert str(library / "sub") + "/" in got  # a directory is always walkable


def test_file_filter_still_completes_into_the_extension(library):
    completer = make_path_completer(str(library), file_filter=".rule")
    got = _collect(completer, "best64.r")
    assert got == [str(library / "best64.rule")]


def test_none_base_dir_completes_the_cwd(library, monkeypatch):
    monkeypatch.chdir(library)
    completer = make_path_completer(None)
    got = _collect(completer, "rocky")
    # cwd-relative completion strips the leading "./".
    assert "rockyou.txt" in got
    assert "rockyou.rule" in got


def test_context_manager_installs_then_restores(library):
    assert readline.get_completer() is None or callable(readline.get_completer())
    with path_completion(str(library)):
        assert callable(readline.get_completer())
    assert readline.get_completer() is None


def test_context_manager_restores_on_exception(library):
    with pytest.raises(RuntimeError):
        with path_completion(str(library)):
            raise RuntimeError("boom")
    assert readline.get_completer() is None


@pytest.fixture
def nested_rules(tmp_path):
    (tmp_path / "best64.rule").write_text("u\n")
    (tmp_path / "hybrid").mkdir()
    (tmp_path / "hybrid" / "prepend_s.rule").write_text("^s\n")
    (tmp_path / "hybrid" / "append_1.rule").write_text("$1\n")
    return tmp_path


def test_recurse_completes_a_bare_name_in_a_subdir(nested_rules):
    # The reported bug: `prepend_s` lives in hybrid/ and must complete by bare
    # basename for the rule-file pickers (hybrid / corporate masks / rosetta).
    completer = make_path_completer(
        str(nested_rules), file_filter=".rule", recurse=True
    )
    got = _collect(completer, "prepend_s")
    assert got == [str(nested_rules / "hybrid" / "prepend_s.rule")]


def test_recurse_still_completes_top_level_names(nested_rules):
    completer = make_path_completer(
        str(nested_rules), file_filter=".rule", recurse=True
    )
    got = _collect(completer, "best64")
    assert got == [str(nested_rules / "best64.rule")]


def test_recurse_empty_input_stays_top_level(nested_rules):
    # Empty input must NOT dump every nested file; it lists the top level only.
    completer = make_path_completer(
        str(nested_rules), file_filter=".rule", recurse=True
    )
    got = set(_collect(completer, ""))
    assert str(nested_rules / "best64.rule") in got
    assert str(nested_rules / "hybrid") + "/" in got
    assert str(nested_rules / "hybrid" / "prepend_s.rule") not in got


def test_non_recursive_does_not_find_nested(nested_rules):
    # The wordlist/table/combipow pickers stay one level deep (huge corpora).
    completer = make_path_completer(str(nested_rules), file_filter=".rule")
    got = _collect(completer, "prepend_s")
    assert got == []


def test_base_dir_is_a_required_argument():
    # No silent default: the anchor must be passed, even if it is None.
    with pytest.raises(TypeError):
        make_path_completer()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        path_completion()  # type: ignore[call-arg]
