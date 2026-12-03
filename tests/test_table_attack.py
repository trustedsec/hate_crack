"""hate_crack.table_attack: helpers for hashcat's table attack (-a 5)."""

import hashlib
import os
import re

import pytest

from hate_crack import hashcat_paths, table_attack


def _help(text):
    return lambda _bin, pattern: bool(re.search(pattern, text, re.MULTILINE))


@pytest.mark.parametrize(
    "line",
    [
        "  5 | Table, each token is replaced from a table\n",
        "  5 | Table, a table says what each character may become\n",
    ],
)
def test_supports_table(monkeypatch, line):
    monkeypatch.setattr(hashcat_paths, "help_mentions", _help(line))
    assert table_attack.supports_table("hashcat") is True


def test_supports_table_false(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", _help("  6 | Hybrid\n"))
    assert table_attack.supports_table("hashcat") is False


def test_search_dirs_use_the_tables_folder(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    dirs = table_attack.table_search_dirs("", str(tmp_path / "hc"))
    assert dirs[0] == str(tmp_path / "hc" / "tables")
    assert all(d.endswith("tables") for d in dirs)


def _tree(root):
    (root / "layouts").mkdir(parents=True)
    (root / "toggle.table").write_text("a\tA\n")
    (root / "leetspeak-common.table").write_text("a\t4\n")
    (root / "notes.txt").write_text("")
    (root / "layouts" / "ru.table").write_text("f\tа\n")
    (root / "layouts" / "ru-reverse.table").write_text("а\tf\n")
    return root


def test_list_tables_includes_layouts(tmp_path):
    root = _tree(tmp_path / "a")
    got = table_attack.list_tables([str(root), str(tmp_path / "missing")])
    assert got == [
        ("layouts/ru", str(root / "layouts" / "ru.table")),
        ("layouts/ru-reverse", str(root / "layouts" / "ru-reverse.table")),
        ("leetspeak-common", str(root / "leetspeak-common.table")),
        ("toggle", str(root / "toggle.table")),
    ]


def test_list_tables_first_directory_wins(tmp_path):
    a = _tree(tmp_path / "a")
    b = _tree(tmp_path / "b")
    got = dict(table_attack.list_tables([str(a), str(b)]))
    assert got["toggle"] == str(a / "toggle.table")


def test_resolve_table(tmp_path):
    tables = [("toggle", "/t/toggle.table"), ("layouts/ru", "/t/layouts/ru.table")]
    own = tmp_path / "mine.table"
    own.write_text("a\t@\n")
    assert table_attack.resolve_table("toggle", tables) == "/t/toggle.table"
    assert table_attack.resolve_table("toggle.table", tables) == "/t/toggle.table"
    assert table_attack.resolve_table("layouts/ru", tables) == "/t/layouts/ru.table"
    assert table_attack.resolve_table(str(own), tables) == str(own)
    assert table_attack.resolve_table("nope", tables) is None


def test_is_layout():
    assert table_attack.is_layout("layouts/ru")
    assert table_attack.is_layout("/usr/share/doc/hashcat/tables/layouts/de.table")
    assert not table_attack.is_layout("toggle")


def test_build_settings_defaults_are_empty():
    assert table_attack.build_settings() == []


def test_build_settings_all():
    assert table_attack.build_settings(
        cap=8, single=True, template=True, maxperm=0
    ) == ["cap=8", "single=1", "template=1", "maxperm=0"]


def test_build_settings_identity_off():
    assert table_attack.build_settings(identity=False) == ["identity=0"]


@pytest.mark.parametrize(
    ("kwargs", "needle"),
    [
        ({"identity": False, "single": True}, "single"),
        ({"cap": -1}, "cap"),
        ({"maxperm": -1}, "maxperm"),
    ],
)
def test_build_settings_rejects(kwargs, needle):
    with pytest.raises(ValueError, match=needle):
        table_attack.build_settings(**kwargs)


def test_coverage_variant_follows_content_and_settings(tmp_path):
    t = tmp_path / "a.table"
    t.write_text("a\t4\n")
    first = table_attack.coverage_variant([str(t)], ["cap=8"])
    digest = hashlib.sha256(b"a\t4\n").hexdigest()
    assert first == f"table:{digest}|cap=8"
    assert table_attack.coverage_variant([str(t)], ["cap=4"]) != first
    t.write_text("a\t@\n")
    assert table_attack.coverage_variant([str(t)], ["cap=8"]) != first


def test_coverage_variant_none_for_unreadable_table(tmp_path):
    assert table_attack.coverage_variant([str(tmp_path / "missing")], []) is None


def test_coverage_variant_is_order_sensitive(tmp_path):
    a = tmp_path / "a.table"
    a.write_text("a\t4\n")
    b = tmp_path / "b.table"
    b.write_text("a\t@\n")
    assert table_attack.coverage_variant(
        [str(a), str(b)], []
    ) != table_attack.coverage_variant([str(b), str(a)], [])
    assert os.path.exists(a)
