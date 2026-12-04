"""Menu option 98 displays README.md followed by CHANGELOG.md."""

import importlib

from hate_crack.menu_registry import MAIN_MENU


def _main():
    # Resolve at call time: other tests delete and reload hate_crack.main, so a
    # module bound at collection time can be a stale copy.
    return importlib.import_module("hate_crack.main")


class _Recorder:
    def __init__(self):
        self.said = []
        self.warned = []

    def say(self, text):
        self.said.append(text)

    def warn(self, text):
        self.warned.append(text)


def test_menu_label_names_both_files():
    labels = {action.key: action.label for action in MAIN_MENU}
    assert labels["98"] == "Display README/CHANGELOG"


def test_show_readme_prints_readme_then_changelog(tmp_path, monkeypatch):
    (tmp_path / "README.md").write_text("readme body\n")
    (tmp_path / "CHANGELOG.md").write_text("changelog body\n")
    ui = _Recorder()
    main = _main()
    monkeypatch.setattr(main, "hate_path", str(tmp_path))
    monkeypatch.setattr(main, "get_ui", lambda: ui)

    main.show_readme()

    output = "\n".join(ui.said)
    assert "readme body" in output
    assert "changelog body" in output
    assert output.index("readme body") < output.index("changelog body")
    assert ui.warned == []


def test_show_readme_warns_on_missing_file(tmp_path, monkeypatch):
    (tmp_path / "README.md").write_text("readme body\n")
    ui = _Recorder()
    main = _main()
    monkeypatch.setattr(main, "hate_path", str(tmp_path))
    monkeypatch.setattr(main, "get_ui", lambda: ui)

    main.show_readme()

    assert "readme body" in "\n".join(ui.said)
    assert any("CHANGELOG.md" in w for w in ui.warned)
