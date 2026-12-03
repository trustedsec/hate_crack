"""--cache-path reaches hashcat through the shared command helpers."""

import inspect
from unittest.mock import MagicMock, patch

import pytest

from hate_crack import hashcat_paths


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def supported(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda _bin, _pat: True)


def test_potfile_helper_appends_cache_path(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "hcatCachePath", "/mnt/hccache")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    cmd = ["hashcat", "-m", "1000"]
    main_module._append_potfile_arg(cmd)
    assert "--cache-path=/mnt/hccache" in cmd


def test_potfile_helper_appends_cache_path_without_potfile(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "hcatCachePath", "/mnt/hccache")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "/p/hashcat.potfile")
    cmd = ["hashcat"]
    main_module._append_potfile_arg(cmd, use_potfile_path=False)
    assert "--cache-path=/mnt/hccache" in cmd


def test_no_cache_flag_by_default(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    cmd = ["hashcat"]
    main_module._append_potfile_arg(cmd)
    assert not any(arg.startswith("--cache-path") for arg in cmd)


def test_show_passes_cache_path(main_module, monkeypatch, tmp_path):
    monkeypatch.setattr(main_module, "hcatCachePath", "/mnt/hccache")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    result = MagicMock(returncode=0, stdout=b"", stderr=b"")
    with patch("hate_crack.main.subprocess.run", return_value=result) as run:
        main_module._run_hashcat_show("1000", str(tmp_path / "h"), str(tmp_path / "o"))
    assert "--cache-path=/mnt/hccache" in run.call_args[0][0]


def test_configure_uses_the_config_key(main_module, monkeypatch, tmp_path, supported):
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatTuning", "-w 3")
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", str(cache))
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatCachePath == str(cache)
    assert main_module.hcatTuning == "-w 3"


def test_configure_adopts_cache_path_from_tuning(
    main_module, monkeypatch, tmp_path, supported
):
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatTuning", f"-w 3 --cache-path {cache}")
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", "")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatCachePath == str(cache)
    assert main_module.hcatTuning == "-w 3"


def test_configure_missing_directory_warns_and_passes_nothing(
    main_module, monkeypatch, tmp_path, supported
):
    warned = []
    ui = MagicMock()
    ui.warn.side_effect = warned.append
    monkeypatch.setattr(main_module, "get_ui", lambda: ui)
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatTuning", "")
    monkeypatch.setitem(
        main_module.config_parser, "hcatCachePath", str(tmp_path / "nope")
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatCachePath == ""
    assert any("nope" in line for line in warned)
    assert not (tmp_path / "nope").exists()


def test_configure_on_an_old_build_strips_the_tuning_flag(
    main_module, monkeypatch, tmp_path
):
    """Without --cache-path support the tuning copy must not reach hashcat
    either: an unknown flag makes every attack exit 255."""
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda _b, _p: False)
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatTuning", f"--cache-path {tmp_path} -w 3")
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", "")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatCachePath == ""
    assert main_module.hcatTuning == "-w 3"


def test_potfile_helper_does_not_duplicate_cache_path(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "hcatCachePath", "/mnt/hccache")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    cmd = ["hashcat", "--cache-path=/other"]
    main_module._append_potfile_arg(cmd)
    assert [a for a in cmd if a.startswith("--cache-path")] == ["--cache-path=/other"]


def _capture_ui(main_module, monkeypatch):
    ui = MagicMock()
    warned, said = [], []
    ui.warn.side_effect = warned.append
    ui.say.side_effect = said.append
    monkeypatch.setattr(main_module, "get_ui", lambda: ui)
    return warned, said


def test_potfile_helper_does_not_duplicate_separate_cache_path(
    main_module, monkeypatch
):
    monkeypatch.setattr(main_module, "hcatCachePath", "/mnt/hccache")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    cmd = ["hashcat", "--cache-path", "/other"]
    main_module._append_potfile_arg(cmd)
    assert not any(str(a).startswith("--cache-path=") for a in cmd)
    assert cmd.count("--cache-path") == 1


def test_configure_says_the_cache_in_use(main_module, monkeypatch, tmp_path, supported):
    cache = tmp_path / "cache"
    cache.mkdir()
    _, said = _capture_ui(main_module, monkeypatch)
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatTuning", "")
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", str(cache))
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert f"[*] hashcat cache: {cache}" in said


def test_configure_warns_on_dangling_tuning_flag(main_module, monkeypatch, supported):
    warned, _ = _capture_ui(main_module, monkeypatch)
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatTuning", "--cache-path -w 3")
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", "")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatTuning == "-w 3"
    assert main_module.hcatCachePath == ""
    assert "[!] --cache-path in hcatTuning has no directory; ignoring it." in warned


def test_adopted_tuning_value_rejection_names_its_source(
    main_module, monkeypatch, tmp_path, supported
):
    warned, _ = _capture_ui(main_module, monkeypatch)
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(
        main_module, "hcatTuning", f"--cache-path {tmp_path / 'nope'} -w 3"
    )
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", "")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    rejection = [w for w in warned if "not an existing directory" in w]
    assert len(rejection) == 1
    assert "--cache-path in hcatTuning" in rejection[0]
    assert "hcatCachePath" not in rejection[0]


def test_configure_survives_malformed_tuning(
    main_module, monkeypatch, tmp_path, supported
):
    warned, _ = _capture_ui(main_module, monkeypatch)
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatTuning", "-w 3 'unbalanced")
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", str(cache))
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatTuning == "-w 3 'unbalanced"
    assert main_module.hcatCachePath == str(cache)
    assert (
        "[!] hcatTuning could not be parsed (check its quoting); any --cache-path "
        "inside it is passed through unchecked." in warned
    )


def test_main_configures_dirs_after_tuning_check(main_module):
    source = inspect.getsource(main_module.main)
    ui = source.index("_ui.set_ui(_ui.build_ui(_ui_name))")
    check = source.index("check_tuning_flags()")
    configure = source.index("_configure_hashcat_dirs(")
    assert ui < check < configure
