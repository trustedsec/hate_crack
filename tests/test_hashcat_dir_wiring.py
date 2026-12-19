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
        "or --profile-dir inside it is passed through unchecked." in warned
    )


def test_main_configures_dirs_before_tuning_check(main_module):
    source = inspect.getsource(main_module.main)
    ui = source.index("_ui.set_ui(_ui.build_ui(_ui_name))")
    flags = source.index("flags = resolve_flag_overrides(")
    potfile = source.index("hcatPotfilePath = flags.potfile_path")
    configure = source.index("_configure_hashcat_dirs(")
    check = source.index("check_tuning_flags()")
    assert ui < flags < potfile < configure < check


def _blank_dirs(main_module, monkeypatch, *, tuning="", potfile_setting="auto"):
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatProfileDir", "")
    monkeypatch.setattr(main_module, "hcatTuning", tuning)
    monkeypatch.setattr(main_module, "hcatPotfilePath", "/shared/hashcat.potfile")
    monkeypatch.setitem(main_module.config_parser, "hcatCachePath", "")
    monkeypatch.setitem(main_module.config_parser, "hcatProfileDir", "")
    monkeypatch.setitem(main_module.config_parser, "hcatPotfilePath", potfile_setting)


def test_profile_flag_is_appended(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatProfileDir", "/eng/hc")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    cmd = ["hashcat"]
    main_module._append_potfile_arg(cmd)
    assert "--profile-dir=/eng/hc" in cmd


def test_profile_flag_is_not_duplicated(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatProfileDir", "/eng/hc")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    for existing in (["--profile-dir=/x"], ["--profile-dir", "/x"]):
        cmd = ["hashcat", *existing]
        main_module._append_potfile_arg(cmd)
        assert not any(a == "--profile-dir=/eng/hc" for a in cmd)


def test_show_passes_the_profile(main_module, monkeypatch, tmp_path):
    monkeypatch.setattr(main_module, "hcatCachePath", "")
    monkeypatch.setattr(main_module, "hcatProfileDir", "/eng/hc")
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    result = MagicMock(returncode=0, stdout=b"", stderr=b"")
    with patch("hate_crack.main.subprocess.run", return_value=result) as run:
        main_module._run_hashcat_show("1000", str(tmp_path / "h"), str(tmp_path / "o"))
    assert "--profile-dir=/eng/hc" in run.call_args[0][0]


def test_configure_profile_moves_the_auto_potfile(
    main_module, monkeypatch, tmp_path, supported
):
    _blank_dirs(main_module, monkeypatch)
    profile = tmp_path / "eng"
    monkeypatch.setitem(main_module.config_parser, "hcatProfileDir", str(profile))
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatProfileDir == str(profile)
    assert hashcat_paths.profile_dir() == str(profile)
    assert main_module.hcatPotfilePath == str(profile / "hashcat.potfile")
    assert profile.is_dir()


def test_configure_profile_keeps_an_explicit_config_potfile(
    main_module, monkeypatch, tmp_path, supported
):
    _blank_dirs(main_module, monkeypatch, potfile_setting=str(tmp_path / "mine.pot"))
    monkeypatch.setattr(main_module, "hcatPotfilePath", str(tmp_path / "mine.pot"))
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "e")
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatPotfilePath == str(tmp_path / "mine.pot")


def test_configure_profile_keeps_a_cli_potfile(
    main_module, monkeypatch, tmp_path, supported
):
    _blank_dirs(main_module, monkeypatch)
    monkeypatch.setattr(main_module, "hcatPotfilePath", "/cli/x.pot")
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "e")
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat", potfile_auto=False)
    assert main_module.hcatPotfilePath == "/cli/x.pot"
    assert main_module.hcatProfileDir == str(tmp_path / "e")


def test_configure_adopts_profile_from_tuning(
    main_module, monkeypatch, tmp_path, supported
):
    profile = tmp_path / "eng"
    _blank_dirs(main_module, monkeypatch, tuning=f"-w 3 --profile-dir={profile}")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatProfileDir == str(profile)
    assert main_module.hcatTuning == "-w 3"


def test_configure_profile_config_wins_over_tuning(
    main_module, monkeypatch, tmp_path, supported
):
    warned, said = _capture_ui(main_module, monkeypatch)
    _blank_dirs(main_module, monkeypatch, tuning=f"--profile-dir {tmp_path / 'b'}")
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "a")
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatProfileDir == str(tmp_path / "a")
    assert any("Ignoring --profile-dir" in w for w in warned)
    assert any(
        line.startswith(f"[*] hashcat profile (created): {tmp_path / 'a'}")
        for line in said
    )


def test_configure_warns_on_dangling_profile_flag(main_module, monkeypatch, supported):
    warned, _ = _capture_ui(main_module, monkeypatch)
    _blank_dirs(main_module, monkeypatch, tuning="--profile-dir -w 3")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatTuning == "-w 3"
    assert main_module.hcatProfileDir == ""
    assert "[!] --profile-dir in hcatTuning has no directory; ignoring it." in warned


def test_adopted_profile_rejection_names_its_source(
    main_module, monkeypatch, tmp_path, supported
):
    warned, _ = _capture_ui(main_module, monkeypatch)
    blocker = tmp_path / "file"
    blocker.write_text("x")
    _blank_dirs(main_module, monkeypatch, tuning=f"--profile-dir {blocker}")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    rejection = [w for w in warned if "not a directory" in w]
    assert len(rejection) == 1
    assert "--profile-dir in hcatTuning" in rejection[0]


def test_malformed_tuning_warns_once_for_both_flags(
    main_module, monkeypatch, supported
):
    warned, _ = _capture_ui(main_module, monkeypatch)
    _blank_dirs(main_module, monkeypatch, tuning="-w 3 'unbalanced")
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert len([w for w in warned if "could not be parsed" in w]) == 1
    assert main_module.hcatTuning == "-w 3 'unbalanced"


def test_configure_without_profile_support_changes_nothing(
    main_module, monkeypatch, tmp_path
):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda _b, _p: False)
    _blank_dirs(main_module, monkeypatch)
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "e")
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert main_module.hcatProfileDir == ""
    assert hashcat_paths.profile_dir() is None
    assert main_module.hcatPotfilePath == "/shared/hashcat.potfile"
    assert not (tmp_path / "e").exists()


def test_configure_with_no_profile_leaves_the_potfile_alone(
    main_module, monkeypatch, supported
):
    _blank_dirs(main_module, monkeypatch)
    main_module._configure_hashcat_dirs(hcat_bin="hashcat")
    assert hashcat_paths.profile_dir() is None
    assert main_module.hcatPotfilePath == "/shared/hashcat.potfile"


def test_configure_lifts_new_profile_before_the_tuning_probe(
    main_module, monkeypatch, tmp_path, supported
):
    """The profile is lifted out of hcatTuning and created, so the later
    check_tuning_flags() probe never sees a --profile-dir that does not exist
    (hashcat exits 254 on that and the flag would be dropped)."""
    new = tmp_path / "new"
    _blank_dirs(main_module, monkeypatch, tuning=f"-w 3 --profile-dir {new}")
    assert not new.exists()
    main_module._configure_hashcat_dirs(hcat_bin="hashcat", potfile_auto=False)
    assert "--profile-dir" not in main_module.hcatTuning
    assert main_module.hcatTuning == "-w 3"
    assert new.is_dir()
    assert main_module.hcatProfileDir == str(new)


def _ns(**kw):
    from types import SimpleNamespace

    return SimpleNamespace(**kw)


@pytest.mark.parametrize(
    ("cli", "no_pot", "config", "expected"),
    [
        ("auto", False, "/cfg.pot", True),
        (" AUTO ", False, "/cfg.pot", True),
        ("/cli.pot", False, "auto", False),
        (None, True, "auto", False),
        (None, False, "auto", True),
        (None, False, "/cfg.pot", False),
        (None, False, "", False),
    ],
)
def test_potfile_setting_is_auto(main_module, cli, no_pot, config, expected):
    args = _ns(potfile_path=cli, no_potfile_path=no_pot)
    assert (
        main_module._potfile_setting_is_auto(args, {"hcatPotfilePath": config})
        is expected
    )


def test_cli_auto_potfile_follows_the_profile(
    main_module, monkeypatch, tmp_path, supported
):
    _blank_dirs(main_module, monkeypatch, potfile_setting="/cfg.pot")
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "p")
    )
    monkeypatch.setattr(
        main_module._hashcat_paths,
        "resolve_potfile_setting",
        lambda raw, **_kw: str(tmp_path / "p" / "hashcat.potfile"),
    )
    args = _ns(potfile_path="auto", no_potfile_path=False)
    main_module._configure_hashcat_dirs(
        hcat_bin="hashcat",
        potfile_auto=main_module._potfile_setting_is_auto(
            args, main_module.config_parser
        ),
    )
    assert main_module.hcatPotfilePath == str(tmp_path / "p" / "hashcat.potfile")


def test_profile_line_reports_potfile_following(
    main_module, monkeypatch, tmp_path, supported
):
    _, said = _capture_ui(main_module, monkeypatch)
    _blank_dirs(main_module, monkeypatch)
    pot = str(tmp_path / "p" / "hashcat.potfile")
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "p")
    )
    monkeypatch.setattr(
        main_module._hashcat_paths, "resolve_potfile_setting", lambda raw, **_kw: pot
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat", potfile_auto=True)
    assert (
        f"[*] hashcat profile (created): {tmp_path / 'p'} (sessions; potfile {pot})"
        in said
    )


def test_profile_line_reports_existing_and_unchanged_potfile(
    main_module, monkeypatch, tmp_path, supported
):
    _, said = _capture_ui(main_module, monkeypatch)
    _blank_dirs(main_module, monkeypatch)
    (tmp_path / "p").mkdir()
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "p")
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat", potfile_auto=False)
    assert (
        f"[*] hashcat profile (existing): {tmp_path / 'p'} "
        "(sessions; potfile unchanged: /shared/hashcat.potfile)"
    ) in said


def test_profile_line_without_a_potfile(main_module, monkeypatch, tmp_path, supported):
    _, said = _capture_ui(main_module, monkeypatch)
    _blank_dirs(main_module, monkeypatch)
    monkeypatch.setattr(main_module, "hcatPotfilePath", "")
    monkeypatch.setitem(
        main_module.config_parser, "hcatProfileDir", str(tmp_path / "p")
    )
    main_module._configure_hashcat_dirs(hcat_bin="hashcat", potfile_auto=False)
    assert f"[*] hashcat profile (created): {tmp_path / 'p'} (sessions)" in said
