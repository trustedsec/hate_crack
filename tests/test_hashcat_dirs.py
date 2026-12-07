"""hate_crack.hashcat_dirs: the directories hate_crack hands hashcat."""

import pytest

from hate_crack import hashcat_dirs as hd
from hate_crack import hashcat_paths


@pytest.fixture
def supported(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda _bin, _pat: True)


@pytest.fixture
def unsupported(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda _bin, _pat: False)


# --- extract_tuning_flag ------------------------------------------------------


def test_extract_separate_argument():
    assert hd.extract_tuning_flag("-w 3 --cache-path /x --foo", "--cache-path") == (
        "/x",
        "-w 3 --foo",
    )


def test_extract_equals_form():
    assert hd.extract_tuning_flag("--cache-path=/x -w 3", "--cache-path") == (
        "/x",
        "-w 3",
    )


def test_extract_last_occurrence_wins_like_hashcat():
    value, rest = hd.extract_tuning_flag(
        "--cache-path /a -w 3 --cache-path=/b", "--cache-path"
    )
    assert value == "/b"
    assert rest == "-w 3"


def test_extract_absent_returns_tuning_untouched():
    tuning = "-w 3  --status-timer=10"
    assert hd.extract_tuning_flag(tuning, "--cache-path") == (None, tuning)


def test_extract_dangling_flag_is_dropped():
    assert hd.extract_tuning_flag("-w 3 --cache-path", "--cache-path") == (
        None,
        "-w 3",
    )


def test_extract_flag_followed_by_option_is_dangling():
    tuning = "--cache-path -w 3"
    assert hd.extract_tuning_flag(tuning, "--cache-path") == (None, "-w 3")
    assert hd.tuning_flag_is_dangling(tuning, "--cache-path")


def test_extract_flag_followed_by_long_option_keeps_it():
    tuning = "-w 3 --cache-path --force"
    assert hd.extract_tuning_flag(tuning, "--cache-path") == (None, "-w 3 --force")
    assert hd.tuning_flag_is_dangling(tuning, "--cache-path")


def test_valid_flag_is_not_dangling():
    assert not hd.tuning_flag_is_dangling("--cache-path /x -w 3", "--cache-path")
    assert not hd.tuning_flag_is_dangling("--cache-path=/x", "--cache-path")
    assert not hd.tuning_flag_is_dangling("-w 3", "--cache-path")


def test_extract_keeps_quoting_of_other_tokens():
    value, rest = hd.extract_tuning_flag(
        "--cache-path /x --outfile-format '1,2'", "--cache-path"
    )
    assert value == "/x"
    assert rest == "--outfile-format 1,2"


def test_extract_does_not_match_a_longer_flag():
    tuning = "--cache-path-extra /x"
    assert hd.extract_tuning_flag(tuning, "--cache-path") == (None, tuning)


# --- choose_setting -------------------------------------------------------------


def test_choose_config_only():
    assert hd.choose_setting("/c", None, key="hcatCachePath", flag="--cache-path") == (
        "/c",
        (),
    )


def test_choose_adopts_tuning_value_when_key_empty():
    raw, notes = hd.choose_setting("", "/t", key="hcatCachePath", flag="--cache-path")
    assert raw == "/t"
    assert len(notes) == 1
    assert "hcatTuning" in notes[0] and "hcatCachePath" in notes[0]


def test_choose_config_wins_over_conflicting_tuning():
    raw, notes = hd.choose_setting("/c", "/t", key="hcatCachePath", flag="--cache-path")
    assert raw == "/c"
    assert len(notes) == 1
    assert notes[0].startswith("[!]")
    assert "/t" in notes[0] and "/c" in notes[0]


def test_choose_same_value_in_both_is_silent():
    assert hd.choose_setting("/c", "/c", key="hcatCachePath", flag="--cache-path") == (
        "/c",
        (),
    )


def test_choose_none_config_value_is_empty():
    assert hd.choose_setting(None, None, key="hcatCachePath", flag="--cache-path") == (
        "",
        (),
    )


# --- resolve_cache_path ---------------------------------------------------------


def test_empty_means_no_flag(unsupported, tmp_path):
    assert hd.resolve_cache_path("", base_dir=str(tmp_path), hcat_bin="hc") == (
        hd.DirSetting(None, ())
    )
    assert (
        hd.resolve_cache_path("  ", base_dir=str(tmp_path), hcat_bin="hc").path is None
    )


def test_existing_directory_is_used(supported, tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    setting = hd.resolve_cache_path(str(cache), base_dir="/elsewhere", hcat_bin="hc")
    assert setting == hd.DirSetting(str(cache), ())


def test_relative_path_anchors_to_base_dir(supported, tmp_path):
    (tmp_path / "cache").mkdir()
    setting = hd.resolve_cache_path("cache", base_dir=str(tmp_path), hcat_bin="hc")
    assert setting.path == str(tmp_path / "cache")


def test_tilde_expands(supported, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "hccache").mkdir()
    setting = hd.resolve_cache_path("~/hccache", base_dir="/x", hcat_bin="hc")
    assert setting.path == str(tmp_path / "hccache")


def test_missing_directory_is_not_created(supported, tmp_path):
    missing = tmp_path / "not-mounted"
    setting = hd.resolve_cache_path(str(missing), base_dir="/x", hcat_bin="hc")
    assert setting.path is None
    assert not missing.exists()
    assert len(setting.warnings) == 1
    assert str(missing) in setting.warnings[0]
    assert setting.warnings[0].startswith("[!]")


def test_rejection_names_the_given_source(supported, tmp_path):
    missing = tmp_path / "gone"
    setting = hd.resolve_cache_path(
        str(missing),
        base_dir="/x",
        hcat_bin="hc",
        source="--cache-path in hcatTuning",
    )
    assert "--cache-path in hcatTuning" in setting.warnings[0]
    assert "hcatCachePath" not in setting.warnings[0]


def test_unsupported_build_names_the_given_source(unsupported, tmp_path):
    setting = hd.resolve_cache_path(
        str(tmp_path), base_dir="/x", hcat_bin="hc", source="--cache-path in hcatTuning"
    )
    assert "--cache-path in hcatTuning" in setting.warnings[0]
    assert "hcatCachePath" not in setting.warnings[0]


def test_a_file_is_not_a_cache_directory(supported, tmp_path):
    afile = tmp_path / "f"
    afile.write_text("")
    setting = hd.resolve_cache_path(str(afile), base_dir="/x", hcat_bin="hc")
    assert setting.path is None
    assert setting.warnings


def test_build_without_the_flag_keeps_todays_behavior(unsupported, tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    setting = hd.resolve_cache_path(str(cache), base_dir="/x", hcat_bin="hc")
    assert setting.path is None
    assert len(setting.warnings) == 1
    assert "--cache-path" in setting.warnings[0]


def test_probe_uses_the_cache_path_pattern(monkeypatch, tmp_path):
    seen = []

    def probe(hcat_bin, pattern):
        seen.append((hcat_bin, pattern))
        return True

    monkeypatch.setattr(hashcat_paths, "help_mentions", probe)
    (tmp_path / "c").mkdir()
    hd.resolve_cache_path(str(tmp_path / "c"), base_dir="/x", hcat_bin="/opt/hc")
    assert seen == [("/opt/hc", hd.CACHE_PATH_PATTERN)]


# --- resolve_profile_dir --------------------------------------------------------


def test_profile_empty_means_no_flag(unsupported, tmp_path):
    assert hd.resolve_profile_dir("", cwd=str(tmp_path), hcat_bin="hc") == (
        hd.DirSetting(None, ())
    )


def test_profile_is_created_with_private_mode(supported, tmp_path):
    target = tmp_path / "eng" / "hc"
    setting = hd.resolve_profile_dir(str(target), cwd="/x", hcat_bin="hc")
    assert setting == hd.DirSetting(str(target), (), created=True)
    assert target.is_dir()
    assert (target.stat().st_mode & 0o777) == 0o700


def test_profile_relative_path_anchors_to_cwd(supported, tmp_path):
    setting = hd.resolve_profile_dir(".hashcat", cwd=str(tmp_path), hcat_bin="hc")
    assert setting.path == str(tmp_path / ".hashcat")
    assert (tmp_path / ".hashcat").is_dir()


def test_profile_expands_tilde(supported, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    setting = hd.resolve_profile_dir("~/hc", cwd="/x", hcat_bin="hc")
    assert setting.path == str(tmp_path / "hc")
    assert (tmp_path / "hc").is_dir()


def test_profile_reports_created_only_for_a_new_directory(supported, tmp_path):
    first = hd.resolve_profile_dir(str(tmp_path / "n"), cwd="/x", hcat_bin="hc")
    again = hd.resolve_profile_dir(str(tmp_path / "n"), cwd="/x", hcat_bin="hc")
    assert first.created is True
    assert again.created is False


def test_profile_existing_directory_is_kept(supported, tmp_path):
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "hashcat.potfile").write_text("a:b\n")
    setting = hd.resolve_profile_dir(str(tmp_path / "p"), cwd="/x", hcat_bin="hc")
    assert setting.path == str(tmp_path / "p")
    assert (tmp_path / "p" / "hashcat.potfile").read_text() == "a:b\n"


def test_profile_that_is_a_file_is_refused(supported, tmp_path):
    afile = tmp_path / "f"
    afile.write_text("")
    setting = hd.resolve_profile_dir(str(afile), cwd="/x", hcat_bin="hc")
    assert setting.path is None
    assert setting.warnings and setting.warnings[0].startswith("[!]")


def test_profile_that_cannot_be_created_is_refused(supported, tmp_path, monkeypatch):
    def deny(*_a, **_kw):
        raise PermissionError("denied")

    monkeypatch.setattr(hd.os, "makedirs", deny)
    setting = hd.resolve_profile_dir(str(tmp_path / "p"), cwd="/x", hcat_bin="hc")
    assert setting.path is None
    assert "denied" in setting.warnings[0]


def test_profile_on_an_old_build_is_ignored_and_not_created(unsupported, tmp_path):
    setting = hd.resolve_profile_dir(str(tmp_path / "p"), cwd="/x", hcat_bin="hc")
    assert setting.path is None
    assert "--profile-dir" in setting.warnings[0]
    assert not (tmp_path / "p").exists()


def test_profile_probe_uses_the_profile_pattern(monkeypatch, tmp_path):
    seen = []

    def probe(hcat_bin, pattern):
        seen.append(pattern)
        return True

    monkeypatch.setattr(hashcat_paths, "help_mentions", probe)
    hd.resolve_profile_dir(str(tmp_path / "p"), cwd="/x", hcat_bin="hc")
    assert seen == [hd.PROFILE_DIR_PATTERN]


def test_profile_custom_source_appears_in_warnings(supported, tmp_path):
    afile = tmp_path / "f"
    afile.write_text("")
    setting = hd.resolve_profile_dir(
        str(afile), cwd="/x", hcat_bin="hc", source="--profile-dir in hcatTuning"
    )
    assert "--profile-dir in hcatTuning" in setting.warnings[0]
    assert "hcatProfileDir" not in setting.warnings[0]


def test_profile_custom_source_in_unsupported_warning(unsupported, tmp_path):
    setting = hd.resolve_profile_dir(
        str(tmp_path / "p"), cwd="/x", hcat_bin="hc", source="SRC"
    )
    assert setting.warnings[0].startswith("[!] SRC ")
