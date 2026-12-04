"""hate_crack.prince_native: helpers for hashcat's built-in PRINCE (-a 10)."""

import os

import pytest

from hate_crack import hashcat_paths
from hate_crack import prince_native as pn


def test_supports_prince_matches_the_mode_10_help_line(monkeypatch):
    seen = []

    def fake(hcat_bin, pattern):
        seen.append((hcat_bin, pattern))
        return True

    monkeypatch.setattr(hashcat_paths, "help_mentions", fake)
    assert pn.supports_prince("hc") is True
    assert seen == [("hc", r"^\s*10 \| PRINCE\b")]


def test_supports_prince_false_when_probe_fails(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda b, p: False)
    assert pn.supports_prince("hc") is False


def test_supports_prince_has_cache_clear():
    assert callable(pn.supports_prince.cache_clear)


def test_build_settings_defaults():
    assert pn.build_settings() == ["elem-cnt-min=1", "elem-cnt-max=8", "wl-max=0"]


def test_build_settings_with_lengths():
    assert pn.build_settings(pw_min=6, pw_max=12) == [
        "elem-cnt-min=1",
        "elem-cnt-max=8",
        "wl-max=0",
        "pw-min=6",
        "pw-max=12",
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"elem_cnt_min": 0},
        {"elem_cnt_min": 3, "elem_cnt_max": 2},
        {"elem_cnt_max": 9},
        {"pw_min": 0},
        {"pw_min": 9, "pw_max": 8},
    ],
)
def test_build_settings_rejects_what_the_feed_refuses(kwargs):
    with pytest.raises(ValueError):
        pn.build_settings(**kwargs)


def test_case_permute_matches_princeprocessor():
    """pp.c adds the word, then its first byte upper- and lower-cased when
    either differs; digits and symbols have no case and add nothing."""
    out = list(pn.case_permute([b"pass\n", b"Word\r\n", b"123\n", b"\n", b"abc"]))
    assert out == [b"pass", b"Pass", b"Word", b"word", b"123", b"abc", b"Abc"]


def test_case_permute_leaves_non_ascii_first_bytes_alone():
    assert list(pn.case_permute(["été".encode()])) == ["été".encode()]


def test_write_case_permuted_is_atomic_and_counts(tmp_path):
    src = tmp_path / "base.txt"
    src.write_bytes(b"pass\n123\n")
    dst = tmp_path / "out" / "cp.txt"
    dst.parent.mkdir()
    assert pn.write_case_permuted(str(src), str(dst)) == 3
    assert dst.read_bytes() == b"pass\nPass\n123\n"
    assert [p.name for p in dst.parent.iterdir()] == ["cp.txt"]


def test_case_permuted_path_changes_with_the_base_list(tmp_path):
    base = tmp_path / "rockyou.txt"
    base.write_text("a\n")
    first = pn.case_permuted_path(str(base), str(tmp_path / "cache"))
    assert first is not None
    assert os.path.basename(first).startswith("prince_casepermute_v2_rockyou_")
    assert first.endswith(".txt")
    base.write_text("a\nb\n")  # size changes, so the key must too
    assert pn.case_permuted_path(str(base), str(tmp_path / "cache")) != first


def test_case_permuted_path_none_for_missing_base(tmp_path):
    assert pn.case_permuted_path(str(tmp_path / "nope.txt"), str(tmp_path)) is None


def test_case_permute_cap_counts_source_words():
    """pp.c's wl_cnt counts source lines, not the variants it adds."""
    src = [b"aa\n", b"bb\n", b"cc\n", b"dd\n", b"ee\n", b"ff\n"]
    out = list(pn.case_permute(src, limit=4))
    assert out == [b"aa", b"Aa", b"bb", b"Bb", b"cc", b"Cc", b"dd", b"Dd"]


def test_case_permute_blank_lines_do_not_count_toward_the_cap():
    src = [b"\n", b"aa\n", b"\r\n", b"bb\n", b"cc\n"]
    assert list(pn.case_permute(src, limit=2)) == [b"aa", b"Aa", b"bb", b"Bb"]


def test_case_permute_skips_over_long_words_without_counting_them():
    """pp.c drops words over pw-max (16 by default) before counting."""
    long_word = b"x" * 17
    src = [long_word + b"\n", b"aa\n", b"bb\n"]
    assert list(pn.case_permute(src, limit=1)) == [b"aa", b"Aa"]


def test_case_permute_default_limit_is_pp_default():
    assert pn.PP_WL_MAX == 10_000_000


def test_case_permute_leaves_duplicates_for_the_feed():
    """hashcat's feed drops duplicates at no cap cost (wl-max=0); the
    expansion does not, and a repeated variant still counts one source word."""
    out = list(pn.case_permute([b"pass\n", b"Pass\n", b"pass\n"]))
    assert out == [b"pass", b"Pass", b"Pass", b"pass", b"pass", b"Pass"]
    assert list(pn.case_permute([b"pass\n", b"Pass\n", b"zz\n"], limit=2)) == [
        b"pass",
        b"Pass",
        b"Pass",
        b"pass",
    ]


def test_write_case_permuted_honours_limit(tmp_path):
    src = tmp_path / "base.txt"
    src.write_bytes(b"pass\nPass\naa\nbb\n")
    dst = tmp_path / "cp.txt"
    assert pn.write_case_permuted(str(src), str(dst), limit=3) == 6
    assert dst.read_bytes() == b"pass\nPass\nPass\npass\naa\nAa\n"


def test_write_case_permuted_temp_name_is_per_process(tmp_path, monkeypatch):
    seen = []
    real_replace = os.replace

    def spy(src, dst):
        seen.append(src)
        real_replace(src, dst)

    monkeypatch.setattr(pn.os, "replace", spy)
    src = tmp_path / "base.txt"
    src.write_bytes(b"pass\n")
    pn.write_case_permuted(str(src), str(tmp_path / "cp.txt"))
    assert seen == [f"{tmp_path / 'cp.txt'}.{os.getpid()}.tmp"]


def test_case_permuted_path_carries_a_format_version(tmp_path):
    base = tmp_path / "rockyou.txt"
    base.write_text("x\n")
    path = pn.case_permuted_path(str(base), str(tmp_path))
    assert os.path.basename(path).startswith("prince_casepermute_v2_")
