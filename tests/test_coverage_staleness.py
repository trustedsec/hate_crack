"""Which recorded hashcat builds a later parser fix makes stale."""

import re

from hate_crack import coverage_staleness as st

FIXED = "v8.0.0-255-g01bcc9677"


def test_parse_dev_build():
    assert st.parse_version("v8.0.0-255-g01bcc9677") == (8, 0, 0, 255)


def test_parse_release_tag():
    assert st.parse_version("v7.1.2") == (7, 1, 2, 0)


def test_parse_without_v_and_with_dirty_suffix():
    assert st.parse_version("8.0.0-12-gabcdef1-dirty") == (8, 0, 0, 12)


def test_parse_unknown():
    assert st.parse_version("") is None
    assert st.parse_version("hashcat") is None


def test_recorded_before_fix_is_stale():
    assert st.is_stale("13100", "v8.0.0-211-gaaaaaaa", FIXED) is True


def test_recorded_at_or_after_fix_is_not_stale():
    assert st.is_stale("13100", "v8.0.0-212-gfc7a5fc6", FIXED) is False


def test_older_release_tag_is_stale_and_newer_release_counts_as_fixed():
    assert st.is_stale("13100", "v8.0.0", "v8.1.0") is True
    assert st.is_stale("13100", "v7.1.2", FIXED) is True


def test_current_build_without_the_fix_never_resets():
    assert st.is_stale("13100", "v7.1.2", "v8.0.0-100-gbbbbbbb") is False


def test_unknown_recorded_build_is_stale_once_the_fix_is_present():
    assert st.is_stale("13100", "", FIXED) is True


def test_unknown_current_build_never_resets():
    assert st.is_stale("13100", "v7.1.2", "") is False


def test_unfixed_mode_is_never_stale():
    assert st.is_stale("1000", "v7.1.2", FIXED) is False


def test_stale_versions_filters_mode_and_deduplicates():
    builds = {
        ("v8.0.0-100-gaaaaaaa", "13100"),
        ("v8.0.0-50-gccccccc", "1000"),
        ("", ""),
        (FIXED, "13100"),
    }
    assert st.stale_versions(builds, "13100", FIXED) == ["", "v8.0.0-100-gaaaaaaa"]


def test_every_fix_cites_a_commit_after_v8():
    for mode, fix in st.PARSER_FIXES.items():
        assert mode.isdigit()
        assert re.fullmatch(r"[0-9a-f]{8}", fix.commit)
        assert fix.fixed_in > (8, 0, 0, 0)
        assert fix.summary


def test_wpa_fix_position():
    assert st.is_stale("22000", "v8.0.0-259-gaaaaaaa", "v8.0.0-260-g2735bc389") is True
    assert st.is_stale("22001", "v8.0.0-260-g2735bc389", "v8.1.0") is False


def test_pdf_owner_fix_position():
    assert st.is_stale("25400", "v8.1.0-29-gaaaaaaa", "v8.1.0-30-g0273d26fc") is True
    assert st.is_stale("25400", "v8.1.0-30-g0273d26fc", "v8.1.0-30-g0273d26fc") is False


def test_wd_fix_position():
    assert st.is_stale("47200", "v8.1.0-84-gaaaaaaa", "v8.1.0-85-g759f53a4f") is True
    assert st.is_stale("47200", "v8.1.0", "v8.1.0-84-gaaaaaaa") is False


def test_the_roadmap_modes_are_covered():
    for mode in (
        "13100",
        "19600",
        "19700",
        "18200",
        "35400",
        "7500",
        "11600",
        "5300",
        "5400",
        "22000",
        "22001",
        "25400",
        "47200",
    ):
        assert mode in st.PARSER_FIXES


def test_ike_coverage_before_v810_5_is_stale():
    assert st.is_stale("5300", "v8.1.0-4-gaaaaaaa", "v8.1.0-5-g5984dc31a") is True
    assert st.is_stale("5400", "v8.1.0-5-g5984dc31a", "v8.1.0-5-g5984dc31a") is False


def test_readme_lists_every_mode_with_a_staleness_fix():
    import re
    from pathlib import Path

    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    start = readme.index("**Coverage from an older hashcat is dropped automatically")
    paragraph = readme[start : readme.index("\n\n", start)]
    missing = [
        mode for mode in st.PARSER_FIXES if not re.search(rf"\b{mode}\b", paragraph)
    ]
    assert missing == []
