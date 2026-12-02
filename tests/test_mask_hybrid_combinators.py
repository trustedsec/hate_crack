"""hcatMiddleCombinator / hcatThoroughCombinator on hashcat -a 12."""

import os
from unittest.mock import patch

import pytest

from hate_crack import attack_coverage as ac
from hate_crack import mask_hybrid


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture(autouse=True)
def _fresh_store():
    ac.reset_store()
    ac.clear_target_memo()
    yield
    ac.reset_store()
    ac.clear_target_memo()


_ATTRS = {
    "hcatMiddleCombinator": ("hcatMiddleCombinatorMasks", "hcatMiddleBaseList"),
    "hcatThoroughCombinator": (
        "hcatThoroughCombinatorMasks",
        "hcatThoroughBaseList",
    ),
}


def _run(main_module, tmp_path, fn_name, separators, supported=True):
    base = tmp_path / "base.txt"
    base.write_text("pass\nword\n")
    hashes = tmp_path / "h.txt"
    hashes.write_text("8846f7eaee8fb117ad06bdd830b7586c\n")
    seen = []

    def fake_run(cmd, **kw):
        a = cmd.index("-a")
        hcmask = cmd[a + 2] if cmd[a + 1] == "12" else None
        seen.append(
            {
                "cmd": list(cmd),
                "kw": kw,
                "hcmask": open(hcmask).read() if hcmask else None,
            }
        )

    separator_attr, base_attr = _ATTRS[fn_name]
    with (
        patch(
            "hate_crack.main.mask_hybrid.supports_mask_hybrid",
            return_value=supported,
        ),
        patch("hate_crack.main._run_hcat_cmd", side_effect=fake_run),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", ""),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch.object(main_module, separator_attr, separators),
        patch.object(main_module, base_attr, str(base)),
        patch.object(main_module, "_optimized_kernel_disabled", True),
        patch.object(main_module, "generate_session_id", return_value="sess"),
    ):
        getattr(main_module, fn_name)("1000", str(hashes))
    return seen, str(hashes), str(base)


class TestMiddleOnModeTwelve:
    def test_one_invocation_with_an_hcmask_of_every_separator(
        self, main_module, tmp_path
    ):
        seen, hashes, base = _run(
            main_module, tmp_path, "hcatMiddleCombinator", ["-", ","]
        )
        assert len(seen) == 1
        cmd = seen[0]["cmd"]
        a = cmd.index("-a")
        assert cmd[a : a + 5] == [
            "-a",
            "12",
            f"{hashes}.middle.hcmask",
            base,
            base,
        ]
        assert "-j" not in cmd and "-k" not in cmd
        assert seen[0]["hcmask"] == "?w-?q\n?w\\,?q\n"

    def test_coverage_names_each_separator_mask(self, main_module, tmp_path):
        seen, hashes, base = _run(
            main_module, tmp_path, "hcatMiddleCombinator", ["-", ","]
        )
        spec = seen[0]["kw"]["coverage"]
        assert spec.hash_file == hashes
        assert spec.wordlists == (base,)
        assert spec.mask_files == (f"{hashes}.middle.hcmask",)
        assert spec.variant == mask_hybrid.SAME_WORDLIST_VARIANT
        assert seen[0]["kw"]["attack_name"] == "Middle Combinator"

    def test_hcmask_is_removed_afterwards(self, main_module, tmp_path):
        _, hashes, _ = _run(main_module, tmp_path, "hcatMiddleCombinator", ["-"])
        assert not os.path.exists(f"{hashes}.middle.hcmask")

    def test_no_usable_separator_runs_nothing(self, main_module, tmp_path):
        seen, _, _ = _run(main_module, tmp_path, "hcatMiddleCombinator", [""])
        assert seen == []


class TestThoroughOnModeTwelve:
    def test_one_invocation_covering_all_four_passes(self, main_module, tmp_path):
        seen, hashes, base = _run(
            main_module, tmp_path, "hcatThoroughCombinator", ["-", "!"]
        )
        assert len(seen) == 1
        cmd = seen[0]["cmd"]
        a = cmd.index("-a")
        assert cmd[a : a + 5] == [
            "-a",
            "12",
            f"{hashes}.thorough.hcmask",
            base,
            base,
        ]
        assert seen[0]["hcmask"] == (
            "?w?q\n?w-?q\n?w!?q\n?w?q-\n?w?q!\n?w-?q-\n?w!?q!\n"
        )
        assert seen[0]["kw"]["coverage"].variant == mask_hybrid.SAME_WORDLIST_VARIANT


class TestLegacyPath:
    def test_middle_keeps_the_dash_a_1_loop_without_mode_12(
        self, main_module, tmp_path
    ):
        seen, _, _ = _run(
            main_module, tmp_path, "hcatMiddleCombinator", ["-", ","], supported=False
        )
        assert len(seen) == 2
        for call in seen:
            a = call["cmd"].index("-a")
            assert call["cmd"][a + 1] == "1"
            assert "-j" in call["cmd"]
            assert call["kw"].get("coverage") is None

    def test_thorough_keeps_its_four_loops_without_mode_12(self, main_module, tmp_path):
        seen, _, _ = _run(
            main_module,
            tmp_path,
            "hcatThoroughCombinator",
            ["-", "!"],
            supported=False,
        )
        assert len(seen) == 1 + 3 * 2
        assert all(call["kw"].get("coverage") is None for call in seen)


class TestCoverageAcrossTheTwo:
    def test_a_middle_run_covers_the_same_lines_in_thorough(
        self, main_module, tmp_path
    ):
        """Middle's ?w-?q is Thorough's left pass for '-' over the same base
        list: recorded once, it is skipped in the other."""
        seen, hashes, base = _run(
            main_module, tmp_path, "hcatMiddleCombinator", ["-", ","]
        )
        middle = seen[0]["kw"]["coverage"]
        mask_hybrid.write_hcmask(
            mask_hybrid.middle_lines(["-", ","]), middle.mask_files[0]
        )
        plan = ac.plan_run(middle)
        assert not plan.is_inert
        ac.get_store(hashes).record(
            target=plan.target,
            kind=plan.kind,
            variant=plan.variant,
            attack="Middle Combinator",
            wordlist_ids=plan.wordlist_ids,
            rows=plan.record_rows,
        )

        thorough_path = f"{hashes}.thorough.hcmask"
        mask_hybrid.write_hcmask(mask_hybrid.thorough_lines(["-", ","]), thorough_path)
        thorough = ac.CoverageSpec(
            hash_file=hashes,
            wordlists=(base,),
            mask_files=(thorough_path,),
            variant=mask_hybrid.SAME_WORDLIST_VARIANT,
        )
        later = ac.plan_run(thorough)
        assert later.covered_count == 2
        assert later.total_count == 7
        assert "?w-?q" not in later.filtered_entries
