"""?a brute force to length 10+ no longer fails fast in hashcat; guard it."""

from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


def _never_prompt(*a, **kw):
    raise AssertionError("must not prompt")


def _run(
    main_module,
    tmp_path,
    fn_name,
    max_len,
    *,
    non_interactive=False,
    answer=None,
    force_long=False,
):
    proc = MagicMock()
    proc.pid = 1
    proc.wait.return_value = None
    hash_file = str(tmp_path / "hashes.txt")
    with (
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", ""),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch.object(main_module, "generate_session_id", return_value="sess"),
        patch.object(main_module, "lineCount", return_value=0),
        patch.object(main_module, "non_interactive", non_interactive),
        patch("hate_crack.main.subprocess.Popen", return_value=proc) as popen,
        patch(
            "builtins.input",
            _never_prompt if answer is None else (lambda *a: answer),
        ),
    ):
        result = getattr(main_module, fn_name)(
            "1000", hash_file, 1, max_len, force_long=force_long
        )
    return result, popen.call_count


@pytest.mark.parametrize("fn", ["hcatBruteForce", "hcatMarkovBruteForce"])
def test_below_ten_runs_without_asking(main_module, tmp_path, fn):
    assert _run(main_module, tmp_path, fn, 9) == (True, 1)


@pytest.mark.parametrize("fn", ["hcatBruteForce", "hcatMarkovBruteForce"])
def test_ten_or_more_asks_and_no_means_no(main_module, tmp_path, fn):
    assert _run(main_module, tmp_path, fn, 10, answer="n") == (False, 0)


@pytest.mark.parametrize("fn", ["hcatBruteForce", "hcatMarkovBruteForce"])
def test_an_empty_answer_is_no(main_module, tmp_path, fn):
    assert _run(main_module, tmp_path, fn, 12, answer="") == (False, 0)


@pytest.mark.parametrize("fn", ["hcatBruteForce", "hcatMarkovBruteForce"])
def test_yes_runs_it(main_module, tmp_path, fn):
    assert _run(main_module, tmp_path, fn, 12, answer="y") == (True, 1)


def test_non_interactive_refuses_with_a_hint(main_module, tmp_path, capsys):
    result = _run(main_module, tmp_path, "hcatBruteForce", 10, non_interactive=True)
    assert result == (False, 0)
    assert "--force-long" in capsys.readouterr().out


def test_force_long_skips_the_guard(main_module, tmp_path):
    result = _run(
        main_module,
        tmp_path,
        "hcatBruteForce",
        14,
        non_interactive=True,
        force_long=True,
    )
    assert result == (True, 1)


def test_string_lengths_from_the_orchestrator_are_understood(main_module, tmp_path):
    assert _run(main_module, tmp_path, "hcatBruteForce", "12", answer="n") == (False, 0)
    assert _run(main_module, tmp_path, "hcatBruteForce", "7") == (True, 1)


def test_the_threshold_is_where_the_keyspace_passes_64_bits(main_module):
    n = main_module.LONG_BRUTE_FORCE_LEN
    assert 95**n > 2**64 >= 95 ** (n - 1)


def test_a_huge_length_refuses_without_overflow(main_module, tmp_path, capsys):
    result = _run(main_module, tmp_path, "hcatBruteForce", 200, non_interactive=True)
    assert result == (False, 0)
    assert "--force-long" in capsys.readouterr().out


def test_a_huge_length_asks_without_overflow(main_module, tmp_path):
    assert _run(main_module, tmp_path, "hcatBruteForce", 200, answer="n") == (False, 0)


def test_the_size_text_is_pinned_for_length_12(main_module, tmp_path, capsys):
    _run(main_module, tmp_path, "hcatBruteForce", 12, non_interactive=True)
    out = capsys.readouterr().out
    assert "95^12 (about 5.4e23)" in out
