"""?a brute force to length 10+ no longer fails fast in hashcat; guard it."""

import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from hate_crack import noninteractive as ni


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
    eof=False,
):
    def _closed_stdin(*a):
        raise EOFError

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
            _closed_stdin
            if eof
            else (_never_prompt if answer is None else (lambda *a: answer)),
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


def _brute_ctx(tmp_path, result):
    calls = []

    def hcatBruteForce(*a, **k):
        calls.append((a, k))
        return result

    return calls, SimpleNamespace(
        hcatHashType="1000",
        hcatHashFile=str(tmp_path / "hashes.txt"),
        hcatBruteForce=hcatBruteForce,
    )


def test_runner_passes_force_long_only_when_set(tmp_path):
    calls, ctx = _brute_ctx(tmp_path, True)
    args = SimpleNamespace(command="brute", min_len=1, max_len=12, force_long=True)
    assert ni.run_noninteractive(ctx, args) == 0
    assert calls[0][1] == {"force_long": True}

    calls, ctx = _brute_ctx(tmp_path, True)
    args = SimpleNamespace(command="brute", min_len=1, max_len=6, force_long=False)
    assert ni.run_noninteractive(ctx, args) == 0
    assert calls[0][1] == {}


def test_runner_exits_1_when_the_guard_refuses(tmp_path):
    _, ctx = _brute_ctx(tmp_path, False)
    args = SimpleNamespace(command="brute", min_len=1, max_len=12, force_long=False)
    assert ni.run_noninteractive(ctx, args) == 1


def _run_main(main_module, monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["hate_crack.py"] + argv)
    monkeypatch.setattr(main_module, "_run_hashcat_show", lambda *a, **k: None)
    with pytest.raises(SystemExit) as excinfo:
        main_module.main()
    return excinfo.value.code


def test_cli_refuses_a_long_brute_force_without_the_flag(
    main_module, monkeypatch, tmp_path
):
    hf = tmp_path / "hashes.txt"
    hf.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    monkeypatch.setattr(
        main_module.subprocess,
        "Popen",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("hashcat launched")),
    )
    assert (
        _run_main(main_module, monkeypatch, ["brute", str(hf), "1000", "--max", "12"])
        == 1
    )


def test_cli_force_long_reaches_the_attack(main_module, monkeypatch, tmp_path):
    hf = tmp_path / "hashes.txt"
    hf.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    seen = []
    monkeypatch.setattr(
        main_module, "hcatBruteForce", lambda *a, **k: seen.append(k) or True
    )
    code = _run_main(
        main_module,
        monkeypatch,
        ["brute", str(hf), "1000", "--max", "12", "--force-long"],
    )
    assert code == 0
    assert seen == [{"force_long": True}]


@pytest.mark.parametrize(
    "fn, name",
    [("hcatBruteForce", "Brute Force"), ("hcatMarkovBruteForce", "Markov Brute Force")],
)
def test_an_interactive_refusal_says_so(main_module, tmp_path, capsys, fn, name):
    _run(main_module, tmp_path, fn, 12, answer="n")
    assert f"[*] {name} cancelled." in capsys.readouterr().out


@pytest.mark.parametrize("fn", ["hcatBruteForce", "hcatMarkovBruteForce"])
def test_a_closed_stdin_fails_closed(main_module, tmp_path, capsys, fn):
    assert _run(main_module, tmp_path, fn, 12, eof=True) == (False, 0)
    assert "cancelled" in capsys.readouterr().out


def test_the_prompt_is_short_and_the_explanation_is_separate(
    main_module, tmp_path, capsys
):
    prompts = []
    with patch("builtins.input", lambda p="": prompts.append(p) or "n"):
        with patch.object(main_module, "non_interactive", False):
            assert main_module._confirm_long_brute_force("Brute Force", 12) is False
    assert prompts == ["Run it anyway? [y/N]: "]
    assert "95^12" in capsys.readouterr().out


def test_markov_refusal_does_not_name_a_flag_it_lacks(main_module, tmp_path, capsys):
    result = _run(
        main_module, tmp_path, "hcatMarkovBruteForce", 12, non_interactive=True
    )
    assert result == (False, 0)
    out = capsys.readouterr().out
    assert "--force-long" not in out
    assert "non-interactive" in out


def test_an_absurd_length_refuses_without_overflow(main_module, tmp_path, capsys):
    result = _run(
        main_module, tmp_path, "hcatBruteForce", 10**400, non_interactive=True
    )
    assert result == (False, 0)
    assert "--force-long" in capsys.readouterr().out
