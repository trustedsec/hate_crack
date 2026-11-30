"""Fingerprint's runtime guard: hashcat's own estimate, with a fallback."""

from unittest.mock import patch

import pytest

from hate_crack import hashcat_paths


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def eta_supported(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda b, p: True)


CMD = ["hashcat", "-m", "1000", "h.txt", "-a", "1", "l.txt", "r.txt"]


def test_zero_limit_never_probes(main_module, eta_supported):
    with patch("hate_crack.main.eta_probe.estimate_runtime") as est:
        assert main_module._fingerprint_runtime_guard(CMD, "step", 0) is True
    est.assert_not_called()


def test_under_budget_runs_and_says_so(main_module, eta_supported):
    with (
        patch("hate_crack.main.eta_probe.estimate_runtime", return_value=90.0),
        patch("hate_crack.main.get_ui") as get_ui,
    ):
        assert main_module._fingerprint_runtime_guard(CMD, "step", 3600) is True
    assert "step" in get_ui.return_value.say.call_args.args[0]


def test_over_budget_skips_with_a_warning(main_module, eta_supported):
    with (
        patch("hate_crack.main.eta_probe.estimate_runtime", return_value=7200.0),
        patch("hate_crack.main.get_ui") as get_ui,
    ):
        assert main_module._fingerprint_runtime_guard(CMD, "step", 3600) is False
    message = get_ui.return_value.warn.call_args.args[0]
    assert "step" in message and "Skipping" in message


def test_probe_gets_the_exact_command(main_module, eta_supported):
    with patch("hate_crack.main.eta_probe.estimate_runtime", return_value=1.0) as est:
        main_module._fingerprint_runtime_guard(list(CMD), "step", 3600)
    assert est.call_args.args[0] == CMD


def test_no_estimate_falls_back_to_running(main_module, eta_supported):
    with (
        patch("hate_crack.main.eta_probe.estimate_runtime", return_value=None),
        patch("hate_crack.main.get_ui"),
    ):
        assert main_module._fingerprint_runtime_guard(CMD, "step", 3600) is True


def test_unsupported_build_falls_back_without_probing(main_module, monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda b, p: False)
    with (
        patch("hate_crack.main.eta_probe.estimate_runtime") as est,
        patch("hate_crack.main.get_ui"),
    ):
        assert main_module._fingerprint_runtime_guard(CMD, "step", 3600) is True
    est.assert_not_called()


def test_combine_skips_hashcat_when_over_budget(main_module, eta_supported, tmp_path):
    left = tmp_path / "l.txt"
    left.write_text("a\n")
    with (
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", ""),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch("hate_crack.main.eta_probe.estimate_runtime", return_value=1e9),
        patch("hate_crack.main._run_hcat_cmd") as run,
        patch("hate_crack.main.get_ui"),
    ):
        main_module._fingerprint_combine(
            "1000",
            str(tmp_path / "h.txt"),
            str(left),
            str(left),
            label="Fingerprint self-combination (length 7)",
            limit=0,
            runtime_limit=60,
        )
    run.assert_not_called()


def test_combine_cmd_matches_what_runs(main_module, tmp_path):
    with (
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", "-w 3"),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch("hate_crack.main._run_hcat_cmd") as run,
    ):
        built = main_module._fingerprint_combine_cmd("1000", "h.txt", "l", "r")
        main_module._fingerprint_run_combine("1000", "h.txt", "l", "r")
    assert run.call_args.args[0] == built
    assert built[built.index("-a") + 1] == "1"
    assert built[built.index("-a") + 6 : built.index("-a") + 8] == ["l", "r"]


def test_negative_limit_is_off_and_warns_once(main_module, eta_supported):
    with (
        patch.object(main_module, "_fingerprint_runtime_warned", False),
        patch("hate_crack.main.eta_probe.estimate_runtime") as est,
        patch("hate_crack.main.get_ui") as get_ui,
    ):
        assert main_module._fingerprint_runtime_guard(CMD, "step", -1) is True
        assert main_module._fingerprint_runtime_guard(CMD, "step", -1) is True
    est.assert_not_called()
    assert get_ui.return_value.warn.call_count == 1
    message = get_ui.return_value.warn.call_args.args[0]
    assert "hcatFingerprintMaxRuntime" in message and "-1" in message


def test_interrupted_probe_skips_the_step(main_module, eta_supported):
    with (
        patch(
            "hate_crack.main.eta_probe.estimate_runtime",
            side_effect=KeyboardInterrupt,
        ),
        patch("hate_crack.main.get_ui") as get_ui,
    ):
        assert main_module._fingerprint_runtime_guard(CMD, "step", 3600) is False
    message = get_ui.return_value.warn.call_args.args[0]
    assert "step" in message and "interrupted" in message


def test_probe_uses_the_fingerprint_timeout(main_module, eta_supported):
    with patch("hate_crack.main.eta_probe.estimate_runtime", return_value=1.0) as est:
        main_module._fingerprint_runtime_guard(list(CMD), "step", 3600)
    assert est.call_args.kwargs["timeout"] == main_module._FINGERPRINT_PROBE_TIMEOUT


def _drive_fingerprint(main_module, tmp_path, **kwargs):
    """Run hcatFingerprint one pass, with everything that touches hashcat patched."""
    hashfile = tmp_path / "hashes.txt"
    (tmp_path / "hashes.txt.out").write_text("deadbeef:placeholder\n")
    counts = iter([1, 1])
    with (
        patch.object(main_module, "lineCount", lambda _p: next(counts, 1)),
        patch.object(main_module, "_fingerprint_expand_new"),
        patch.object(main_module, "hcatHybrid"),
        patch.object(main_module, "hcatWordlists", str(tmp_path)),
        patch.object(main_module, "hcatFingerprintWordlist", []),
    ):
        main_module.hcatFingerprint("1000", str(hashfile), max_expander_len=7, **kwargs)


def test_hcatFingerprint_runtime_limit_defaults_to_config(main_module, tmp_path):
    with (
        patch.object(main_module, "hcatFingerprintMaxRuntime", 1234),
        patch.object(main_module, "_fingerprint_combine") as combine,
    ):
        _drive_fingerprint(main_module, tmp_path)
    assert combine.call_args.kwargs["runtime_limit"] == 1234


def test_hcatFingerprint_explicit_zero_runtime_limit_is_forwarded(
    main_module, tmp_path
):
    with (
        patch.object(main_module, "hcatFingerprintMaxRuntime", 1234),
        patch.object(main_module, "_fingerprint_combine") as combine,
    ):
        _drive_fingerprint(main_module, tmp_path, runtime_limit=0)
    assert combine.call_args.kwargs["runtime_limit"] == 0


@pytest.mark.parametrize("runtime_ok", [False, True])
def test_dictionary_branch_respects_the_runtime_guard(
    main_module, tmp_path, runtime_ok
):
    dict_path = tmp_path / "words.txt"
    dict_path.write_text("winter\n")
    with (
        patch.object(main_module, "_fingerprint_combine"),
        patch.object(main_module, "_fingerprint_keyspace_guard", return_value=True),
        patch.object(
            main_module, "_fingerprint_runtime_guard", return_value=runtime_ok
        ),
        patch.object(main_module, "_fingerprint_combine_cmd", return_value=["built"]),
        patch.object(main_module, "_fingerprint_run_combine") as run,
    ):
        _drive_fingerprint(main_module, tmp_path, dictionary_wordlist=str(dict_path))
    if not runtime_ok:
        run.assert_not_called()
    else:
        assert run.call_count == 2
        assert run.call_args_list[0].kwargs["cmd"] == ["built"]


def test_config_key():
    from hate_crack.config_schema import CONFIG_SCHEMA

    row = next(e for e in CONFIG_SCHEMA if e.legacy == "hcatFingerprintMaxRuntime")
    assert (row.env, row.type, row.default, row.home) == (
        "HCAT_FINGERPRINT_MAX_RUNTIME",
        "int",
        0,
        "json",
    )
