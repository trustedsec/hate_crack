"""Startup check that drops hcatTuning options the installed hashcat refuses."""

import inspect
import subprocess

import pytest

from hate_crack import hashcat_paths


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


def _probe(rejected=(), runnable=True):
    """probe_options double: refuses any group whose option name is in ``rejected``."""
    calls = []

    def probe(hcat_bin, tokens):
        tokens = tuple(tokens)
        calls.append(tokens)
        if not runnable:
            return False, "No such file or directory"
        for token in tokens:
            name = token.split("=", 1)[0]
            if name in rejected:
                return False, f"{name} is not an option, or is short for more than one."
        return True, ""

    probe.calls = calls
    return probe


def test_groups_attach_a_separate_value_to_its_long_option(main_module):
    groups = main_module._tuning_option_groups(
        ["-w", "3", "--status-timer", "5", "--force", "--x=1", "--hwmon-disable", "-O"]
    )
    assert groups == [
        ["-w"],
        ["3"],
        ["--status-timer", "5"],
        ["--force"],
        ["--x=1"],
        ["--hwmon-disable"],
        ["-O"],
    ]


def test_empty_tuning_is_not_probed(main_module, monkeypatch):
    probe = _probe()
    monkeypatch.setattr(hashcat_paths, "probe_options", probe)
    assert main_module._drop_unsupported_tuning_flags("", "hc") == ""
    assert probe.calls == []


def test_short_options_only_are_not_probed(main_module, monkeypatch):
    probe = _probe()
    monkeypatch.setattr(hashcat_paths, "probe_options", probe)
    assert main_module._drop_unsupported_tuning_flags("-w 3", "hc") == "-w 3"
    assert probe.calls == []


def test_accepted_tuning_is_returned_verbatim_after_one_probe(main_module, monkeypatch):
    probe = _probe()
    monkeypatch.setattr(hashcat_paths, "probe_options", probe)
    tuning = "--status-timer 5  -w 3"
    assert main_module._drop_unsupported_tuning_flags(tuning, "hc") == tuning
    assert probe.calls == [(), ("--status-timer", "5", "-w", "3")]


def test_a_removed_option_is_dropped_with_a_warning(main_module, monkeypatch, capsys):
    monkeypatch.setattr(
        hashcat_paths, "probe_options", _probe(rejected={"--spin-damp"})
    )
    result = main_module._drop_unsupported_tuning_flags(
        "-w 3 --spin-damp=10 --force", "hc"
    )
    assert result == "-w 3 --force"
    out = capsys.readouterr().out
    assert "--spin-damp=10" in out
    assert "is not an option" in out


def test_a_separate_value_is_dropped_with_its_option(main_module, monkeypatch):
    monkeypatch.setattr(
        hashcat_paths, "probe_options", _probe(rejected={"--spin-damp"})
    )
    assert (
        main_module._drop_unsupported_tuning_flags("--spin-damp 10 -w 3", "hc")
        == "-w 3"
    )


def test_an_unrunnable_hashcat_changes_nothing(main_module, monkeypatch, capsys):
    monkeypatch.setattr(hashcat_paths, "probe_options", _probe(runnable=False))
    tuning = "--spin-damp=10 -w 3"
    assert main_module._drop_unsupported_tuning_flags(tuning, "hc") == tuning
    assert "[!]" not in capsys.readouterr().out


def test_a_short_option_failure_alone_drops_nothing(main_module, monkeypatch, capsys):
    """If the whole string fails but every --long group passes, keep it all."""

    def probe(hcat_bin, tokens):
        tokens = tuple(tokens)
        if tokens == ():
            return True, ""
        if "-w" in tokens:
            return False, "-w takes a number."
        return True, ""

    monkeypatch.setattr(hashcat_paths, "probe_options", probe)
    tuning = "--force -w x"
    assert main_module._drop_unsupported_tuning_flags(tuning, "hc") == tuning
    out = capsys.readouterr().out
    assert "[!]" in out
    assert "-w takes a number" in out
    assert "takes a number.)" not in out
    assert "will fail" in out
    assert "config.json" in out


def test_an_unbalanced_quote_leaves_the_tuning_alone(main_module, monkeypatch):
    probe = _probe()
    monkeypatch.setattr(hashcat_paths, "probe_options", probe)
    tuning = "--status-timer 'oops"
    assert main_module._drop_unsupported_tuning_flags(tuning, "hc") == tuning
    assert probe.calls == []


def test_the_drop_warning_has_no_doubled_period(main_module, monkeypatch, capsys):
    monkeypatch.setattr(
        hashcat_paths, "probe_options", _probe(rejected={"--spin-damp"})
    )
    main_module._drop_unsupported_tuning_flags("--spin-damp=10", "hc")
    assert ".)" not in capsys.readouterr().out


def test_an_option_refused_only_because_of_version_is_kept(
    main_module, monkeypatch, capsys
):
    """hashcat rejects --stdout next to --version; that is not a stale option."""

    def run(cmd, **kwargs):
        if "--spin-damp=10" in cmd:
            err = "--spin-damp is not an option, or is short for more than one.\n"
        elif "--stdout" in cmd:
            err = "--stdout cannot be combined with --version.\n"
        else:
            return subprocess.CompletedProcess(cmd, 0, stdout="v", stderr="")
        return subprocess.CompletedProcess(cmd, 254, stdout="", stderr=err)

    monkeypatch.setattr(hashcat_paths.subprocess, "run", run)
    result = main_module._drop_unsupported_tuning_flags(
        "--stdout --spin-damp=10 -w 3", "hc"
    )
    assert result == "--stdout -w 3"
    assert "--stdout" not in capsys.readouterr().out


def test_check_tuning_flags_rebinds_the_global(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "hcatTuning", "--spin-damp=10 -w 3")
    monkeypatch.setattr(main_module, "hcatBin", "hc")
    monkeypatch.setattr(
        hashcat_paths, "probe_options", _probe(rejected={"--spin-damp"})
    )
    main_module.check_tuning_flags()
    assert main_module.hcatTuning == "-w 3"


def test_main_checks_tuning_outside_skip_init_after_the_O_strip():
    from hate_crack import main as hc_main

    source = inspect.getsource(hc_main.main)
    call = source.index("check_tuning_flags()")
    assert source.rindex("if not SKIP_INIT", 0, call) > source.index(
        "disable_optimized_kernel()"
    )
