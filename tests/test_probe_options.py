"""hashcat_paths.probe_options: does this hashcat accept these options?"""

import subprocess

from hate_crack import hashcat_paths


def _fake_run(calls, returncode, stderr=""):
    def run(cmd, **kwargs):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, returncode, stdout="", stderr=stderr)

    return run


def test_accepted_options(monkeypatch):
    calls = []
    monkeypatch.setattr(hashcat_paths.subprocess, "run", _fake_run(calls, 0))
    assert hashcat_paths.probe_options("hc", ["--status-timer", "5"]) == (True, "")
    assert calls == [["hc", "--status-timer", "5", "--version"]]


def test_refused_option_reports_hashcats_reason(monkeypatch):
    msg = "--spin-damp is not an option, or is short for more than one.\n"
    monkeypatch.setattr(hashcat_paths.subprocess, "run", _fake_run([], 254, msg))
    accepted, reason = hashcat_paths.probe_options("hc", ["--spin-damp=10"])
    assert accepted is False
    assert reason == "--spin-damp is not an option, or is short for more than one."


def test_refusal_without_output_names_the_exit_code(monkeypatch):
    monkeypatch.setattr(hashcat_paths.subprocess, "run", _fake_run([], 255))
    assert hashcat_paths.probe_options("hc", ["--x"]) == (False, "exit 255")


def test_missing_binary_is_not_accepted():
    accepted, reason = hashcat_paths.probe_options("/nonexistent/hashcat-xyz", [])
    assert accepted is False
    assert reason


def test_refusal_caused_only_by_version_proves_the_option_was_parsed(monkeypatch):
    msg = "--stdout cannot be combined with --version.\n"
    monkeypatch.setattr(hashcat_paths.subprocess, "run", _fake_run([], 254, msg))
    assert hashcat_paths.probe_options("hc", ["--stdout"]) == (True, "")


def test_non_utf8_output_is_decoded_leniently(monkeypatch):
    seen = {}

    def run(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 254, stdout="", stderr="bad")

    monkeypatch.setattr(hashcat_paths.subprocess, "run", run)
    hashcat_paths.probe_options("hc", ["--x"])
    assert seen["errors"] == "replace"
