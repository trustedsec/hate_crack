"""hate_crack.eta_probe: hashcat's own runtime estimate for a command."""

import subprocess
from types import SimpleNamespace

import pytest

from hate_crack import eta_probe, hashcat_paths

QUIET = '{ "devices": [ { "device_id": 2, "progress": 47159, "runtime": 4116.26 } ], "estimated_runtime": 7109393 }\n'
GLUED = 'Initialized backend devices{ "devices": [ { "device_id": 2, "progress": 47159, "runtime": 4117.38 } ], "estimated_runtime": 7111323 }\n'
OLD_BUILD = '{ "devices": [ { "device_id": 1, "progress": 1, "runtime": 1.0 } ] }\n'


def test_parse_quiet_output():
    assert eta_probe.parse_estimated_runtime(QUIET) == pytest.approx(7109.393)


def test_parse_ignores_text_after_the_json():
    assert eta_probe.parse_estimated_runtime(
        QUIET.rstrip("\n") + " trailing\n"
    ) == pytest.approx(7109.393)


def test_parse_json_glued_to_a_status_message():
    text = "hashcat (v8) starting\n\n" + GLUED + "Started: x\nStopped: y\n"
    assert eta_probe.parse_estimated_runtime(text) == pytest.approx(7111.323)


@pytest.mark.parametrize(
    "text",
    [
        OLD_BUILD,
        "",
        "no json here\n",
        '{ "devices": [ broken\n',
        '{ "devices": [], "estimated_runtime": "soon" }\n',
        '{ "devices": [], "estimated_runtime": -5 }\n',
        '{ "devices": [], "estimated_runtime": true }\n',
    ],
)
def test_parse_returns_none_without_a_usable_estimate(text):
    assert eta_probe.parse_estimated_runtime(text) is None


def test_supports_eta_needs_both_flags(monkeypatch):
    monkeypatch.setattr(
        hashcat_paths, "help_mentions", lambda b, p: p == r"--progress-only\b"
    )
    assert eta_probe.supports_eta("hc") is False
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda b, p: True)
    assert eta_probe.supports_eta("hc") is True


def test_estimate_runtime_appends_the_probe_flags(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=QUIET, stderr="")

    monkeypatch.setattr(eta_probe.subprocess, "run", fake_run)
    result = eta_probe.estimate_runtime(["hashcat", "-a", "1", "l", "r"], timeout=9)
    assert result == pytest.approx(7109.393)
    assert seen["argv"] == [
        "hashcat",
        "-a",
        "1",
        "l",
        "r",
        "--progress-only",
        "--status-json",
        "--quiet",
    ]
    assert seen["kwargs"]["timeout"] == 9
    assert seen["kwargs"]["capture_output"] is True
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL


@pytest.mark.parametrize(
    "outcome",
    [
        SimpleNamespace(returncode=255, stdout=QUIET, stderr="boom"),
        subprocess.TimeoutExpired(cmd="hashcat", timeout=1),
        OSError("no such file"),
    ],
)
def test_estimate_runtime_none_on_failure(monkeypatch, outcome):
    def fake_run(argv, **kwargs):
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(eta_probe.subprocess, "run", fake_run)
    assert eta_probe.estimate_runtime(["hashcat"]) is None
