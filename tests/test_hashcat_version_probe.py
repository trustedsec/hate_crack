"""hashcat_paths.hashcat_version: the build string coverage records per run."""

import subprocess

import pytest

from hate_crack import hashcat_paths


@pytest.fixture(autouse=True)
def _fresh_cache():
    hashcat_paths.reset_version_cache()
    yield
    hashcat_paths.reset_version_cache()


def _fake_run(calls, *, returncode=0, stdout=b"v8.0.0-255-g01bcc9677\n"):
    def run(cmd, **kwargs):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout)

    return run


def test_returns_the_first_line_and_memoizes(monkeypatch):
    calls = []
    monkeypatch.setattr(hashcat_paths.subprocess, "run", _fake_run(calls))
    assert hashcat_paths.hashcat_version("hc") == "v8.0.0-255-g01bcc9677"
    assert hashcat_paths.hashcat_version("hc") == "v8.0.0-255-g01bcc9677"
    assert calls == [["hc", "--version"]]


def test_nonzero_exit_is_unknown(monkeypatch):
    calls = []
    monkeypatch.setattr(
        hashcat_paths.subprocess, "run", _fake_run(calls, returncode=254)
    )
    assert hashcat_paths.hashcat_version("hc") == ""


def test_missing_binary_is_unknown():
    assert hashcat_paths.hashcat_version("/nonexistent/hashcat-xyz") == ""


def test_reset_version_cache_drops_the_string(monkeypatch):
    calls = []
    monkeypatch.setattr(hashcat_paths.subprocess, "run", _fake_run(calls))
    hashcat_paths.hashcat_version("hc")
    hashcat_paths.reset_version_cache()
    hashcat_paths.hashcat_version("hc")
    assert len(calls) == 2
