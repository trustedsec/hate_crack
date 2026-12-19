"""Collecting founds from a combined-left list with `hashcat --show`."""

import hashlib
import shutil
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import hate_crack.main as hc_main
from hate_crack.hashmob_submit import Found


def _fake_run(stdout=b"", stderr=b"", returncode=0, seen=None):
    def run(cmd, **kwargs):
        if seen is not None:
            seen.append(cmd)
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    return run


@pytest.mark.parametrize("potfile", ["/tmp/x.pot", ""])
def test_collect_builds_show_command(monkeypatch, potfile):
    seen = []
    monkeypatch.setattr(hc_main, "hcatBin", "hashcat")
    monkeypatch.setattr(hc_main, "hcatPotfilePath", potfile)
    monkeypatch.setattr(hc_main.subprocess, "run", _fake_run(seen=seen))
    assert hc_main._collect_hashmob_founds(1000, "left.txt") == []
    cmd = seen[0]
    for token in ("--show", "-m", "1000", "--outfile-format", "1,3", "left.txt"):
        assert token in cmd
    assert "--username" not in cmd
    pot = [a for a in cmd if str(a).startswith("--potfile-path=")]
    assert pot == ([f"--potfile-path={potfile}"] if potfile else [])


def test_collect_parses_and_drops_noise(monkeypatch):
    out = (
        b"aa11:" + b"hc-fixture-1".hex().encode() + b"\n"
        b"Hash parsing error: bad line\n"
        b"\n"
        b"bb22:" + b"hc-fixture-2".hex().encode() + b"\n"
    )
    monkeypatch.setattr(hc_main.subprocess, "run", _fake_run(stdout=out))
    assert hc_main._collect_hashmob_founds(0, "left.txt") == [
        Found("aa11", b"hc-fixture-1"),
        Found("bb22", b"hc-fixture-2"),
    ]


def test_collect_nonzero_exit_returns_none(monkeypatch):
    monkeypatch.setattr(
        hc_main.subprocess, "run", _fake_run(stderr=b"boom\nlast line", returncode=255)
    )
    warn = MagicMock()
    monkeypatch.setattr(hc_main, "get_ui", lambda: SimpleNamespace(warn=warn))
    assert hc_main._collect_hashmob_founds(0, "left.txt") is None
    warned = " ".join(str(call.args[0]) for call in warn.call_args_list)
    assert "255" in warned
    assert "last line" in warned


@pytest.mark.skipif(shutil.which("hashcat") is None, reason="hashcat not installed")
def test_collect_against_real_hashcat(monkeypatch, tmp_path):
    cracked = "hc fixture-\u00e9".encode()
    other = b"hc-fixture-other"
    h_cracked = hashlib.md5(cracked).hexdigest()  # noqa: S324
    h_other = hashlib.md5(other).hexdigest()  # noqa: S324
    left = tmp_path / "left.txt"
    pot = tmp_path / "test.pot"
    colon = b"hc:fix"
    h_colon = hashlib.md5(colon).hexdigest()  # noqa: S324
    left.write_text(f"{h_cracked}\n{h_other}\n{h_colon}\n")
    # hashcat writes plaintexts containing ":" hex-wrapped in the potfile.
    pot.write_bytes(
        h_cracked.encode()
        + b":"
        + cracked
        + b"\n"
        + h_colon.encode()
        + b":$HEX["
        + colon.hex().encode()
        + b"]\n"
    )
    monkeypatch.setattr(hc_main, "hcatBin", shutil.which("hashcat"))
    monkeypatch.setattr(hc_main, "hcatPotfilePath", str(pot))
    assert hc_main._collect_hashmob_founds(0, str(left)) == [
        Found(h_cracked, cracked),
        Found(h_colon, colon),
    ]
