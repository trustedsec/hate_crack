"""The `hashmob submit-founds` subcommand: exit codes, dry run, never prompts."""

import builtins
import hashlib
import sys

import pytest

import hate_crack.api as hc_api
import hate_crack.main as hc_main
from hate_crack.api import SubmitResult, _digest_for_type
from hate_crack.hashmob_submit import Found


def _md5(plain: bytes) -> str:
    return hashlib.md5(plain, usedforsecurity=False).hexdigest()  # nosec B324


VERIFIED = Found(_md5(b"hc-fixture-1"), b"hc-fixture-1")
UNVERIFIED = Found("aa11bb22", b"hc-fixture-2")  # mode 99999 is not checkable


def _run(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["hate_crack.py"] + argv)
    with pytest.raises(SystemExit) as exc:
        hc_main.main()
    return exc.value.code


@pytest.fixture
def harness(monkeypatch, tmp_path):
    """Patch collection and submission; record every submit call."""
    calls = []
    state = {"founds": [VERIFIED], "result": SubmitResult(submitted=1)}
    monkeypatch.setattr(
        hc_main, "_collect_hashmob_founds", lambda mode, path: state["founds"]
    )

    def fake_submit(mode, entries, **kw):
        calls.append((mode, list(entries)))
        return state["result"]

    monkeypatch.setattr(hc_api, "submit_hashmob_founds", fake_submit)

    def make(name="combined_left_all_0.txt"):
        p = tmp_path / name
        p.write_text("x\n")
        return str(p)

    return calls, state, make


def test_cli_requires_yes_or_dry_run(monkeypatch, harness):
    calls, _state, make = harness
    code = _run(monkeypatch, ["hashmob", "submit-founds", "--file", make()])
    assert code == 2
    assert calls == []


def test_cli_dry_run_prints_counts_and_sends_nothing(monkeypatch, harness, capsys):
    calls, _state, make = harness
    code = _run(
        monkeypatch, ["hashmob", "submit-founds", "--file", make(), "--dry-run"]
    )
    assert code == 0
    assert calls == []
    assert "1 verified, 0 unverified, 0 invalid, 0 already submitted" in (
        capsys.readouterr().out
    )


def test_cli_infers_mode_from_filename(monkeypatch, harness):
    calls, state, make = harness
    plain = b"hc-fixture-1"
    state["founds"] = [Found(_digest_for_type("1000", plain), plain)]
    code = _run(
        monkeypatch,
        [
            "hashmob",
            "submit-founds",
            "--file",
            make("combined_left_all_1000.txt"),
            "--yes",
        ],
    )
    assert code == 0
    assert [c[0] for c in calls] == [1000]


def test_cli_mode_flag_overrides_and_is_required_for_unknown_name(monkeypatch, harness):
    calls, _state, make = harness
    path = make("hashes.txt")
    assert _run(monkeypatch, ["hashmob", "submit-founds", "--file", path, "--yes"]) == 2
    assert calls == []
    code = _run(
        monkeypatch,
        ["hashmob", "submit-founds", "--file", path, "--mode", "0", "--yes"],
    )
    assert code == 0
    assert [c[0] for c in calls] == [0]
    # The flag also beats a filename that names a different mode.
    code = _run(
        monkeypatch,
        [
            "hashmob",
            "submit-founds",
            "--file",
            make("combined_left_all_1000.txt"),
            "--mode",
            "0",
            "--yes",
        ],
    )
    assert code == 0
    assert [c[0] for c in calls] == [0, 0]


def test_cli_missing_file_is_usage_error(monkeypatch, harness, tmp_path):
    calls, _state, _make = harness
    missing = str(tmp_path / "combined_left_all_0.txt")
    code = _run(monkeypatch, ["hashmob", "submit-founds", "--file", missing, "--yes"])
    assert code == 2
    assert calls == []


def test_cli_excludes_unverified_unless_flagged(monkeypatch, harness):
    calls, state, make = harness
    state["founds"] = [VERIFIED, UNVERIFIED]
    path = make("hashes.txt")
    base = ["hashmob", "submit-founds", "--file", path, "--mode", "99999", "--yes"]
    # Mode 99999 is not verifiable, so everything is unverified and excluded.
    assert _run(monkeypatch, base) == 0
    assert calls == []
    assert _run(monkeypatch, base + ["--include-unverified"]) == 0
    assert len(calls) == 1 and len(calls[0][1]) == 2

    # In a verifiable mode the verified one goes alone by default.
    calls.clear()
    state["founds"] = [VERIFIED]
    assert (
        _run(
            monkeypatch,
            ["hashmob", "submit-founds", "--file", path, "--mode", "0", "--yes"],
        )
        == 0
    )
    assert len(calls) == 1 and len(calls[0][1]) == 1


def test_cli_exit_1_on_failed_batches(monkeypatch, harness):
    _calls, state, make = harness
    state["result"] = SubmitResult(submitted=0, failed=1, errors=["boom"])
    code = _run(monkeypatch, ["hashmob", "submit-founds", "--file", make(), "--yes"])
    assert code == 1


def test_cli_exit_1_when_hashcat_show_fails(monkeypatch, harness):
    calls, state, make = harness
    state["founds"] = None
    code = _run(monkeypatch, ["hashmob", "submit-founds", "--file", make(), "--yes"])
    assert code == 1
    assert calls == []


def test_cli_nothing_new_exits_0(monkeypatch, harness):
    calls, state, make = harness
    state["founds"] = []
    code = _run(monkeypatch, ["hashmob", "submit-founds", "--file", make(), "--yes"])
    assert code == 0
    assert calls == []


def test_cli_never_prompts(monkeypatch, harness):
    def no_input(*a, **k):
        raise AssertionError("the scripted CLI must never prompt")

    monkeypatch.setattr(builtins, "input", no_input)
    _calls, state, make = harness
    state["founds"] = [VERIFIED, UNVERIFIED]
    path = make()
    assert _run(monkeypatch, ["hashmob", "submit-founds", "--file", path, "--yes"]) == 0
    assert (
        _run(monkeypatch, ["hashmob", "submit-founds", "--file", path, "--dry-run"])
        == 0
    )
