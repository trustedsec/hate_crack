"""_run_hcat_cmd records the hashcat build and drops coverage a fix made stale."""

from unittest.mock import patch

import pytest

from hate_crack import attack_coverage as ac
from hate_crack import hashcat_paths

CURRENT = "v8.0.0-255-g01bcc9677"
BEFORE_TGS_FIX = "v8.0.0-200-gaaaaaaaaa"


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def env(tmp_path):
    hashes = tmp_path / "target.txt"
    hashes.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("alpha\nbravo\n")
    rules = tmp_path / "r.rule"
    rules.write_text("c\n$1\nu\n")
    return {"hashes": str(hashes), "wordlist": str(wordlist), "rules": str(rules)}


@pytest.fixture
def store(env):
    ac.reset_store()
    ac.clear_target_memo()
    yield ac.get_store(env["hashes"])
    ac.reset_store()
    ac.clear_target_memo()


class FakePopen:
    def __init__(self, returncode):
        self.pid = 4242
        self.returncode = returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        pass

    def terminate(self):
        pass


def _run(main_module, env, mode, version, launches):
    def fake_popen(cmd, **kwargs):
        launches.append(list(cmd))
        return FakePopen(1)

    spec = ac.CoverageSpec(
        hash_file=env["hashes"],
        wordlists=(env["wordlist"],),
        rule_files=(env["rules"],),
    )
    cmd = ["hashcat", "-m", mode, env["hashes"], env["wordlist"], "-r", env["rules"]]
    with (
        patch.object(main_module.subprocess, "Popen", fake_popen),
        patch.object(main_module, "_coverage_enabled", True),
        patch.object(main_module, "_brain_enabled", False),
        patch.object(main_module, "non_interactive", False),
        patch.object(hashcat_paths, "hashcat_version", lambda _bin="hashcat": version),
        patch("builtins.input", lambda *a: "y"),
    ):
        main_module._run_hcat_cmd(cmd, attack_name="Dictionary", coverage=spec)


def test_cmd_hash_mode_forms(main_module):
    assert main_module._cmd_hash_mode(["hashcat", "-m", "13100", "h"]) == "13100"
    assert main_module._cmd_hash_mode(["hashcat", "--hash-type=1000"]) == "1000"
    assert main_module._cmd_hash_mode(["hashcat", "--hash-type", "0"]) == "0"
    assert main_module._cmd_hash_mode(["hashcat", "h", "w"]) == ""
    assert main_module._cmd_hash_mode(["hashcat", "-m"]) == ""


def test_a_completed_run_records_build_and_mode(main_module, store, env):
    _run(main_module, env, "13100", CURRENT, [])
    target = ac.target_id(env["hashes"])
    assert store.coverage_builds(target) == {(CURRENT, "13100")}


def test_coverage_from_before_the_fix_is_dropped_and_rerun(
    main_module, store, env, capsys
):
    launches = []
    _run(main_module, env, "13100", BEFORE_TGS_FIX, launches)
    _run(main_module, env, "13100", CURRENT, launches)
    assert len(launches) == 2
    out = capsys.readouterr().out
    assert "fc7a5fc6" in out and BEFORE_TGS_FIX in out
    assert f"was recorded by hashcat {BEFORE_TGS_FIX}, before fc7a5fc6" in out
    assert "an unrecorded build" not in out
    target = ac.target_id(env["hashes"])
    assert store.coverage_builds(target) == {(CURRENT, "13100")}


def test_the_reset_happens_once(main_module, store, env):
    launches = []
    _run(main_module, env, "13100", BEFORE_TGS_FIX, launches)
    _run(main_module, env, "13100", CURRENT, launches)
    _run(main_module, env, "13100", CURRENT, launches)
    assert len(launches) == 2


def test_unknown_recorded_build_is_dropped(main_module, store, env, capsys):
    launches = []
    _run(main_module, env, "13100", "", launches)
    _run(main_module, env, "13100", CURRENT, launches)
    assert len(launches) == 2
    out = capsys.readouterr().out
    assert (
        "was recorded before hate_crack tracked the hashcat build, before fc7a5fc6"
        in out
    )
    assert "recorded by hashcat an unrecorded" not in out


def test_a_mode_without_a_fix_keeps_its_coverage(main_module, store, env):
    launches = []
    _run(main_module, env, "1000", "v7.1.2", launches)
    _run(main_module, env, "1000", CURRENT, launches)
    assert len(launches) == 1


def test_a_current_build_without_the_fix_keeps_coverage(main_module, store, env):
    launches = []
    _run(main_module, env, "13100", "v7.1.2", launches)
    _run(main_module, env, "13100", "v8.0.0-100-gbbbbbbbbb", launches)
    assert len(launches) == 1


def test_specless_runs_are_logged_but_are_not_coverage_builds(main_module, store, env):
    with (
        patch.object(main_module.subprocess, "Popen", lambda cmd, **kw: FakePopen(1)),
        patch.object(main_module, "_coverage_enabled", True),
        patch.object(main_module, "_brain_enabled", False),
        patch.object(hashcat_paths, "hashcat_version", lambda _bin="hashcat": CURRENT),
    ):
        main_module._run_hcat_cmd(
            ["hashcat", "-m", "13100", env["hashes"]],
            attack_name="PRINCE",
            hash_file=env["hashes"],
        )
    target = ac.target_id(env["hashes"])
    # A history row: not a coverage build, but it carries the build.
    assert store.coverage_builds(target) == set()
    assert [row[0] for row in store.history(target)] == ["PRINCE"]
