"""ctrl-C stops hashcat with SIGTERM so it can save its restore point."""

import signal
import subprocess
from unittest.mock import patch

import pytest

from hate_crack import attack_coverage as ac
from hate_crack import process_control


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
    rules.write_text("c\n$1\n")
    return {"hashes": str(hashes), "wordlist": str(wordlist), "rules": str(rules)}


@pytest.fixture
def store(env):
    ac.reset_store()
    ac.clear_target_memo()
    yield ac.get_store(env["hashes"])
    ac.reset_store()
    ac.clear_target_memo()


def _factory(events, *, exit_after_sigterm=True):
    class OrderedFakePopen:
        def __init__(self, cmd, **kwargs):
            self.pid = 4242
            self.returncode = None
            events.append(("spawn", signal.getsignal(signal.SIGINT)))

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            if timeout is None:
                raise KeyboardInterrupt
            if not exit_after_sigterm:
                raise subprocess.TimeoutExpired("hashcat", timeout)
            self.returncode = 2
            return 2

        def terminate(self):
            events.append(("terminate",))

        def kill(self):
            events.append(("kill",))

    return OrderedFakePopen


def _interrupt(main_module, env, popen, *, spec=None):
    with (
        patch.object(main_module.subprocess, "Popen", popen),
        patch.object(main_module, "_coverage_enabled", True),
        patch.object(main_module, "_brain_enabled", False),
        patch.object(main_module, "non_interactive", False),
        patch("builtins.input", lambda *a: "y"),
    ):
        main_module._run_hcat_cmd(
            [
                "hashcat",
                "-m",
                "1000",
                env["hashes"],
                env["wordlist"],
                "-r",
                env["rules"],
            ],
            attack_name="Dictionary",
            coverage=spec,
        )


def test_ctrl_c_sends_sigterm_then_waits_and_does_not_kill(main_module, env, store):
    events = []
    before = signal.getsignal(signal.SIGINT)
    _interrupt(main_module, env, _factory(events))
    assert events == [
        ("spawn", signal.SIG_IGN),
        ("wait", None),
        ("terminate",),
        ("wait", process_control.TERMINATE_GRACE_S),
    ]
    assert signal.getsignal(signal.SIGINT) is before


def test_hashcat_that_ignores_sigterm_is_killed_after_the_grace(
    main_module, env, store
):
    events = []
    _interrupt(main_module, env, _factory(events, exit_after_sigterm=False))
    assert events[-2:] == [("wait", process_control.TERMINATE_GRACE_S), ("kill",)]


def test_an_interrupted_run_records_no_coverage(main_module, env, store):
    spec = ac.CoverageSpec(
        hash_file=env["hashes"],
        wordlists=(env["wordlist"],),
        rule_files=(env["rules"],),
    )
    _interrupt(main_module, env, _factory([]), spec=spec)
    assert ac.plan_run(spec).covered_count == 0


def test_companions_are_still_killed(main_module, env):
    events = []

    class Companion:
        def kill(self):
            events.append(("companion-kill",))

        def wait(self, timeout=None):
            return 0

    with (
        patch.object(main_module.subprocess, "Popen", _factory(events)),
        patch.object(main_module, "_brain_enabled", False),
    ):
        main_module._run_hcat_cmd_uncovered(
            ["hashcat", "-m", "0", env["hashes"]], companion_procs=[Companion()]
        )
    assert ("companion-kill",) in events
    assert events.index(("terminate",)) < events.index(("companion-kill",))
