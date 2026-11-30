"""Plateau stop: watching hashcat's status ticks during a run (item 10)."""

import io
import os
import subprocess
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from hate_crack import attack_coverage as ac
from hate_crack import hashcat_paths
from hate_crack import session_log


def tick(recovered, total=10, est_hour=0, limit=0):
    return (
        '{ "session": "s", "status": 3, "progress": [10, 100], '
        f'"recovered_hashes": [{recovered}, {total}], '
        f'"recovered_est_hour": {est_hour}, "recovered_limit": {limit} }}\n'
    )


PLATEAU = (tick(3, limit=0) + tick(5, est_hour=7, limit=8) + tick(8)).encode()
NO_PLATEAU = (tick(3) + tick(4, est_hour=6)).encode()


class StreamingProc:
    """A hashcat stand-in whose stdout is a byte string.

    With *stops* True, wait() blocks until terminate()/kill() (as a real
    hashcat would keep running until stopped); otherwise it exits at once
    with *natural_rc*.
    """

    def __init__(self, data, *, stops, natural_rc=1):
        self.pid = 4242
        self.stdout = io.BytesIO(data)
        self.returncode = None
        self.calls = []
        self._stops = stops
        self._natural_rc = natural_rc
        self._done = threading.Event()

    def terminate(self):
        self.calls.append("terminate")
        self.returncode = 2  # verified: SIGTERM -> exit 2
        self._done.set()

    def kill(self):
        self.calls.append("kill")
        self.returncode = -9
        self._done.set()

    def wait(self, timeout=None):
        if not self._stops:
            self.returncode = self._natural_rc
            return self.returncode
        if not self._done.wait(5 if timeout is None else timeout):
            if timeout is not None:
                raise subprocess.TimeoutExpired("hashcat", timeout)
            self.returncode = self._natural_rc
        return self.returncode

    def poll(self):
        return self.returncode


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def status_json_supported(monkeypatch):
    monkeypatch.setattr(
        hashcat_paths, "help_mentions", lambda b, p: p == r"--status-json\b"
    )


def _run_uncovered(main_module, proc, mode, *, hash_file, cmd=None):
    seen = {}

    def fake_popen(argv, **kwargs):
        seen["argv"] = list(argv)
        seen["kwargs"] = kwargs
        return proc

    with (
        patch.object(main_module.subprocess, "Popen", fake_popen),
        patch.object(main_module, "plateau_stop", mode),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "lineCount", return_value=0),
        patch.object(
            main_module._terminal_proxy, "proxy_available", return_value=False
        ),
        patch("hate_crack.main._notify") as notify,
        patch("hate_crack.main.sys.stdout", new_callable=io.StringIO) as out,
    ):
        notify.is_suppressed.return_value = False
        notify.get_settings.return_value = MagicMock(enabled=True)
        notify.start_tailer.return_value = None
        completed = main_module._run_hcat_cmd_uncovered(
            cmd or ["hashcat", "-m", "0", hash_file, "x.hcmask"],
            "Brute Force",
            hash_file,
        )
    return completed, seen, notify, out.getvalue()


def test_off_by_default_changes_nothing(main_module, status_json_supported, tmp_path):
    proc = StreamingProc(b"", stops=False)
    _, seen, _, _ = _run_uncovered(
        main_module, proc, "off", hash_file=str(tmp_path / "h.txt")
    )
    assert "--status-json" not in seen["argv"]
    assert "stdout" not in seen["kwargs"]


def test_unsupported_build_changes_nothing(main_module, monkeypatch, tmp_path):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda b, p: False)
    proc = StreamingProc(b"", stops=False)
    _, seen, _, _ = _run_uncovered(
        main_module, proc, "stop", hash_file=str(tmp_path / "h.txt")
    )
    assert "--status-json" not in seen["argv"]
    assert "stdout" not in seen["kwargs"]


@pytest.mark.parametrize("flag", ["--stdout", "--show", "--left", "--keyspace"])
def test_excluded_commands_are_not_watched(
    main_module, status_json_supported, tmp_path, flag
):
    proc = StreamingProc(b"", stops=False)
    _, seen, _, _ = _run_uncovered(
        main_module,
        proc,
        "stop",
        hash_file=str(tmp_path / "h.txt"),
        cmd=["hashcat", flag],
    )
    assert "--status-json" not in seen["argv"]


def test_watching_adds_flags_and_pipes_stdout(
    main_module, status_json_supported, tmp_path
):
    proc = StreamingProc(NO_PLATEAU, stops=False)
    completed, seen, _, _ = _run_uncovered(
        main_module, proc, "notify", hash_file=str(tmp_path / "h.txt")
    )
    assert seen["argv"][-3:] == ["--status", "--status-json", "--status-timer=30"]
    assert seen["kwargs"]["stdout"] is subprocess.PIPE
    assert completed is True  # natural exit 1
    assert proc.calls == []


def test_operator_status_timer_is_kept(main_module, status_json_supported, tmp_path):
    proc = StreamingProc(b"", stops=False)
    _, seen, _, _ = _run_uncovered(
        main_module,
        proc,
        "notify",
        hash_file=str(tmp_path / "h.txt"),
        cmd=["hashcat", "--status-timer=5"],
    )
    assert [a for a in seen["argv"] if a.startswith("--status-timer")] == [
        "--status-timer=5"
    ]


def test_stop_mode_stops_hashcat_gracefully_at_the_plateau(
    main_module, status_json_supported, tmp_path
):
    proc = StreamingProc(PLATEAU, stops=True)
    with patch("hate_crack.main.get_ui") as get_ui:
        completed, _, _, _ = _run_uncovered(
            main_module, proc, "stop", hash_file=str(tmp_path / "h.txt")
        )
    assert proc.calls[0] == "terminate"
    assert completed is False  # exit 2: never "keyspace exhausted"
    warned = " ".join(c.args[0] for c in get_ui.return_value.warn.call_args_list)
    assert "8/10" in warned


def test_notify_mode_only_hints(main_module, status_json_supported, tmp_path):
    proc = StreamingProc(PLATEAU, stops=False)
    with patch("hate_crack.main.get_ui") as get_ui:
        completed, _, _, _ = _run_uncovered(
            main_module, proc, "notify", hash_file=str(tmp_path / "h.txt")
        )
    assert proc.calls == []
    assert completed is True
    warned = " ".join(c.args[0] for c in get_ui.return_value.warn.call_args_list)
    assert "ctrl-C" in warned and "8/10" in warned


def test_non_tick_output_passes_through(main_module, status_json_supported, tmp_path):
    data = b"hashcat starting\n" + tick(1).encode() + b"[q]uit => "
    proc = StreamingProc(data, stops=False)
    with patch("hate_crack.main.get_ui"):
        _, _, _, out = _run_uncovered(
            main_module, proc, "notify", hash_file=str(tmp_path / "h.txt")
        )
    assert out == "hashcat starting\n[q]uit => "


def test_outlook_reaches_the_job_done_notification(
    main_module, status_json_supported, tmp_path
):
    hash_file = str(tmp_path / "h.txt")
    proc = StreamingProc(NO_PLATEAU, stops=False)
    with patch("hate_crack.main.get_ui"):
        _, _, notify, _ = _run_uncovered(
            main_module, proc, "notify", hash_file=hash_file
        )
    call = notify.notify_job_done.call_args
    assert call.args == ("Brute Force", 0, hash_file)
    assert "Next-hour outlook: ~6/10" in call.kwargs["outlook"]


def test_unwatched_run_sends_no_outlook_kwarg(
    main_module, status_json_supported, tmp_path
):
    hash_file = str(tmp_path / "h.txt")
    proc = StreamingProc(b"", stops=False)
    _, _, notify, _ = _run_uncovered(main_module, proc, "off", hash_file=hash_file)
    notify.notify_job_done.assert_called_once_with("Brute Force", 0, hash_file)


# --- coverage: an early stop records nothing --------------------------------


@pytest.fixture
def cov_env(tmp_path):
    hashes = tmp_path / "target.txt"
    hashes.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("alpha\nbravo\n")
    log = tmp_path / "sessions" / "target_Dictionary.log"
    log.parent.mkdir()
    log.write_text("")
    ac.reset_store()
    ac.clear_target_memo()
    yield {"hashes": str(hashes), "wordlist": str(wordlist), "log": log}
    ac.reset_store()
    ac.clear_target_memo()


def _run_covered(main_module, cov_env, proc):
    spec = ac.CoverageSpec(
        hash_file=cov_env["hashes"], wordlists=(cov_env["wordlist"],)
    )
    cmd = [
        "hashcat",
        cov_env["hashes"],
        cov_env["wordlist"],
        "--session",
        "target_Dictionary",
    ]
    with (
        patch.object(main_module.subprocess, "Popen", lambda argv, **kw: proc),
        patch.object(main_module, "_coverage_enabled", True),
        patch.object(main_module, "_brain_enabled", False),
        patch.object(main_module, "non_interactive", False),
        patch.object(main_module, "plateau_stop", "stop"),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(
            main_module._terminal_proxy, "proxy_available", return_value=False
        ),
        patch.object(
            session_log,
            "candidate_log_paths",
            lambda session, hcat_bin: [str(cov_env["log"])],
        ),
        patch("hate_crack.main._notify") as notify,
        patch("hate_crack.main.get_ui"),
        patch("hate_crack.main.sys.stdout", new_callable=io.StringIO),
        patch("builtins.input", lambda *a: "y"),
    ):
        notify.is_suppressed.return_value = True  # no tailer, no Pushover
        # hash_file is what turns watching on (an unwatched run never stops).
        main_module._run_hcat_cmd(
            cmd,
            attack_name="Dictionary",
            hash_file=cov_env["hashes"],
            coverage=spec,
        )
    return spec


def test_plateau_stop_records_no_coverage(main_module, status_json_supported, cov_env):
    proc = StreamingProc(PLATEAU, stops=True)
    spec = _run_covered(main_module, cov_env, proc)
    assert proc.calls[0] == "terminate"
    assert ac.plan_run(spec).skip is False


def test_watched_run_that_finishes_still_records(
    main_module, status_json_supported, cov_env
):
    proc = StreamingProc(NO_PLATEAU, stops=False)
    spec = _run_covered(main_module, cov_env, proc)
    assert ac.plan_run(spec).skip is True


def test_config_key():
    from hate_crack.config_schema import CONFIG_SCHEMA

    row = next(e for e in CONFIG_SCHEMA if e.legacy == "plateau_stop")
    assert (row.env, row.type, row.default, row.choices, row.home) == (
        "PLATEAU_STOP",
        "str",
        "off",
        ("off", "notify", "stop"),
        "json",
    )


# --- pty proxy transport ----------------------------------------------------


def _run_proxied(main_module, data, mode, hash_file, *, stops=False, cmd=None):
    """Run with the pty proxy: the fake hashcat writes *data* to its pty."""
    seen = {}
    proc = StreamingProc(b"", stops=stops)
    proc.stdout = None
    held = []

    def release():
        while held:
            os.close(held.pop())

    # Like a real child, the fake keeps its own copy of the pty slave open
    # until it exits: once every slave fd is closed, macOS discards unread
    # output.
    real_wait, real_terminate = proc.wait, proc.terminate

    def wait(timeout=None):
        if not stops:
            time.sleep(0.3)  # let the reader drain the pty first
        rc = real_wait(timeout)
        release()
        return rc

    def terminate():
        real_terminate()
        release()

    proc.wait, proc.terminate = wait, terminate

    def fake_popen(argv, **kwargs):
        seen["argv"] = list(argv)
        seen["kwargs"] = kwargs
        held.append(os.dup(kwargs["stdout"]))
        os.write(kwargs["stdout"], data)
        return proc

    forwarder = MagicMock()
    with (
        patch.object(main_module.subprocess, "Popen", fake_popen),
        patch.object(main_module, "plateau_stop", mode),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "lineCount", return_value=0),
        patch.object(main_module._terminal_proxy, "proxy_available", return_value=True),
        patch.object(
            main_module._terminal_proxy, "KeyForwarder", return_value=forwarder
        ),
        patch("hate_crack.main._notify") as notify,
        patch("hate_crack.main.get_ui") as get_ui,
        patch("hate_crack.main.sys.stdout", new_callable=io.StringIO) as out,
    ):
        notify.is_suppressed.return_value = True
        completed = main_module._run_hcat_cmd_uncovered(
            cmd or ["hashcat", "-m", "0", hash_file, "x.hcmask"],
            "Brute Force",
            hash_file,
        )
    return completed, seen, proc, forwarder, get_ui, out.getvalue()


def test_proxy_puts_hashcat_on_one_pty_and_forwards_keys(
    main_module, status_json_supported, tmp_path
):
    completed, seen, _, forwarder, _, out = _run_proxied(
        main_module, b"hashcat starting\n" + PLATEAU, "notify", str(tmp_path / "h.txt")
    )
    kw = seen["kwargs"]
    assert isinstance(kw["stdout"], int)
    assert kw["stdin"] == kw["stdout"] == kw["stderr"]
    forwarder.start.assert_called_once()
    forwarder.stop.assert_called_once()
    assert "hashcat starting" in out
    assert completed is True


def test_proxy_notify_hint_names_q(main_module, status_json_supported, tmp_path):
    _, _, _, _, get_ui, _ = _run_proxied(
        main_module, PLATEAU, "notify", str(tmp_path / "h.txt")
    )
    warned = " ".join(c.args[0] for c in get_ui.return_value.warn.call_args_list)
    assert "Press q" in warned and "8/10" in warned


def test_proxy_stop_mode_stops_gracefully(main_module, status_json_supported, tmp_path):
    completed, _, proc, _, _, _ = _run_proxied(
        main_module, PLATEAU, "stop", str(tmp_path / "h.txt"), stops=True
    )
    assert proc.calls[0] == "terminate"
    assert completed is False


def test_generator_stdin_uses_the_pipe_even_in_a_terminal(
    main_module, status_json_supported, tmp_path
):
    seen = {}
    proc = StreamingProc(b"", stops=False)

    def fake_popen(argv, **kwargs):
        seen["kwargs"] = kwargs
        return proc

    with (
        patch.object(main_module.subprocess, "Popen", fake_popen),
        patch.object(main_module, "plateau_stop", "notify"),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module._terminal_proxy, "proxy_available", return_value=True),
        patch("hate_crack.main._notify") as notify,
    ):
        notify.is_suppressed.return_value = True
        main_module._run_hcat_cmd_uncovered(
            ["hashcat", "-m", "0", str(tmp_path / "h.txt")],
            "PRINCE",
            str(tmp_path / "h.txt"),
            stdin=subprocess.PIPE,
        )
    assert seen["kwargs"]["stdout"] is subprocess.PIPE
    assert seen["kwargs"]["stdin"] is subprocess.PIPE


def test_stop_does_not_block_the_reader(main_module, monkeypatch):
    """_on_plateau must return while stop_process is still waiting."""
    release = threading.Event()
    called = threading.Event()

    def slow_stop(proc, *a, **k):
        called.set()
        release.wait(5)

    monkeypatch.setattr(main_module._process_control, "stop_process", slow_stop)
    watcher = MagicMock(last=None, ceiling=8)
    with (
        patch.object(main_module, "plateau_stop", "stop"),
        patch("hate_crack.main.get_ui"),
    ):
        started = time.monotonic()
        main_module._on_plateau(object(), watcher, "Brute Force", True)
        elapsed = time.monotonic() - started
    try:
        assert elapsed < 1.0
        assert called.wait(2)
    finally:
        release.set()


def test_reader_keeps_draining_when_rendering_fails(
    main_module, status_json_supported, tmp_path
):
    data = tick(3) + "after\n"
    proc = StreamingProc(data.encode(), stops=False)
    hash_file = str(tmp_path / "h.txt")
    with (
        patch.object(main_module.subprocess, "Popen", lambda argv, **kw: proc),
        patch.object(main_module, "plateau_stop", "notify"),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "lineCount", return_value=0),
        patch.object(
            main_module._terminal_proxy, "proxy_available", return_value=False
        ),
        patch("hate_crack.main._notify") as notify,
        patch("hate_crack.main.get_ui") as get_ui,
        patch("hate_crack.main.sys.stdout", new_callable=io.StringIO),
    ):
        notify.is_suppressed.return_value = True
        get_ui.return_value.say.side_effect = RuntimeError("render failed")
        completed = main_module._run_hcat_cmd_uncovered(
            ["hashcat", "-m", "0", hash_file, "x.hcmask"], "Brute Force", hash_file
        )
    assert completed is True
    assert proc.stdout.read() == b""


def test_popen_failure_in_proxy_mode_leaves_no_open_fds(
    main_module, status_json_supported, tmp_path
):
    fds = []
    real_open_pty = main_module._terminal_proxy.open_pty

    def recording_open_pty(*a, **k):
        pair = real_open_pty(*a, **k)
        fds.extend(pair)
        return pair

    def failing_popen(argv, **kwargs):
        raise OSError("exec failed")

    hash_file = str(tmp_path / "h.txt")
    with (
        patch.object(main_module.subprocess, "Popen", failing_popen),
        patch.object(main_module, "plateau_stop", "notify"),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "lineCount", return_value=0),
        patch.object(main_module._terminal_proxy, "proxy_available", return_value=True),
        patch.object(main_module._terminal_proxy, "open_pty", recording_open_pty),
        patch("hate_crack.main._notify") as notify,
        patch("hate_crack.main.get_ui"),
    ):
        notify.is_suppressed.return_value = True
        with pytest.raises(OSError):
            main_module._run_hcat_cmd_uncovered(
                ["hashcat", "-m", "0", hash_file, "x.hcmask"], "Brute Force", hash_file
            )
    assert len(fds) == 2
    for fd in fds:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_proxy_stderr_capture_wins_over_the_pty(
    main_module, status_json_supported, tmp_path
):
    hash_file = str(tmp_path / "h.txt")
    _, seen, _, _, _, _ = _run_proxied(
        main_module,
        NO_PLATEAU,
        "notify",
        hash_file,
        cmd=["hashcat", "-m", "0", hash_file, "x.hcmask", "--brain-client"],
    )
    kw = seen["kwargs"]
    assert kw["stderr"] != kw["stdout"]
