import os
import sys
import threading
from pathlib import Path

import pytest

from hate_crack.tui import runner

FIXTURE = str(Path(__file__).parent / "fixtures" / "tui_fake_child.py")
pytestmark = pytest.mark.timeout(10)


class Collector:
    def __init__(self):
        self.out = ""
        self.events = []
        self.code = None
        self.exits = 0
        self.cv = threading.Condition()
        self.exited = threading.Event()

    def on_output(self, s):
        with self.cv:
            self.out += s
            self.cv.notify_all()

    def on_event(self, e):
        with self.cv:
            self.events.append(e)
            self.cv.notify_all()

    def on_exit(self, c):
        with self.cv:
            self.code = c
            self.exits += 1
        self.exited.set()

    def wait_out(self, needle):
        with self.cv:
            assert self.cv.wait_for(lambda: needle in self.out, timeout=8), self.out

    def run(self):
        return runner.AttackRun(
            [sys.executable, FIXTURE],
            on_output=self.on_output,
            on_event=self.on_event,
            on_exit=self.on_exit,
        )


def test_child_argv_shape():
    assert runner.child_argv("quick", "h.txt", "1000", ["--x", "y"]) == [
        sys.executable,
        "-m",
        "hate_crack",
        "--exit-code-on-skip",
        "quick",
        "h.txt",
        "1000",
        "--x",
        "y",
    ]


def test_events_and_output_arrive():
    c = Collector()
    r = c.run()
    r.start()
    c.wait_out("ready")
    r.send_key("q")
    assert c.exited.wait(8)
    assert [e["kind"] for e in c.events] == ["launch", "tick", "tick"]
    assert c.exits == 1


def test_key_reaches_cbreak_child():
    c = Collector()
    r = c.run()
    r.start()
    c.wait_out("ready")
    r.send_key("q")
    assert c.exited.wait(8)
    assert "key:b'q'" in c.out
    assert c.code == 0
    r.send_key("q")  # no-op after exit


def test_interrupt_runs_child_sigint_path():
    c = Collector()
    r = c.run()
    r.start()
    c.wait_out("ready")
    r.interrupt()
    assert c.exited.wait(8)
    assert "interrupted" in c.out
    assert c.code == 7


def test_close_kills_a_child_that_ignores_sigint(monkeypatch):
    monkeypatch.setenv("TUI_FAKE_IGNORE_SIGINT", "1")
    c = Collector()
    r = c.run()
    r.start()
    c.wait_out("ready")
    pid = r._proc.pid
    r.close(grace=0.5)
    assert not r.running
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert c.exited.wait(8)
    assert c.exits == 1
    r.close(grace=0.5)  # idempotent


def test_events_fd_not_leaked_to_unrelated_fds(monkeypatch):
    monkeypatch.setenv("TUI_FAKE_REPORT_FDS", "1")
    c = Collector()
    r = c.run()
    r.start()
    c.wait_out("ready")
    r.send_key("q")
    assert c.exited.wait(8)
    assert "extra:0" in c.out


def test_runner_has_no_textual_import():
    src = Path(runner.__file__).read_text()
    assert "import textual" not in src
    assert "from textual" not in src


def test_raising_output_callback_does_not_stop_the_run():
    c = Collector()
    calls = []
    first = threading.Event()

    def bad_output(s):
        calls.append(s)
        if len(calls) == 1:
            first.set()
            raise RuntimeError("boom")
        c.on_output(s)

    r = runner.AttackRun(
        [sys.executable, FIXTURE],
        on_output=bad_output,
        on_event=c.on_event,
        on_exit=c.on_exit,
    )
    r.start()
    assert first.wait(8)  # the first chunk is the child's "ready", sent after cbreak
    r.send_key("q")
    assert c.exited.wait(8)
    assert c.code == 0


def test_signals_after_exit_are_noops():
    c = Collector()
    r = c.run()
    r.start()
    c.wait_out("ready")
    r.send_key("q")
    assert c.exited.wait(8)
    r.interrupt()
    r.resize(30, 90)
    r.close(grace=0.5)


def test_resize_delivers_sigwinch_with_new_size(monkeypatch):
    monkeypatch.setenv("TUI_FAKE_WINCH", "1")
    c = Collector()
    r = c.run()
    r.start()
    c.wait_out("ready")
    r.resize(40, 100)
    c.wait_out("size:40,100")
    r.close(grace=2)
