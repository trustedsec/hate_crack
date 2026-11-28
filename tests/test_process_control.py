"""hate_crack.process_control: SIGTERM first, SIGKILL after a grace period."""

import signal
import subprocess
import sys
import threading
import time

from hate_crack import process_control as pc


class RecordingProc:
    """Popen double that records the calls stop_process makes, in order."""

    def __init__(self, on_wait=None, on_terminate=None):
        self.calls = []
        self._on_wait = on_wait
        self._on_terminate = on_terminate

    def terminate(self):
        self.calls.append("terminate")
        if self._on_terminate:
            raise self._on_terminate

    def wait(self, timeout=None):
        self.calls.append(("wait", timeout))
        if self._on_wait:
            raise self._on_wait
        return 2

    def kill(self):
        self.calls.append("kill")


def test_a_process_that_exits_on_sigterm_is_not_killed():
    proc = RecordingProc()
    pc.stop_process(proc)
    assert proc.calls == ["terminate", ("wait", pc.TERMINATE_GRACE_S)]


def test_a_process_still_running_after_the_grace_period_is_killed():
    proc = RecordingProc(on_wait=subprocess.TimeoutExpired("hashcat", 1))
    pc.stop_process(proc, grace=1)
    assert proc.calls == ["terminate", ("wait", 1), "kill"]


def test_a_second_ctrl_c_during_the_grace_period_kills_at_once():
    proc = RecordingProc(on_wait=KeyboardInterrupt())
    pc.stop_process(proc)
    assert proc.calls[-1] == "kill"


def test_a_process_that_is_already_gone_is_not_an_error():
    proc = RecordingProc(on_terminate=ProcessLookupError())
    pc.stop_process(proc)
    assert proc.calls == ["terminate"]


def test_sigint_is_ignored_inside_and_restored_after():
    before = signal.getsignal(signal.SIGINT)
    with pc.child_ignores_sigint():
        assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN
    assert signal.getsignal(signal.SIGINT) is before


def test_sigint_is_restored_when_the_body_raises():
    before = signal.getsignal(signal.SIGINT)
    try:
        with pc.child_ignores_sigint():
            raise OSError("spawn failed")
    except OSError:
        pass
    assert signal.getsignal(signal.SIGINT) is before


def test_off_the_main_thread_it_changes_nothing():
    seen = []

    def body():
        with pc.child_ignores_sigint():
            seen.append(signal.getsignal(signal.SIGINT))

    before = signal.getsignal(signal.SIGINT)
    thread = threading.Thread(target=body)
    thread.start()
    thread.join()
    assert seen == [before]


def test_a_real_child_survives_sigint_and_stops_on_sigterm():
    """The ignored disposition must survive exec, or ctrl-C still kills hashcat."""
    with pc.child_ignores_sigint():
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.5)
        proc.send_signal(signal.SIGINT)
        time.sleep(0.5)
        assert proc.poll() is None
        pc.stop_process(proc, grace=5)
        assert proc.returncode == -signal.SIGTERM
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
