"""Run one scripted hate_crack attack as a child on a pty the TUI owns.

The child gets a pty for stdin, stdout and stderr (so hashcat keeps its
keypress menu) and a pipe whose write end is named by HATE_CRACK_EVENTS_FD
(see run_events). Callbacks fire on reader threads; the caller marshals them.
This module must not pull in the UI toolkit.
"""

from __future__ import annotations

import codecs
import contextlib
import fcntl
import os
import pty
import signal
import struct
import subprocess  # nosec B404
import sys
import termios
import threading
from collections.abc import Callable

from hate_crack import run_events


def child_argv(attack: str, hashfile: str, hashtype: str, argv: list[str]) -> list[str]:
    """The command that runs *attack* as a scripted child of this interpreter."""
    return [
        sys.executable,
        "-m",
        "hate_crack",
        "--exit-code-on-skip",
        attack,
        hashfile,
        hashtype,
        *argv,
    ]


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class AttackRun:
    def __init__(
        self,
        cmd: list[str],
        *,
        on_output: Callable[[str], None],
        on_event: Callable[[dict], None],
        on_exit: Callable[[int], None],
        size: tuple[int, int] = (24, 80),
    ) -> None:
        self._cmd = cmd
        self._on_output = on_output
        self._on_event = on_event
        self._on_exit = on_exit
        self._size = size
        self._proc: subprocess.Popen | None = None
        self._master: int | None = None
        self._lock = threading.Lock()
        self._closed = False

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self) -> None:
        master, slave = pty.openpty()
        ev_r, ev_w = os.pipe()
        try:
            _set_winsize(slave, *self._size)
            env = dict(os.environ)
            env[run_events.ENV_VAR] = str(ev_w)
            proc = self._proc = subprocess.Popen(  # nosec B603
                self._cmd,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                pass_fds=(ev_w,),
                env=env,
                start_new_session=True,
            )
        except BaseException:
            os.close(master)
            os.close(ev_r)
            raise
        finally:
            os.close(slave)
            os.close(ev_w)
        self._master = master
        readers = [
            threading.Thread(target=self._read_pty, args=(master,), daemon=True),
            threading.Thread(target=self._read_events, args=(ev_r,), daemon=True),
        ]
        for t in readers:
            t.start()
        threading.Thread(
            target=self._wait, args=(proc, readers, master), daemon=True
        ).start()

    def _read_pty(self, fd: int) -> None:
        dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        while True:
            try:
                data = os.read(fd, 4096)
            except OSError:  # EIO is the pty's EOF on Linux
                break
            if not data:
                break
            text = dec.decode(data)
            if text:
                self._safe(self._on_output, text)
        tail = dec.decode(b"", final=True)
        if tail:
            self._safe(self._on_output, tail)

    @staticmethod
    def _safe(cb: Callable, arg) -> None:
        """Call a callback; its failure must not stop the reader draining."""
        with contextlib.suppress(Exception):
            cb(arg)

    def _read_events(self, fd: int) -> None:
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                ev = run_events.parse_event(line)
                if ev is not None:
                    self._safe(self._on_event, ev)

    def _wait(
        self, proc: subprocess.Popen, readers: list[threading.Thread], master: int
    ) -> None:
        code = proc.wait()
        for t in readers:
            t.join()
        with self._lock:
            self._master = None
            with contextlib.suppress(OSError):
                os.close(master)
        self._safe(self._on_exit, code)

    def send_key(self, data: str) -> None:
        with self._lock:
            if self._master is None or not self.running:
                return
            with contextlib.suppress(OSError):
                os.write(self._master, data.encode("utf-8"))

    def _signal(self, sig: int) -> None:
        if self._proc is None or self._proc.poll() is not None:
            return  # reaped: the pgid may have been reused
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self._proc.pid, sig)

    def interrupt(self) -> None:
        self._signal(signal.SIGINT)

    def resize(self, rows: int, cols: int) -> None:
        self._size = (rows, cols)
        with self._lock:
            if self._master is not None:
                with contextlib.suppress(OSError):
                    _set_winsize(self._master, rows, cols)
        # No controlling tty, so the kernel sends no SIGWINCH on its own.
        self._signal(signal.SIGWINCH)

    def close(self, grace: float = 10.0) -> None:
        if self._proc is None or self._closed:
            return
        self._closed = True
        if self._proc.poll() is None:
            self.interrupt()
            try:
                self._proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                self._signal(signal.SIGKILL)
                self._proc.wait()
