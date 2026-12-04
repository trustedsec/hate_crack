"""Run hashcat on a pseudo-terminal hate_crack owns, keys forwarded in.

hashcat reads its keypress menu (s, p, c, q, ...) only when its stdin and
stdout are the same terminal (verified on v8.0.0-255: with stdout piped,
or on a second pty, ``q`` is ignored). To read its --status-json ticks and
keep those keys, hate_crack gives hashcat one pty for stdin, stdout and
stderr, copies the operator's keystrokes into it, and reads its output
from the master side. POSIX only, like the rest of hate_crack's tty code.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import pty
import select
import sys
import termios
import threading
import tty


def proxy_available() -> bool:
    """True when hate_crack's own stdin and stdout are both terminals."""
    try:
        return os.isatty(sys.stdin.fileno()) and os.isatty(sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        return False


def open_pty(size_fd: int | None = None) -> tuple[int, int]:
    """A new (master, slave) pty pair, sized like the terminal on *size_fd*.

    *size_fd* defaults to stdout. hashcat lays out its status for the
    terminal width; a size that cannot be read leaves the pty's default.
    The size is copied once; a later terminal resize is not passed on (no
    SIGWINCH forwarding).
    """
    master, slave = pty.openpty()
    with contextlib.suppress(AttributeError, OSError, ValueError):
        fd = sys.stdout.fileno() if size_fd is None else size_fd
        size = fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, size)
    return master, slave


class KeyForwarder:
    """Copy the operator's keystrokes to *master_fd* until stopped.

    The operator's terminal is put in cbreak mode (no echo, no line
    buffering) so each key reaches hashcat as it is pressed. ISIG stays on,
    so ctrl-C still raises SIGINT in hate_crack, which stops hashcat
    gracefully exactly as it does without the proxy. ``stop()`` restores the
    terminal mode. A non-terminal *in_fd* is forwarded without a mode change.
    """

    def __init__(self, master_fd: int, in_fd: int | None = None) -> None:
        self._master = master_fd
        self._in = sys.stdin.fileno() if in_fd is None else in_fd
        self._saved: list | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        try:
            self._saved = termios.tcgetattr(self._in)
            tty.setcbreak(self._in)
        except (termios.error, OSError):
            self._saved = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._in], [], [], 0.1)
                if not ready:
                    continue
                data = os.read(self._in, 1024)
            except (OSError, ValueError):
                return
            if not data:
                return
            try:
                _, writable, _ = select.select([], [self._master], [], 0.1)
                if writable:
                    os.write(self._master, data)
                # else: hashcat is not reading its keys; dropping them is
                # better than blocking stop() and the next prompt.
            except (OSError, ValueError):
                return

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
        if self._saved is not None:
            with contextlib.suppress(termios.error, OSError):
                termios.tcsetattr(self._in, termios.TCSADRAIN, self._saved)
            self._saved = None
