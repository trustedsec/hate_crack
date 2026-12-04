"""hate_crack.terminal_proxy: hashcat on an owned pty, keys forwarded."""

import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
import tty

from hate_crack import terminal_proxy as tp


def _read_until(fd, needle, timeout=10):
    out = b""
    end = time.monotonic() + timeout
    while needle not in out and time.monotonic() < end:
        ready, _, _ = select.select([fd], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(fd, 1024)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
    return out


def test_proxy_unavailable_without_a_terminal(monkeypatch):
    monkeypatch.setattr(tp.os, "isatty", lambda fd: False)
    assert tp.proxy_available() is False


def test_open_pty_copies_the_window_size():
    om, osl = pty.openpty()
    fcntl.ioctl(osl, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 132, 0, 0))
    master, slave = tp.open_pty(size_fd=osl)
    try:
        rows, cols, _, _ = struct.unpack(
            "HHHH", fcntl.ioctl(slave, termios.TIOCGWINSZ, b"\0" * 8)
        )
        assert (rows, cols) == (40, 132)
    finally:
        for fd in (master, slave, om, osl):
            os.close(fd)


def test_forwarded_key_reaches_a_child_on_the_pty_and_mode_is_restored():
    # "Operator terminal": keys written to om arrive on osl, which the
    # forwarder reads.
    om, osl = pty.openpty()
    before = termios.tcgetattr(osl)
    master, slave = tp.open_pty(size_fd=osl)
    # Like hashcat, the child puts its own pty in cbreak mode before reading
    # keys, and says so: switching modes (TCSAFLUSH) discards earlier input.
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys, tty; tty.setcbreak(0); print('READY', flush=True); "
            "sys.stdout.write(sys.stdin.read(1).upper())",
        ],
        stdin=slave,
        stdout=slave,
        stderr=slave,
    )
    os.close(slave)
    fwd = tp.KeyForwarder(master, in_fd=osl)
    fwd.start()
    try:
        assert termios.tcgetattr(osl)[3] & termios.ICANON == 0  # cbreak
        assert b"READY" in _read_until(master, b"READY")
        os.write(om, b"q")
        # Read while the child is alive: on macOS a pty's unread output is
        # discarded once the child closes it.
        assert b"Q" in _read_until(master, b"Q")
        assert child.wait(timeout=10) == 0
    finally:
        fwd.stop()
        os.close(master)
    # Compare the modes the forwarder changes; the kernel may set status
    # bits such as macOS's PENDIN on its own.
    modes = termios.ICANON | termios.ECHO
    assert termios.tcgetattr(osl)[3] & modes == before[3] & modes
    os.close(om)
    os.close(osl)


def test_forwarder_stop_returns_when_hashcat_never_reads_keys():
    om, osl = pty.openpty()
    master, slave = tp.open_pty(size_fd=osl)
    tty.setraw(slave)  # nobody reads it; raw keeps the queue from discarding
    fwd = tp.KeyForwarder(master, in_fd=osl)
    try:
        fwd.start()
        end = time.monotonic() + 3
        while time.monotonic() < end:
            _, writable, _ = select.select([], [om], [], 0.05)
            if not writable:
                break
            os.write(om, b"x" * 1024)
        time.sleep(0.5)
        started = time.monotonic()
        fwd.stop()
        assert time.monotonic() - started < 2
        assert not fwd._thread.is_alive()
    finally:
        for fd in (om, osl, master, slave):
            try:
                os.close(fd)
            except OSError:
                pass
