"""Stand-in for a hate_crack child run, driven by tests/test_tui_runner.py."""

import json
import os
import signal
import sys
import termios
import tty

fd = int(os.environ["HATE_CRACK_EVENTS_FD"])
for ev in ({"kind": "launch"}, {"kind": "tick", "n": 1}, {"kind": "tick", "n": 2}):
    os.write(fd, (json.dumps(ev) + "\n").encode())

if os.environ.get("TUI_FAKE_IGNORE_SIGINT"):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
else:

    def _on_int(signum, frame):
        sys.stdout.write("interrupted\r\n")
        sys.stdout.flush()
        os._exit(7)

    signal.signal(signal.SIGINT, _on_int)

if os.environ.get("TUI_FAKE_REPORT_FDS"):
    fds = set(int(n) for n in os.listdir("/dev/fd"))
    extra = []
    for n in sorted(fds - {0, 1, 2, fd}):
        try:
            os.fstat(n)
        except OSError:
            continue  # the directory listing's own descriptor
        extra.append(n)
    sys.stdout.write(f"extra:{len(extra)}\r\n")

if os.environ.get("TUI_FAKE_WINCH"):
    import fcntl
    import struct

    def _on_winch(signum, frame):
        rows, cols = struct.unpack(
            "HHHH", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8)
        )[:2]
        sys.stdout.write(f"size:{rows},{cols}\r\n")
        sys.stdout.flush()

    signal.signal(signal.SIGWINCH, _on_winch)

tty.setcbreak(0)
sys.stdout.write("ready\r\n")
sys.stdout.flush()
try:
    while True:
        b = os.read(0, 1)
        if not b:
            break
        sys.stdout.write(f"key:{b}\r\n")
        sys.stdout.flush()
        if b == b"q":
            break
finally:
    termios.tcsetattr(0, termios.TCSADRAIN, termios.tcgetattr(0))
sys.exit(0)
