"""Tests for the throttled download progress line (hate_crack.progress.TransferProgress).

The old download loops repainted on every 8 KB chunk -- thousands of times a
second on a fast link -- which made the status unreadable. These pin the
throttle, the human-readable units, and the width clamp that keeps \\r from
having to overwrite a wrapped line.
"""

from __future__ import annotations

import io

from hate_crack.progress import TransferProgress, format_bytes


class _TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _paints(stream: io.StringIO) -> list[str]:
    return [p for p in stream.getvalue().split("\r") if p.strip("\x1b[2K\n")]


def test_format_bytes_scales_units():
    assert format_bytes(512) == "512 B"
    assert format_bytes(1536) == "1.5 KiB"
    assert format_bytes(5 * 1024**3) == "5.0 GiB"


def test_updates_inside_the_interval_do_not_repaint():
    stream, clock = _TTY(), _Clock()
    prog = TransferProgress(10_000, stream=stream, clock=clock, interval=0.5, width=100)
    for n in range(1, 1001):
        clock.now = n * 0.0001  # 1000 chunks in 0.1 s
        prog.update(n * 10)
    assert len(_paints(stream)) <= 1


def test_repaints_once_per_interval():
    stream, clock = _TTY(), _Clock()
    prog = TransferProgress(10_000, stream=stream, clock=clock, interval=0.5, width=100)
    for n in range(1, 101):
        clock.now = n * 0.05  # 5 s total
        prog.update(n * 100)
    assert 9 <= len(_paints(stream)) <= 11


def test_line_never_exceeds_terminal_width():
    stream, clock = _TTY(), _Clock()
    prog = TransferProgress(40 * 1024**3, stream=stream, clock=clock, width=60)
    clock.now = 2.0
    prog.update(20 * 1024**3)
    prog.finish()
    for paint in _paints(stream):
        visible = paint.replace("\x1b[2K", "").rstrip("\n")
        assert len(visible) < 60


def test_shows_percent_sizes_rate_and_eta():
    stream, clock = _TTY(), _Clock()
    prog = TransferProgress(100 * 1024**2, stream=stream, clock=clock, width=120)
    clock.now = 10.0
    prog.update(50 * 1024**2)
    line = _paints(stream)[-1]
    assert "50.0%" in line
    assert "50.0 MiB / 100.0 MiB" in line
    assert "5.0 MiB/s" in line
    assert "ETA 0:00:10" in line


def test_unknown_total_shows_bytes_and_rate():
    stream, clock = _TTY(), _Clock()
    prog = TransferProgress(0, stream=stream, clock=clock, width=120)
    clock.now = 4.0
    prog.update(8 * 1024**2)
    line = _paints(stream)[-1]
    assert "8.0 MiB" in line and "2.0 MiB/s" in line and "%" not in line


def test_finish_paints_final_state_and_ends_the_line():
    stream, clock = _TTY(), _Clock()
    prog = TransferProgress(1000, stream=stream, clock=clock, interval=10, width=100)
    clock.now = 0.1
    prog.update(1000)
    prog.finish()
    out = stream.getvalue()
    assert out.endswith("\n")
    assert "100.0%" in _paints(stream)[-1]


def test_non_tty_writes_only_a_final_summary():
    stream, clock = io.StringIO(), _Clock()
    prog = TransferProgress(1000, stream=stream, clock=clock, width=100)
    for n in range(1, 11):
        clock.now = n
        prog.update(n * 100)
    prog.finish()
    out = stream.getvalue()
    assert "\r" not in out
    assert out.count("\n") == 1


def test_rate_and_eta_are_held_back_until_warmed_up():
    stream, clock = _TTY(), _Clock()
    prog = TransferProgress(100 * 1024**2, stream=stream, clock=clock, width=120)
    clock.now = 0.001
    prog.update(8192)
    line = _paints(stream)[-1]
    assert "/s" not in line and "ETA" not in line
