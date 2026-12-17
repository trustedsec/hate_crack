"""Generic terminal progress utilities for hate_crack.

Provides a context manager that shows a live spinner with elapsed-seconds
counter while a blocking operation runs.  Safe to use in non-TTY environments:
if stdout is not a TTY the message is printed once and no background thread is
started.

The context manager yields a :class:`SpinnerHandle` so long operations can push
a detail string ("4,120,000 lines") into the same line as they go.  Elapsed
seconds alone are ambiguous once a pass runs into the tens of seconds: a
corpus profile of a multi-million-line wordlist looks exactly like a hang.
"""

from __future__ import annotations

import shutil
import sys
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager

_SPINNER_FRAMES = ["|", "/", "-", "\\"]
_TICK_INTERVAL = 0.12  # seconds between repaints (~120 ms)


class SpinnerHandle:
    """Mutable detail text for a running spinner.

    The repaint thread reads :attr:`detail` on every tick, so the body of the
    ``with`` block only has to assign — it never writes to the terminal itself
    and cannot race the painter into a garbled line.  A plain attribute
    assignment is atomic, so no lock is needed for the single-writer,
    single-reader pattern this has.
    """

    __slots__ = ("detail",)

    def __init__(self) -> None:
        self.detail = ""

    def set_detail(self, detail: str) -> None:
        """Set the text shown between the message and the elapsed counter."""
        self.detail = detail


@contextmanager
def spinner(message: str) -> "Generator[SpinnerHandle, None, None]":
    """Context manager that shows *message* plus a live elapsed-seconds counter.

    While the body executes a daemon thread repaints a single terminal line
    roughly every 120 ms showing:

        | Generating password candidates via Ollama (model)...  3s

    Yields a :class:`SpinnerHandle`; calling ``set_detail("4,120,000 lines")``
    on it adds that text before the counter:

        | Profiling corpus locally (no LLM yet)...  4,120,000 lines  38s

    On exit (normal or exceptional) the spinner line is erased so subsequent
    output starts on a clean line.

    TTY guard: if ``sys.stdout.isatty()`` is False the message is printed once
    via ``print()`` and no thread is started, keeping piped output and the test
    suite clean.  A handle is still yielded in that case — callers pass the
    same callback either way — but nothing repaints, so the detail is dropped.
    """
    handle = SpinnerHandle()

    if not sys.stdout.isatty():
        print(message)
        yield handle
        return

    stop_event = threading.Event()
    start_time = time.monotonic()

    def _run() -> None:
        frame_idx = 0
        while not stop_event.is_set():
            elapsed = int(time.monotonic() - start_time)
            frame = _SPINNER_FRAMES[frame_idx % len(_SPINNER_FRAMES)]
            detail = handle.detail
            detail_part = f"  {detail}" if detail else ""
            # Repaint over the previous frame rather than appending to it: the
            # detail can shrink ("1,000,000" -> "999,999" never happens here,
            # but a caller may clear it), and a stale tail would otherwise sit
            # on the line until the final erase.
            line = f"\r\033[2K{frame} {message}{detail_part}  {elapsed}s"
            sys.stdout.write(line)
            sys.stdout.flush()
            frame_idx += 1
            stop_event.wait(_TICK_INTERVAL)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    try:
        yield handle
    finally:
        stop_event.set()
        # Clear *after* the join, so a thread sitting just past its is_set()
        # check cannot repaint the line after we erase it.  The nested finally
        # keeps that guarantee even when join() is interrupted: hate_crack's
        # _sigint_handler raises DoubleInterrupt on a second SIGINT within 2 s,
        # and join() can block up to _TICK_INTERVAL (0.12 s).
        try:
            thread.join()
        finally:
            sys.stdout.write("\033[2K\r")
            sys.stdout.flush()


_TRANSFER_INTERVAL = 0.5  # seconds between repaints of a download line
_RATE_WARMUP = 1.0  # seconds before a transfer rate or ETA is shown
_BYTE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB")


def format_bytes(n: float) -> str:
    """Render a byte count with a binary unit: ``1536`` -> ``"1.5 KiB"``."""
    value = float(n)
    for unit in _BYTE_UNITS:
        if value < 1024 or unit == _BYTE_UNITS[-1]:
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    raise AssertionError("unreachable")


def _format_eta(seconds: float) -> str:
    seconds = int(seconds)
    return f"{seconds // 3600}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


class TransferProgress:
    """A single, throttled progress line for a byte transfer.

    Download loops call :meth:`update` once per chunk.  Repainting on every
    chunk -- the old behaviour -- redraws thousands of times a second on a fast
    link and is unreadable, so this repaints at most once per *interval*.  The
    line is clamped to the terminal width: once a ``\\r``-redrawn line wraps,
    the carriage return only reaches the last row and every repaint scrolls.

    On a non-TTY stream nothing is repainted; :meth:`finish` writes one
    summary line instead, so logs do not fill with carriage returns.
    """

    def __init__(
        self,
        total: int,
        *,
        stream=None,
        interval: float = _TRANSFER_INTERVAL,
        clock=time.monotonic,
        width: int | None = None,
    ) -> None:
        self.total = max(int(total or 0), 0)
        self.stream = stream if stream is not None else sys.stdout
        self.interval = interval
        self.clock = clock
        self._width = width
        self.start = clock()
        self._last_paint: float | None = None
        self.downloaded = 0
        try:
            self._tty = bool(self.stream.isatty())
        except Exception:
            self._tty = False

    def _columns(self) -> int:
        if self._width is not None:
            return self._width
        return shutil.get_terminal_size((80, 24)).columns

    def render(self) -> str:
        """The status line for the current state, fitted to the terminal."""
        elapsed = max(self.clock() - self.start, 1e-9)
        rate = self.downloaded / elapsed
        parts = []
        if self.total:
            fraction = min(self.downloaded / self.total, 1.0)
            parts.append(f"{100 * fraction:5.1f}%")
            parts.append(
                f"{format_bytes(self.downloaded)} / {format_bytes(self.total)}"
            )
        else:
            parts.append(format_bytes(self.downloaded))
        # A rate measured over the first few milliseconds is noise (one chunk
        # in 1 ms reads as hundreds of GiB/s), so hold it back until it means
        # something.
        if elapsed >= _RATE_WARMUP:
            parts.append(f"{format_bytes(rate)}/s")
        if (
            elapsed >= _RATE_WARMUP
            and self.total
            and rate > 0
            and self.downloaded < self.total
        ):
            parts.append(f"ETA {_format_eta((self.total - self.downloaded) / rate)}")
        text = "  ".join(parts)

        # Stay one column short of the edge: writing the last column makes
        # some terminals wrap early.
        room = self._columns() - 1
        if self.total:
            bar_width = min(40, room - len(text) - 3)
            if bar_width >= 10:
                filled = int(bar_width * min(self.downloaded / self.total, 1.0))
                bar = "=" * filled + " " * (bar_width - filled)
                text = f"[{bar}] {text}"
        return text[:room]

    def update(self, downloaded: int) -> None:
        """Record progress; repaint only if the interval has elapsed."""
        self.downloaded = downloaded
        if not self._tty:
            return
        now = self.clock()
        if self._last_paint is not None and now - self._last_paint < self.interval:
            return
        self._last_paint = now
        self._paint()

    def _paint(self) -> None:
        self.stream.write("\r\033[2K" + self.render())
        self.stream.flush()

    def finish(self) -> None:
        """Paint the final state and end the line."""
        if self._tty:
            self._paint()
            self.stream.write("\n")
        else:
            self.stream.write(self.render() + "\n")
        self.stream.flush()
