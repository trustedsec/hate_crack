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
from collections.abc import Callable, Generator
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


class _BoardSlot(TransferProgress):
    """One row of a :class:`TransferBoard`.

    Renders like :class:`TransferProgress` with the file's label in front, but
    never writes to the terminal itself: every repaint goes through the board,
    which owns the whole block of rows and its lock.
    """

    def __init__(self, board: "TransferBoard", total: int, label: str) -> None:
        super().__init__(
            total, stream=board.stream, interval=board.interval, clock=board.clock
        )
        self.board = board
        self.label = label
        self._tty = board._tty

    def _columns(self) -> int:
        return max(self.board._columns() - self.board._label_width() - 1, 10)

    def render_row(self) -> str:
        lw = self.board._label_width()
        label = self.label if len(self.label) <= lw else self.label[: lw - 1] + "~"
        row = f"{label:<{lw}} {self.render()}"
        return row[: self.board._columns() - 1]

    def update(self, downloaded: int) -> None:
        self.downloaded = downloaded
        self.board._maybe_paint()

    def finish(self) -> None:
        self.board._finish(self)


class TransferBoard:
    """A block of progress rows, one per transfer running at the same time.

    :class:`TransferProgress` repaints a single row with a carriage return,
    so parallel downloads overwrite each other's bar and the ETA jumps between
    files. A board instead keeps one row per active transfer at the bottom of
    the output and redraws the whole block at most once per *interval*: it
    climbs back over the rows it drew last (``ESC[nF``), clears to the end of
    the screen (``ESC[J``) and writes the rows again. Anything printed while
    the board is live goes through :meth:`log` or :meth:`above`, which print
    above the block, so the block always stays the last thing on screen.

    The block is capped to the terminal height, with a ``+N more`` row for
    the rest, because climbing further than the screen is tall cannot reach
    rows that have scrolled away.

    On a non-TTY stream nothing is repainted; each transfer writes one summary
    line when it finishes, as :class:`TransferProgress` does.
    """

    def __init__(
        self,
        *,
        stream=None,
        interval: float = _TRANSFER_INTERVAL,
        clock=time.monotonic,
        width: int | None = None,
        height: int | None = None,
    ) -> None:
        self.stream = stream if stream is not None else sys.stdout
        self.interval = interval
        self.clock = clock
        self._width = width
        self._height = height
        self._lock = threading.RLock()
        self._slots: list[_BoardSlot] = []
        self._painted = 0
        self._last_paint: float | None = None
        try:
            self._tty = bool(self.stream.isatty())
        except Exception:
            self._tty = False

    def _columns(self) -> int:
        if self._width is not None:
            return self._width
        return shutil.get_terminal_size((80, 24)).columns

    def _rows_available(self) -> int:
        lines = (
            self._height
            if self._height is not None
            else shutil.get_terminal_size((80, 24)).lines
        )
        return max(lines - 1, 1)

    def _label_width(self) -> int:
        return max(min(30, self._columns() // 3), 8)

    def slot(self, total: int, *, label: str = "") -> _BoardSlot:
        """Add a row for a new transfer of *total* bytes and return it."""
        slot = _BoardSlot(self, total, label)
        with self._lock:
            self._slots.append(slot)
        return slot

    def _erase(self) -> None:
        if self._painted:
            self.stream.write(f"\033[{self._painted}F\033[J")
        else:
            self.stream.write("\r\033[J")
        self._painted = 0

    def _draw(self) -> None:
        rows = [s.render_row() for s in self._slots]
        room = self._rows_available()
        if len(rows) > room:
            hidden = len(rows) - (room - 1)
            rows = rows[: room - 1] + [f"  +{hidden} more"]
        for row in rows:
            self.stream.write(row + "\n")
        self._painted = len(rows)

    def _paint(self) -> None:
        self._erase()
        self._draw()
        self.stream.flush()
        self._last_paint = self.clock()

    def _maybe_paint(self) -> None:
        if not self._tty:
            return
        with self._lock:
            now = self.clock()
            if self._last_paint is not None and now - self._last_paint < self.interval:
                return
            self._paint()

    def _finish(self, slot: _BoardSlot) -> None:
        with self._lock:
            if slot in self._slots:
                self._slots.remove(slot)
            if self._tty:
                self._paint()
            else:
                self.stream.write(slot.render_row() + "\n")
                self.stream.flush()

    def above(self, fn: Callable[[], object]) -> None:
        """Run *fn* (which prints) above the live block, then redraw the block."""
        with self._lock:
            if self._tty:
                self._erase()
                self.stream.flush()
            try:
                fn()
            finally:
                if self._tty:
                    self._draw()
                    self.stream.flush()

    def log(self, text: str) -> None:
        """Print *text* as a line above the live block."""

        def _write() -> None:
            self.stream.write(text + "\n")

        self.above(_write)

    def close(self) -> None:
        """Clear the block; rows still active are dropped from the screen."""
        with self._lock:
            if self._tty and self._painted:
                self._erase()
                self.stream.flush()
            self._slots.clear()


_active_board: TransferBoard | None = None


def active_board() -> TransferBoard | None:
    """The board started by :func:`transfer_board`, or ``None``."""
    return _active_board


@contextmanager
def transfer_board(**kwargs) -> Generator[TransferBoard, None, None]:
    """Show every transfer started inside the block on its own row.

    Process-wide rather than per-thread on purpose: the transfers run in pool
    worker threads, and those must all find the board their caller opened.
    """
    global _active_board
    previous = _active_board
    board = TransferBoard(**kwargs)
    _active_board = board
    try:
        yield board
    finally:
        _active_board = previous
        board.close()


def new_transfer(total: int, *, label: str = "") -> TransferProgress:
    """A progress tracker: a board row while a board is active, else a line."""
    board = _active_board
    if board is not None:
        return board.slot(total, label=label)
    return TransferProgress(total)
