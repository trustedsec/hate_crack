"""Read hashcat's ``--status-json`` ticks from its stdout while it runs.

With ``--status --status-json`` hashcat prints one JSON object per status
interval on stdout, between its ordinary output. Builds from late 2026 add
``recovered_est_hour`` (the projected total recovered after another hour) and
``recovered_limit`` (where this attack ends up if it runs forever); both are
0 when hashcat has no answer, and ``recovered_limit`` also drops back to 0
once the count reaches it (``status_get_recovered_limit`` in hashcat's
``src/status.c``). Older builds omit both, which reads as 0 here.

Output read from a pseudo-terminal ends lines with ``\\r\\n``; the ``\\r`` stays
in passthrough text and is JSON whitespace inside a tick.

No UI and no hate_crack globals: ``pump`` hands text and ticks to callbacks.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import BinaryIO

from hate_crack import hashcat_paths

STATUS_TIMER_SECONDS = 30

_RUNNING = 3  # hashcat ST_0003 / "Running"


def supports_status_json(hcat_bin: str) -> bool:
    """True when *hcat_bin* has ``--status-json``."""
    return hashcat_paths.help_mentions(hcat_bin, r"--status-json\b")


@dataclass(frozen=True)
class StatusTick:
    recovered: int
    total: int
    est_hour: int
    limit: int
    progress_done: int
    progress_total: int
    status: int
    mask_rejected: int = 0


def _count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def _pair(value: object) -> tuple[int, int] | None:
    if isinstance(value, list) and len(value) == 2:
        return _count(value[0]), _count(value[1])
    return None


def parse_line(line: str) -> tuple[str, StatusTick | None]:
    """Split one stdout line into (text before a tick, tick).

    A line without a parseable tick comes back whole with ``None``, so the
    caller can pass it through untouched.
    """
    decoder = json.JSONDecoder()
    start = line.find("{")
    while start != -1:
        try:
            data, end = decoder.raw_decode(line, start)
        except ValueError:
            data = None
        recovered = (
            _pair(data.get("recovered_hashes")) if isinstance(data, dict) else None
        )
        if recovered is not None:
            progress = _pair(data.get("progress")) or (0, 0)
            tick = StatusTick(
                recovered=recovered[0],
                total=recovered[1],
                est_hour=_count(data.get("recovered_est_hour")),
                limit=_count(data.get("recovered_limit")),
                progress_done=progress[0],
                progress_total=progress[1],
                status=_count(data.get("status")),
                mask_rejected=_count(data.get("mask_rejected")),
            )
            text = line[:start]
            tail = line[end:]
            if tail.strip():
                text += tail
            return text, tick
        start = line.find("{", start + 1)
    return line, None


def format_tick(tick: StatusTick) -> str:
    """One status line in place of hashcat's status block."""
    if tick.progress_total:
        progress = f"{100 * tick.progress_done / tick.progress_total:.2f}%"
    else:
        progress = "?"
    parts = [
        f"[*] hashcat: {tick.recovered}/{tick.total} recovered",
        f"progress {progress}",
    ]
    if tick.est_hour:
        parts.append(f"next hour ~{tick.est_hour}")
    if tick.limit:
        parts.append(f"ceiling ~{tick.limit}")
    return ", ".join(parts)


class PlateauWatcher:
    """Fires once when the recovered count reaches hashcat's projected ceiling.

    hashcat stops reporting the ceiling once the count reaches it, so the
    last positive ``recovered_limit`` is remembered and later ticks are
    compared against that.
    """

    def __init__(self) -> None:
        self.ceiling = 0
        self.last: StatusTick | None = None
        self.fired = False

    def feed(self, tick: StatusTick) -> bool:
        self.last = tick
        if tick.limit > 0:
            self.ceiling = tick.limit
        if self.fired or not self.ceiling or tick.status != _RUNNING:
            return False
        if tick.recovered >= self.ceiling:
            self.fired = True
            return True
        return False

    def outlook(self) -> str | None:
        """Notification text for hashcat's projections, or None if it had none."""
        if self.last is None:
            return None
        parts = []
        if self.last.est_hour:
            parts.append(
                f"Next-hour outlook: ~{self.last.est_hour}/{self.last.total} recovered"
            )
        if self.ceiling:
            parts.append(
                f"Projected ceiling for this attack: ~{self.ceiling}/{self.last.total}"
            )
        return "\n".join(parts) or None


def _emit(
    line: str,
    on_text: Callable[[str], None],
    on_tick: Callable[[StatusTick], None],
) -> None:
    text, tick = parse_line(line)
    if tick is None:
        on_text(line)
        return
    if text:
        on_text(text)
    on_tick(tick)


def pump(
    stream: BinaryIO,
    on_text: Callable[[str], None],
    on_tick: Callable[[StatusTick], None],
) -> None:
    """Copy *stream* to *on_text*, diverting status ticks to *on_tick*, to EOF.

    Partial lines with no ``{`` are flushed immediately, so hashcat's
    keypress prompt (which has no newline) shows when it is printed; a
    partial line that may be the start of a tick waits for its newline.
    """
    read = getattr(stream, "read1", stream.read)
    pending = b""
    while True:
        try:
            chunk = read(4096)
        except OSError:
            break
        if not chunk:
            break
        pending += chunk
        while b"\n" in pending:
            raw, pending = pending.split(b"\n", 1)
            _emit(raw.decode("utf-8", "replace") + "\n", on_text, on_tick)
        if pending and b"{" not in pending:
            on_text(pending.decode("utf-8", "replace"))
            pending = b""
    if pending:
        _emit(pending.decode("utf-8", "replace"), on_text, on_tick)
