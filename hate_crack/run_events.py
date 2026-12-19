"""Run events: a one-way JSON-lines channel from a hashcat run to a watcher.

A parent process (the `hate_crack tui` runner) opens a pipe and passes the
write end to hate_crack through the inherited descriptor named by
``HATE_CRACK_EVENTS_FD``. Each event is one JSON object per line with a
``kind`` of ``launch``, ``tick``, ``skip`` or ``done``. With the variable
unset nothing is emitted, so a plain run is unchanged.
"""

import json
import os
import threading

ENV_VAR = "HATE_CRACK_EVENTS_FD"


def event(kind: str, **fields) -> dict:
    """The one place an event payload is built; emitters and tests share it."""
    return {"kind": kind, **fields}


class Emitter:
    """Writes events to one descriptor; an OSError silences it for good."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._file = None
        self._dead = False
        self._lock = threading.Lock()

    def emit(self, kind: str, **fields) -> None:
        line = json.dumps(event(kind, **fields)) + "\n"
        with self._lock:
            if self._dead:
                return
            try:
                if self._file is None:
                    self._file = os.fdopen(
                        os.dup(self._fd), "w", encoding="utf-8", closefd=True
                    )
                self._file.write(line)
                self._file.flush()
            except (OSError, ValueError):
                self._dead = True


_resolved = False
_cached: Emitter | None = None


def emitter() -> Emitter | None:
    """The process-wide emitter, or None when ENV_VAR is unset or not an int."""
    global _cached, _resolved
    if not _resolved:
        raw = os.environ.get(ENV_VAR)
        try:
            _cached = Emitter(int(raw)) if raw is not None else None
        except ValueError:
            _cached = None
        _resolved = True
    return _cached


def _reset_for_tests() -> None:
    """Drop the cached emitter so the next emitter() re-reads the environment."""
    global _cached, _resolved
    if _cached is not None and _cached._file is not None:
        try:
            _cached._file.close()
        except OSError:
            pass
    _cached = None
    _resolved = False


def emit(kind: str, **fields) -> None:
    """Emit one event if a channel is configured."""
    em = emitter()
    if em is not None:
        em.emit(kind, **fields)


def parse_event(line: str) -> dict | None:
    """Parse one line; None for non-JSON, a non-object, or no ``kind``."""
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict) or "kind" not in obj:
        return None
    return obj
