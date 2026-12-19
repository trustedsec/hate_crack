"""Textual front end for hate_crack (`hate_crack tui`).

Textual is an optional extra, so nothing here imports it at module scope: the
rich menu must keep starting on an install without it.
"""

from __future__ import annotations

import signal
import threading

from hate_crack.ui import get_ui

TUI_HINT = "[!] The TUI needs the tui extra: uv tool install 'hate_crack[tui]'"


def _install_signal_handlers(app) -> dict:
    """Stop the active run and leave the app on SIGTERM/SIGHUP; returns the
    previous handlers for restoring. A no-op off the main thread."""
    if threading.current_thread() is not threading.main_thread():
        return {}

    def handler(signum, frame):  # noqa: ARG001
        app.close_active_run()
        app.exit()

    previous = {}
    for sig in (signal.SIGTERM, signal.SIGHUP):
        previous[sig] = signal.signal(sig, handler)
    return previous


def run_tui(hashfile: str, hashtype: str, coverage_text: str, run_factory=None) -> int:
    """Run the dashboard until the operator quits; 0 on a normal quit, 1 if
    Textual is not installed."""
    try:
        from hate_crack.tui.app import HateCrackApp
    except ImportError as exc:
        # Only a missing textual earns the hint; a broken import inside our own
        # code must surface as the bug it is.
        name = exc.name or ""
        if name == "textual" or name.startswith("textual."):
            get_ui().error(TUI_HINT)
            return 1
        raise
    kwargs = {} if run_factory is None else {"run_factory": run_factory}
    app = HateCrackApp(
        hashfile=hashfile, hashtype=hashtype, coverage_text=coverage_text, **kwargs
    )
    previous = _install_signal_handlers(app)
    try:
        app.run()
    finally:
        # A crash, a signal or a closed terminal must not orphan the child.
        app.close_active_run()
        for sig, old in previous.items():
            signal.signal(sig, old)
    return 0
