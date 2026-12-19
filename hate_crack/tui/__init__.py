"""Textual front end for hate_crack (`hate_crack tui`).

Textual is an optional extra, so nothing here imports it at module scope: the
rich menu must keep starting on an install without it.
"""

from __future__ import annotations

from hate_crack.ui import get_ui

TUI_HINT = "[!] The TUI needs the tui extra: uv tool install 'hate_crack[tui]'"


def run_tui(hashfile: str, hashtype: str, coverage_text: str) -> int:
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
    HateCrackApp(
        hashfile=hashfile, hashtype=hashtype, coverage_text=coverage_text
    ).run()
    return 0
