"""Textual app shell for ``hate_crack tui``.

The picker, form and run screens live in :mod:`hate_crack.tui.screens`; layout
and styling live in ``app.tcss``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

from textual.app import App
from textual.binding import Binding

from hate_crack.tui.runner import AttackRun, child_argv
from hate_crack.tui.screens import PickerScreen, RunScreen, safe_post


def pty_size(size) -> tuple[int, int]:
    """(rows, cols) for the child's pty given the screen size."""
    return max(5, size.height - 6), max(20, size.width - 2)


class HateCrackApp(App):
    CSS_PATH = "app.tcss"
    TITLE = "hate_crack"
    BINDINGS = [Binding("ctrl+q", "quit", "Quit")]

    def __init__(
        self,
        *,
        hashfile: str,
        hashtype: str,
        coverage_text: str,
        run_factory: Callable[..., AttackRun] = AttackRun,
    ) -> None:
        super().__init__()
        self.hashfile = hashfile
        self.hashtype = hashtype
        self.coverage_text = coverage_text
        self.run_factory = run_factory
        self._run: AttackRun | None = None
        self._pending: tuple[str, list[str]] | None = None

    def on_mount(self) -> None:
        self.push_screen(PickerScreen())

    def start_run(self, attack: str, argv: list[str]) -> None:
        """Show the dashboard; it starts the child once it is mounted."""
        self._pending = (attack, argv)
        self.push_screen(RunScreen(attack))

    def begin_run(self, screen: RunScreen) -> None:
        if self._pending is None:
            return
        attack, argv = self._pending
        self._pending = None
        cmd = child_argv(attack, self.hashfile, self.hashtype, argv)
        run = self.run_factory(
            cmd,
            on_output=lambda t: safe_post(self, screen.feed_output, t),
            on_event=lambda e: safe_post(self, screen.feed_event, e),
            on_exit=lambda c: safe_post(self, screen.feed_exit, c),
            size=pty_size(self.size),
        )
        self._run = run
        run.start()

    def send_run_key(self, key: str) -> None:
        if self._run is not None:
            self._run.send_key(key)

    def interrupt_run(self) -> None:
        if self._run is not None:
            self._run.interrupt()

    def resize_run(self, size) -> None:
        if self._run is not None:
            self._run.resize(*pty_size(size))

    async def action_quit(self) -> None:
        run, self._run = self._run, None
        if run is not None:
            # close() can block for its grace period; keep the loop responsive.
            await asyncio.to_thread(run.close)
        self.exit()
