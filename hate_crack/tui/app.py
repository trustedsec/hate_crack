"""Textual app shell for ``hate_crack tui``.

The picker and form screens live in :mod:`hate_crack.tui.screens`; layout and
styling live in ``app.tcss``. Starting a run is Task 5's job; ``start_run``
here only records the request.
"""

from __future__ import annotations

from collections.abc import Callable

from textual.app import App
from textual.binding import Binding

from hate_crack.tui.runner import AttackRun
from hate_crack.tui.screens import PickerScreen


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
        self.started_runs: list[tuple[str, list[str]]] = []

    def on_mount(self) -> None:
        self.push_screen(PickerScreen())

    def start_run(self, attack: str, argv: list[str]) -> None:
        self.started_runs.append((attack, argv))
