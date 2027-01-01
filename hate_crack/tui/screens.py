"""Picker and generated-form screens for the TUI."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, cast

from rich.markup import escape
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    Button,
    Footer,
    Input,
    Label,
    ListItem,
    ListView,
    ProgressBar,
    RichLog,
    Select,
    Static,
    Switch,
    TextArea,
)

from hate_crack.noninteractive import ATTACK_SPECS, AttackSpec
from hate_crack.tui import forms

if TYPE_CHECKING:
    from hate_crack.tui.app import HateCrackApp


def picker_help(text: str) -> str:
    """CLI help read as a menu label: drop the "Non-interactive" prefix."""
    prefix = "non-interactive "
    if text.lower().startswith(prefix):
        text = text[len(prefix) :]
        text = text[:1].upper() + text[1:]
    return text


class PickerScreen(Screen):
    BINDINGS = [Binding("ctrl+q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        app = cast("HateCrackApp", self.app)
        yield Static(
            f"{os.path.basename(app.hashfile)}  mode {app.hashtype}",
            id="header",
            markup=False,
        )
        with Horizontal(id="picker-body"):
            yield ListView(
                *(
                    ListItem(
                        Label(f"{s.name}  [dim]{escape(picker_help(s.help))}[/dim]"),
                        name=s.name,
                    )
                    for s in ATTACK_SPECS
                ),
                id="attacks",
            )
            yield Static(app.coverage_text, id="coverage", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(ListView).focus()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        spec = next(s for s in ATTACK_SPECS if s.name == event.item.name)
        self.app.push_screen(FormScreen(spec))


class FormScreen(Screen):
    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("ctrl+q", "app.quit", "Quit"),
    ]

    def __init__(self, spec: AttackSpec) -> None:
        super().__init__()
        self.spec = spec
        self.fields = forms.fields_for(spec)

    def _widget(self, f: forms.Field):
        wid = f"field-{f.dest}"
        if f.kind == "switch":
            return Switch(value=bool(f.default), id=wid)
        if f.kind == "choice":
            return Select(
                [(c, c) for c in f.choices],
                value=f.default if f.default in f.choices else Select.BLANK,
                allow_blank=True,
                id=wid,
            )
        if f.kind == "multi":
            return TextArea(id=wid)
        default = "" if f.default is None else str(f.default)
        return Input(
            value=default,
            type="integer" if f.kind == "int" else "text",
            id=wid,
        )

    def compose(self) -> ComposeResult:
        yield Static(f"{self.spec.name}  {self.spec.help}", id="header", markup=False)
        with VerticalScroll(id="form"):
            for f in self.fields:
                mark = " *" if f.required else ""
                suffix = "  (one per line)" if f.kind == "multi" else ""
                yield Label(
                    f"{f.flag}{mark}{suffix}", classes="field-label", markup=False
                )
                if f.help:
                    yield Static(f.help, classes="field-help", markup=False)
                yield self._widget(f)
        with Vertical(id="form-footer"):
            yield Static("", id="form-error", markup=False)
            yield Button("Run", id="run", variant="primary")
        yield Footer()

    def on_mount(self) -> None:
        if self.fields:
            self.query_one(f"#field-{self.fields[0].dest}").focus()
        else:
            self.query_one("#run").focus()

    def _values(self) -> dict[str, object]:
        values: dict[str, object] = {}
        for f in self.fields:
            w = self.query_one(f"#field-{f.dest}")
            if isinstance(w, Switch):
                values[f.dest] = w.value
            elif isinstance(w, Select):
                values[f.dest] = None if w.value is Select.BLANK else w.value
            elif isinstance(w, TextArea):
                values[f.dest] = [ln for ln in w.text.splitlines() if ln.strip()]
            elif isinstance(w, Input):
                values[f.dest] = w.value
        return values

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run":
            self._submit()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._submit()

    def _submit(self) -> None:
        error = self.query_one("#form-error", Static)
        try:
            argv = forms.build_argv(self.spec, self._values())
        except forms.FormError as exc:
            error.update(str(exc))
            return
        message = forms.validate(self.spec, argv)
        if message is not None:
            error.update(message)
            return
        error.update("")
        cast("HateCrackApp", self.app).start_run(self.spec.name, argv)


BANNER_NO_STATUS = "Status unavailable (this hashcat has no --status-json)"


def exit_banner(code: int) -> str:
    if code == 0:
        return "Finished"
    if code == 3:
        return "Nothing to run: every pass was already covered"
    return f"Failed (exit {code}) — see output"


class RunScreen(Screen):
    """Live dashboard for one attack run.

    Callbacks from the run's reader threads reach the widgets only through
    the public feed_* methods, which the app calls via call_from_thread.
    """

    BINDINGS = [
        *(
            Binding(k, f"key('{k}')", desc, show=True)
            for k, desc in (
                ("s", "Status"),
                ("p", "Pause"),
                ("r", "Resume/Rewind"),
                ("a", "Advance"),
                ("b", "Bypass"),
                ("c", "Checkpoint"),
                ("f", "Finish"),
                ("q", "Quit attack"),
            )
        ),
        Binding("ctrl+c", "interrupt", "Interrupt"),
        Binding("escape", "back", "Back"),
        Binding("ctrl+q", "app.quit", "Quit"),
    ]

    def __init__(self, attack: str) -> None:
        super().__init__()
        self.attack = attack
        self.finished = False
        self._partial = ""
        self._ticked = False
        self._pass_no: int | None = None
        self._skipped = 0

    def compose(self) -> ComposeResult:
        yield Static(f"run: {self.attack}", id="header", markup=False)
        yield Static("", id="passes", markup=False)
        yield ProgressBar(id="progress", show_eta=False)
        yield Static("", id="recovered", markup=False)
        yield Static("Running", id="banner", markup=False)
        yield RichLog(id="output", wrap=True, markup=False, highlight=False)
        yield Static("", id="live-line", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        cast("HateCrackApp", self.app).begin_run(self)

    def on_resize(self, event) -> None:
        if not self.finished:
            cast("HateCrackApp", self.app).resize_run(event.size)

    # Actions -----------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        # Once the run is over the keys do nothing, so do not advertise them.
        if action in ("key", "interrupt") and self.finished:
            return False
        return True

    def action_key(self, key: str) -> None:
        if not self.finished:
            cast("HateCrackApp", self.app).send_run_key(key)

    def action_interrupt(self) -> None:
        if not self.finished:
            cast("HateCrackApp", self.app).interrupt_run()

    def action_back(self) -> None:
        if self.finished:
            self.app.pop_screen()
        else:
            self.notify("A run is in progress: Ctrl+C interrupts it.")

    # Fed from the run's callbacks --------------------------------------------

    def feed_output(self, text: str) -> None:
        self._partial += text
        *lines, self._partial = self._partial.split("\n")
        for line in lines:
            self._write_line(line)
        self._show_live()

    def _show_live(self) -> None:
        """Show the unfinished line (prompts, \\r redraws) as it arrives."""
        segments = [s for s in self._partial.split("\r") if s]
        live = segments[-1] if segments else ""
        self.query_one("#live-line", Static).update(Text.from_ansi(live))

    def _write_line(self, line: str) -> None:
        # A carriage return redraws the line: only the last segment is visible.
        line = line.rstrip("\r").rsplit("\r", 1)[-1]
        self.query_one("#output", RichLog).write(Text.from_ansi(line))

    def feed_event(self, ev: dict) -> None:
        kind = ev.get("kind")
        if kind == "tick":
            self._ticked = True
            bar = self.query_one("#progress", ProgressBar)
            bar.update(
                total=ev.get("progress_total") or None,
                progress=ev.get("progress_done") or 0,
            )
            text = f"{ev.get('recovered', 0)}/{ev.get('total', 0)} recovered"
            if ev.get("est_hour"):
                text += f"  next hour ~{ev['est_hour']}"
            if ev.get("limit"):
                text += f"  ceiling ~{ev['limit']}"
            self.query_one("#recovered", Static).update(text)
        elif kind == "launch":
            self._pass_no = ev.get("pass_no")
            self._refresh_passes()
        elif kind == "skip":
            self._skipped += 1
            self._refresh_passes()

    def _refresh_passes(self) -> None:
        parts = []
        if self._pass_no is not None:
            parts.append(f"pass {self._pass_no}")
        if self._skipped:
            parts.append(f"{self._skipped} skipped (covered)")
        self.query_one("#passes", Static).update("  ".join(parts))

    def feed_exit(self, code: int) -> None:
        self.finished = True
        self.refresh_bindings()
        if self._partial:
            self._write_line(self._partial)
            self._partial = ""
            self._show_live()
        if not self._ticked:
            self.query_one("#progress", ProgressBar).display = False
            self.query_one("#recovered", Static).update(BANNER_NO_STATUS)
        self.query_one("#banner", Static).update(exit_banner(code))


def safe_post(app, fn, *args) -> None:
    """Marshal a callback to the UI thread; a closed app is not an error."""
    if not app.is_running:
        return
    try:
        app.call_from_thread(fn, *args)
    except RuntimeError:
        # Only "the app closed under us" is expected; a handler's own
        # RuntimeError while the app is live must not be hidden.
        if app.is_running:
            raise
