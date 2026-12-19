"""Picker and generated-form screens for the TUI."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, cast

from rich.markup import escape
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
    Select,
    Static,
    Switch,
    TextArea,
)

from hate_crack.noninteractive import ATTACK_SPECS, AttackSpec
from hate_crack.tui import forms

if TYPE_CHECKING:
    from hate_crack.tui.app import HateCrackApp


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
                        Label(f"{s.name}  [dim]{escape(s.help)}[/dim]"), name=s.name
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
        spec = ATTACK_SPECS[event.list_view.index or 0]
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
                yield Label(f"{f.flag}{mark}{suffix}", classes="field-label")
                if f.help:
                    yield Static(f.help, classes="field-help", markup=False)
                yield self._widget(f)
        with Vertical(id="form-footer"):
            yield Static("", id="form-error", markup=False)
            yield Button("Run", id="run", variant="primary")
        yield Footer()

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
        if event.button.id != "run":
            return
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
