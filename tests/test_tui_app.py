import asyncio

from textual.widgets import Input, ListView, Select, Static, Switch, TextArea

from hate_crack.noninteractive import ATTACK_SPECS, AttackSpec
from hate_crack.tui import forms
from hate_crack.tui.app import HateCrackApp
from hate_crack.tui.runner import child_argv
from hate_crack.tui.screens import FormScreen, PickerScreen

SPECS = {s.name: s for s in ATTACK_SPECS}


class _Run:
    def __init__(self, cmd, **kw):
        self.cmd = cmd
        self.running = True

    def start(self):
        pass

    def send_key(self, k):
        pass

    def interrupt(self):
        pass

    def close(self, grace=10.0):
        self.running = False

    def resize(self, rows, cols):
        pass


class _Factory:
    """Records runs; `started` gives back (attack, argv) as the form built them."""

    def __init__(self):
        self.runs = []

    def __call__(self, cmd, **kw):
        run = _Run(cmd, **kw)
        self.runs.append(run)
        return run

    @property
    def started(self):
        at = len(child_argv("x", "h", "1", [])) - 3  # index of the attack name
        return [(r.cmd[at], r.cmd[at + 3 :]) for r in self.runs]


def _app():
    return HateCrackApp(
        hashfile="/tmp/some/hashes.txt",
        hashtype="1000",
        coverage_text="none yet",
        run_factory=_Factory(),
    )


def test_picker_lists_every_spec():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            await pilot.pause()
            assert isinstance(app.screen, PickerScreen)
            lv = app.screen.query_one(ListView)
            assert len(lv) == len(ATTACK_SPECS)
            names = [item.name for item in lv.children]
            assert names == [s.name for s in ATTACK_SPECS]

    asyncio.run(go())


def test_picker_enter_opens_form():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, FormScreen)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, PickerScreen)

    asyncio.run(go())


def test_form_has_widget_per_field():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["fingerprint"]))
            await pilot.pause()
            fields = forms.fields_for(SPECS["fingerprint"])
            assert fields
            for f in fields:
                w = app.screen.query_one(f"#field-{f.dest}")
                if f.kind == "switch":
                    assert isinstance(w, Switch)
                elif f.kind == "int":
                    assert isinstance(w, Input) and w.type == "integer"
                elif f.kind == "text":
                    assert isinstance(w, Input)

    asyncio.run(go())


def test_invalid_form_shows_error_and_does_not_start():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            await pilot.click("#run")
            await pilot.pause()
            assert isinstance(app.screen, FormScreen)
            assert "--wordlist" in str(
                app.screen.query_one("#form-error", Static).render()
            )
            assert app.run_factory.started == []

    asyncio.run(go())


def test_valid_form_starts_run_with_argv():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            app.screen.query_one("#field-wordlist", Input).value = "w.txt"
            await pilot.click("#run")
            await pilot.pause()
            assert app.run_factory.started == [("quick", ["--wordlist=w.txt"])]

    asyncio.run(go())


def _error_text(app):
    return str(app.screen.query_one("#form-error", Static).render())


def test_markup_in_values_is_shown_literally():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            app.screen.query_one("#field-wordlist", Input).value = "w.txt"
            app.screen.query_one("#field-rule_files", TextArea).text = "-[/x]"
            await pilot.click("#run")
            await pilot.pause()
            assert "-[/x]" in _error_text(app)
            assert app.run_factory.started == []

    asyncio.run(go())


def test_markup_in_wordlist_value_reaches_argv():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            app.screen.query_one("#field-wordlist", Input).value = "[bad"
            await pilot.click("#run")
            await pilot.pause()
            assert app.run_factory.started == [("quick", ["--wordlist=[bad"])]

    asyncio.run(go())


def test_picker_label_escapes_help_markup():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            await pilot.pause()
            assert len(app.screen.query_one(ListView)) == len(ATTACK_SPECS)

    asyncio.run(go())


def test_multi_field_round_trip():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["combinator"]))
            await pilot.pause()
            app.screen.query_one("#field-wordlists", TextArea).text = "a.txt\n\nb.txt\n"
            await pilot.click("#run")
            await pilot.pause()
            assert app.run_factory.started == [
                ("combinator", ["--wordlist", "a.txt", "b.txt"])
            ]

    asyncio.run(go())


def test_choice_field_round_trip():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["spoonman"]))
            await pilot.pause()
            app.screen.query_one("#field-corpus", Input).value = "c.txt"
            sel = app.screen.query_one("#field-rule_coverage", Select)
            sel.value = "95"
            await pilot.click("#run")
            await pilot.pause()
            assert app.run_factory.started[-1][1] == [
                "--corpus=c.txt",
                "--rule-coverage=95",
            ]

    asyncio.run(go())


def test_required_choice_without_default_must_be_chosen():
    def _args(p):
        p.add_argument("--mode", choices=["a", "b"], required=True)

    spec = AttackSpec("probe", "probe", _args, lambda ctx, args: 0)

    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(spec))
            await pilot.pause()
            sel = app.screen.query_one("#field-mode", Select)
            assert sel.value is Select.BLANK
            await pilot.click("#run")
            await pilot.pause()
            assert "--mode" in _error_text(app)
            assert app.run_factory.started == []
            sel.value = "b"
            # Button ignores presses while its 0.2s active flash is running.
            await pilot.pause(0.3)
            await pilot.click("#run")
            await pilot.pause()
            assert app.run_factory.started == [("probe", ["--mode=b"])]

    asyncio.run(go())


def test_enter_in_input_submits_the_form():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            app.screen.query_one("#field-wordlist", Input).focus()
            await pilot.press(*"w.txt", "enter")
            await pilot.pause()
            assert app.run_factory.started == [("quick", ["--wordlist=w.txt"])]

    asyncio.run(go())


def test_enter_in_empty_input_shows_the_error_not_a_run():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            app.screen.query_one("#field-wordlist", Input).focus()
            await pilot.press("enter")
            await pilot.pause()
            assert "--wordlist" in _error_text(app)
            assert app.run_factory.started == []

    asyncio.run(go())
