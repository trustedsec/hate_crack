import asyncio
import signal

from textual.widgets import (
    Input,
    Label,
    ListView,
    Select,
    Static,
    Switch,
    TextArea,
)

from hate_crack.noninteractive import ATTACK_SPECS, AttackSpec
from hate_crack import tui
from hate_crack.tui import forms, screens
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


def test_picker_label_escapes_help_markup(monkeypatch):
    spec = AttackSpec(
        "probe", "Non-interactive [dim]shown[/dim] text", None, lambda c, a: 0
    )
    monkeypatch.setattr(screens, "ATTACK_SPECS", (spec,))

    async def go():
        app = _app()
        async with app.run_test() as pilot:
            await pilot.pause()
            label = app.screen.query_one(ListView).query_one(Label)
            assert "[dim]shown[/dim] text" in label.render().plain

    asyncio.run(go())


def test_picker_help_strips_non_interactive_prefix():
    assert screens.picker_help("Non-interactive quick crack") == "Quick crack"
    assert screens.picker_help("NON-INTERACTIVE foo") == "Foo"
    assert screens.picker_help("Other text") == "Other text"


def test_form_focuses_first_field_so_enter_submits_without_tab():
    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            await pilot.press(*"w.txt", "enter")
            await pilot.pause()
            assert app.run_factory.started == [("quick", ["--wordlist=w.txt"])]

    asyncio.run(go())


def test_form_without_fields_focuses_run_button():
    spec = AttackSpec("probe", "probe", None, lambda c, a: 0)

    async def go():
        app = _app()
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(spec))
            await pilot.pause()
            assert app.screen.focused is app.screen.query_one("#run")

    asyncio.run(go())


def test_start_oserror_keeps_app_alive_and_shows_banner():
    class Boom(_Run):
        def start(self):
            raise OSError("no ptys left [x]")

    async def go():
        app = _app()
        app.run_factory = lambda cmd, **kw: Boom(cmd)
        async with app.run_test() as pilot:
            app.push_screen(FormScreen(SPECS["quick"]))
            await pilot.pause()
            await pilot.press(*"w.txt", "enter")
            await pilot.pause()
            assert app.is_running
            banner = app.screen.query_one("#banner", Static)
            assert "Could not start the run: no ptys left [x]" in str(banner.render())
            assert app.screen.finished

    asyncio.run(go())


def test_close_active_run_is_idempotent():
    app = _app()
    run = _Run([])
    app._run = run
    app.close_active_run()
    app.close_active_run()
    assert run.running is False and app._run is None


def test_crash_in_handler_still_closes_the_run(monkeypatch):
    factory = _Factory()
    orig = HateCrackApp.run

    async def auto(pilot):
        pilot.app.start_run("quick", ["--wordlist=w.txt"])
        await pilot.pause()
        assert factory.runs and factory.runs[0].running

        def boom():
            raise RuntimeError("handler bug")

        pilot.app.call_later(boom)
        await pilot.pause(0.2)

    def run_headless(self, **kw):
        return orig(self, headless=True, auto_pilot=auto, **kw)

    monkeypatch.setattr(HateCrackApp, "run", run_headless)
    try:
        tui.run_tui("/tmp/h.txt", "1000", "none", run_factory=factory)
    except BaseException:  # Textual may re-raise the crash; the finally ran
        pass
    assert factory.runs and factory.runs[0].running is False


def test_sigterm_handler_closes_run_and_exits(monkeypatch):
    app = _app()
    run = _Run([])
    app._run = run
    exited = []
    monkeypatch.setattr(app, "exit", lambda *a, **k: exited.append(1))
    previous = tui._install_signal_handlers(app)
    try:
        handler = signal.getsignal(signal.SIGTERM)
        assert signal.getsignal(signal.SIGHUP) is handler
        handler(signal.SIGTERM, None)
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)
    assert run.running is False and exited == [1]
    assert signal.getsignal(signal.SIGTERM) is previous[signal.SIGTERM]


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
        p.add_argument("--label")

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
            # Submit via the keyboard: a Button ignores presses during its
            # active flash, which made a second click timing-dependent.
            app.screen.query_one("#field-label", Input).focus()
            await pilot.press("enter")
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
