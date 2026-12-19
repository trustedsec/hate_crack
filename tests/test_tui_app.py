import asyncio

from textual.widgets import Input, ListView, Static, Switch

from hate_crack.noninteractive import ATTACK_SPECS
from hate_crack.tui import forms
from hate_crack.tui.app import HateCrackApp
from hate_crack.tui.screens import FormScreen, PickerScreen

SPECS = {s.name: s for s in ATTACK_SPECS}


def _app():
    return HateCrackApp(
        hashfile="/tmp/some/hashes.txt", hashtype="1000", coverage_text="none yet"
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
            assert app.started_runs == []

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
            assert app.started_runs == [("quick", ["--wordlist=w.txt"])]

    asyncio.run(go())
