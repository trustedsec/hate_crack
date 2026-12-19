import asyncio
import threading

from hate_crack.tui.screens import safe_post

import pytest
from textual.widgets import ProgressBar, RichLog, Static

from hate_crack import run_events
from hate_crack.tui.app import HateCrackApp
from hate_crack.tui.runner import child_argv
from hate_crack.tui.screens import RunScreen

HF, HT = "/tmp/h.txt", "1000"


class FakeRun:
    def __init__(self, cmd, *, on_output, on_event, on_exit, size):
        self.cmd = cmd
        self.on_output, self.on_event, self.on_exit = on_output, on_event, on_exit
        self.size = size
        self.keys: list[str] = []
        self.calls: list[str] = []
        self.running = True

    def start(self):
        self.calls.append("start")

    def send_key(self, k):
        self.keys.append(k)

    def interrupt(self):
        self.calls.append("interrupt")

    def resize(self, rows, cols):
        self.calls.append(f"resize {rows}x{cols}")

    def close(self, grace=10.0):
        self.calls.append("close")
        self.app_running_at_close = self.app.is_running
        self.running = False


class Factory:
    def __init__(self):
        self.runs: list[FakeRun] = []

    def __call__(self, cmd, **kw):
        run = FakeRun(cmd, **kw)
        run.app = self.app
        self.runs.append(run)
        return run


def _app(factory):
    app = HateCrackApp(hashfile=HF, hashtype=HT, coverage_text="", run_factory=factory)
    factory.app = app
    return app


async def _begin(app, pilot, argv=("--wordlist=w",)):
    app.start_run("quick", list(argv))
    await pilot.pause()
    assert isinstance(app.screen, RunScreen)
    return app.run_factory.runs[0]


async def _fire(pilot, fn, *a):
    # Callbacks arrive on reader threads, never on the event loop.
    await asyncio.to_thread(fn, *a)
    await pilot.pause()


def _text(app, sel):
    return str(app.screen.query_one(sel, Static).render())


TICK = run_events.event(
    "tick",
    recovered=5,
    total=20,
    est_hour=3,
    limit=9,
    progress_done=50,
    progress_total=200,
    status=3,
)


def test_start_run_runs_child_argv():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            assert run.cmd == child_argv("quick", HF, HT, ["--wordlist=w"])
            assert "--exit-code-on-skip" in run.cmd
            assert run.calls[0] == "start"

    asyncio.run(go())


def test_tick_updates_progress_and_recovered():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await _fire(pilot, run.on_event, TICK)
            bar = app.screen.query_one("#progress", ProgressBar)
            assert bar.total == 200 and bar.progress == 50
            text = _text(app, "#recovered")
            assert "5/20 recovered" in text
            assert "next hour ~3" in text and "ceiling ~9" in text
            await _fire(pilot, run.on_event, {**TICK, "est_hour": 0, "limit": 0})
            text = _text(app, "#recovered")
            assert "next hour" not in text and "ceiling" not in text

    asyncio.run(go())


def test_passes_and_skips():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            launch = run_events.event("launch", attack="a", pass_no=2)
            await _fire(pilot, run.on_event, launch)
            await _fire(pilot, run.on_event, run_events.event("skip", attack="a"))
            text = _text(app, "#passes")
            assert "pass 2" in text and "1 skipped (covered)" in text

    asyncio.run(go())


def test_keys_forward_while_running():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            for k in "sprabcfq":
                await pilot.press(k)
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert run.keys == list("sprabcfq")
            assert "interrupt" in run.calls

    asyncio.run(go())


def test_escape_refused_while_running_then_allowed():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, RunScreen)
            await _fire(pilot, run.on_exit, 0)
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, RunScreen)

    asyncio.run(go())


@pytest.mark.parametrize(
    "code,banner",
    [
        (0, "Finished"),
        (1, "Failed (exit 1) — see output"),
        (3, "Nothing to run: every pass was already covered"),
    ],
)
def test_exit_banners(code, banner):
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await _fire(pilot, run.on_exit, code)
            assert _text(app, "#banner") == banner

    asyncio.run(go())


def test_no_ticks_says_status_unavailable():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await _fire(pilot, run.on_exit, 0)
            assert not app.screen.query_one("#progress", ProgressBar).display
            assert "Status unavailable" in _text(app, "#recovered")

    asyncio.run(go())


def test_ticks_keep_progress_visible_at_exit():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await _fire(pilot, run.on_event, TICK)
            await _fire(pilot, run.on_exit, 0)
            assert app.screen.query_one("#progress", ProgressBar).display
            assert "Status unavailable" not in _text(app, "#recovered")

    asyncio.run(go())


def test_quit_while_running_closes_run():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await pilot.press("ctrl+q")
            await pilot.pause(0.2)
            assert "close" in run.calls
            # close() ran while the app was still up, then the app exited.
            assert run.app_running_at_close is True
            assert not app.is_running

    asyncio.run(go())


def test_carriage_return_keeps_last_segment():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await _fire(pilot, run.on_output, "a\rb\n")
            await _fire(pilot, run.on_output, "wind")
            await _fire(pilot, run.on_output, "ows\r\n")
            log = app.screen.query_one("#output", RichLog)
            assert [s.text.rstrip() for s in log.lines] == ["b", "windows"]

    asyncio.run(go())


def test_resize_reaches_run():
    async def go():
        app = _app(Factory())
        async with app.run_test(size=(100, 40)) as pilot:
            run = await _begin(app, pilot)
            await pilot.resize_terminal(120, 50)
            await pilot.pause()
            assert any(c.startswith("resize") for c in run.calls)

    asyncio.run(go())


def test_callbacks_after_exit_are_silent():
    f = Factory()
    app = _app(f)

    async def go():
        async with app.run_test() as pilot:
            await _begin(app, pilot)

    asyncio.run(go())
    run = f.runs[0]
    errors: list[BaseException] = []

    def fire():
        try:
            run.on_output("x\n")
            run.on_exit(0)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    th = threading.Thread(target=fire)
    th.start()
    th.join()
    assert errors == []


def test_handler_exception_is_not_swallowed():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            await _begin(app, pilot)
            errors: list[BaseException] = []

            def boom():
                raise RuntimeError("handler bug")

            def fire():
                try:
                    safe_post(app, boom)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            await asyncio.to_thread(fire)
            assert [str(e) for e in errors] == ["handler bug"]

    asyncio.run(go())


def test_partial_line_shows_live_then_commits():
    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await _fire(pilot, run.on_output, "[s]tatus [p]ause =>")
            assert _text(app, "#live-line") == "[s]tatus [p]ause =>"
            log = app.screen.query_one("#output", RichLog)
            assert len(log.lines) == 0
            await _fire(pilot, run.on_output, "\n")
            assert _text(app, "#live-line") == ""
            assert [s.text.rstrip() for s in log.lines] == ["[s]tatus [p]ause =>"]
            await _fire(pilot, run.on_output, "10%\r20%\r30%")
            assert _text(app, "#live-line") == "30%"

    asyncio.run(go())


def test_no_resize_after_finish():
    async def go():
        app = _app(Factory())
        async with app.run_test(size=(100, 40)) as pilot:
            run = await _begin(app, pilot)
            await _fire(pilot, run.on_exit, 0)
            before = list(run.calls)
            await pilot.resize_terminal(120, 50)
            await pilot.pause()
            assert run.calls == before

    asyncio.run(go())


def test_footer_hides_run_keys_after_finish():
    from textual.widgets import Footer
    from textual.widgets._footer import FooterKey

    async def go():
        app = _app(Factory())
        async with app.run_test() as pilot:
            run = await _begin(app, pilot)
            await pilot.pause()
            running = {k.key for k in app.screen.query(FooterKey)}
            assert {"s", "p", "r", "a", "f"} <= running
            await _fire(pilot, run.on_exit, 0)
            await pilot.pause()
            after = {k.key for k in app.screen.query(FooterKey)}
            assert not ({"s", "p", "r", "a", "b", "c", "f", "q"} & after)
            assert app.screen.query(Footer)

    asyncio.run(go())


def test_real_child_events_drive_the_dashboard(tmp_path):
    """A real AttackRun whose child emits through run_events.emitter()."""
    from hate_crack.tui.runner import AttackRun

    child = tmp_path / "child.py"
    child.write_text(
        "from hate_crack import run_events\n"
        "em = run_events.emitter()\n"
        "em.emit('launch', attack='a', pass_no=2)\n"
        "em.emit('tick', recovered=7, total=40, est_hour=0, limit=0,\n"
        "        progress_done=10, progress_total=100, status=3)\n"
    )
    import sys

    def factory(cmd, **kw):
        return AttackRun([sys.executable, str(child)], **kw)

    async def go():
        app = HateCrackApp(
            hashfile=HF, hashtype=HT, coverage_text="", run_factory=factory
        )
        async with app.run_test() as pilot:
            app.start_run("quick", [])
            for _ in range(100):
                await pilot.pause(0.1)
                if "7/40" in _text(app, "#recovered") and "pass 2" in _text(
                    app, "#passes"
                ):
                    break
            assert "7/40 recovered" in _text(app, "#recovered")
            assert "pass 2" in _text(app, "#passes")

    asyncio.run(go())
