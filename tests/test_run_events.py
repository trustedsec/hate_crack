"""Run-event channel: JSON lines on an inherited fd (HATE_CRACK_EVENTS_FD)."""

import io
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from hate_crack import hashcat_paths, run_events


@pytest.fixture(autouse=True)
def _fresh_emitter(monkeypatch):
    monkeypatch.delenv(run_events.ENV_VAR, raising=False)
    run_events._reset_for_tests()
    yield
    run_events._reset_for_tests()


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def channel(monkeypatch):
    """A pipe whose write end is the event fd; yields a drain() callable."""
    r, w = os.pipe()
    monkeypatch.setenv(run_events.ENV_VAR, str(w))
    run_events._reset_for_tests()

    def drain():
        run_events._reset_for_tests()  # closes the emitter's duplicate
        os.close(w)
        with os.fdopen(r) as f:
            return [run_events.parse_event(line) for line in f.read().splitlines()]

    yield drain


def test_emitter_none_without_env():
    assert run_events.emitter() is None


def test_emitter_none_for_non_int_env(monkeypatch):
    monkeypatch.setenv(run_events.ENV_VAR, "abc")
    assert run_events.emitter() is None


def test_emit_writes_one_json_line(channel):
    run_events.emitter().emit("tick", recovered=3)
    assert channel() == [{"kind": "tick", "recovered": 3}]


def test_emit_survives_closed_fd(monkeypatch):
    r, w = os.pipe()
    os.close(r)
    monkeypatch.setenv(run_events.ENV_VAR, str(w))
    run_events._reset_for_tests()
    em = run_events.emitter()
    try:
        em.emit("tick", recovered=1)
        em.emit("tick", recovered=2)
    finally:
        os.close(w)


@pytest.mark.parametrize("line", ["nope", "{}", "[1]"])
def test_parse_event_rejects_garbage(line):
    assert run_events.parse_event(line) is None


def test_status_watch_on_with_emitter_even_when_plateau_off(
    main_module, channel, monkeypatch
):
    monkeypatch.setattr(main_module, "plateau_stop", "off")
    monkeypatch.setattr(main_module, "hcatBin", "hashcat")
    monkeypatch.setattr(
        hashcat_paths, "help_mentions", lambda b, p: p == r"--status-json\b"
    )
    cmd, watcher = main_module._status_watch_for(["hashcat", "-m", "0"], "h.txt")
    assert watcher is not None
    assert "--status-json" in cmd


def test_status_watch_off_without_emitter_or_plateau(main_module, monkeypatch):
    monkeypatch.setattr(main_module, "plateau_stop", "off")
    cmd, watcher = main_module._status_watch_for(["hashcat", "-m", "0"], "h.txt")
    assert watcher is None


def _tick_line(recovered):
    return (
        '{ "session": "s", "status": 3, "progress": [10, 100], '
        f'"recovered_hashes": [{recovered}, 10], '
        '"recovered_est_hour": 0, "recovered_limit": 5 }\n'
    ).encode()


def test_plateau_not_acted_on_when_off(main_module, channel, monkeypatch):
    monkeypatch.setattr(main_module, "plateau_stop", "off")
    watcher = MagicMock()
    watcher.feed.return_value = True
    stream = io.BytesIO(_tick_line(5))
    with (
        patch.object(main_module, "_on_plateau") as on_plateau,
        patch("hate_crack.main.sys.stdout", new_callable=io.StringIO),
    ):
        main_module._start_status_reader(stream, MagicMock(), watcher, "x", False).join(
            5
        )
    on_plateau.assert_not_called()
    events = channel()
    assert [e["kind"] for e in events] == ["tick"]
    assert events[0]["recovered"] == 5
    assert events[0]["limit"] == 5


def test_skip_event_on_full_coverage(main_module, channel, monkeypatch):
    monkeypatch.setattr(main_module, "_coverage_enabled", True)
    with (
        patch.object(main_module, "_reset_stale_coverage"),
        patch.object(main_module, "_apply_coverage", return_value=None),
    ):
        main_module._run_hcat_cmd(
            ["hashcat", "-m", "0", "h.txt", "w.txt"],
            "Dict",
            "h.txt",
            coverage=MagicMock(hash_file="h.txt"),
        )
    assert channel() == [{"kind": "skip", "attack": "Dict"}]


def test_launch_and_done_events(main_module, channel):
    with patch.object(main_module, "_run_hcat_cmd_uncovered", return_value=True):
        main_module._run_hcat_cmd(["hashcat", "-m", "0", "h.txt", "w.txt"], "Dict")
        count = main_module._hcat_launch_count
    events = channel()
    assert [e["kind"] for e in events] == ["launch", "done"]
    assert events[0] == {"kind": "launch", "attack": "Dict", "pass_no": count}
    assert events[1] == {"kind": "done", "attack": "Dict", "completed": True}


def test_run_events_has_no_textual_import():
    src = Path(run_events.__file__).read_text(encoding="utf-8")
    assert "textual" not in src


def test_event_builds_the_payload_the_emitter_writes(channel):
    run_events.emitter().emit("tick", recovered=3)
    assert channel() == [run_events.event("tick", recovered=3)]
    assert run_events.event("skip", attack="x") == {"kind": "skip", "attack": "x"}
