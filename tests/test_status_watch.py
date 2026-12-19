"""hate_crack.status_watch: hashcat --status-json ticks and the plateau rule."""

import io

import pytest

from hate_crack import hashcat_paths
from hate_crack import status_watch as sw


def tick_json(recovered, total=10, est_hour=0, limit=0, progress=(10, 100)):
    return (
        '{ "session": "s", "guess": { "guess_base": "?a" }, "status": 3, '
        f'"progress": [{progress[0]}, {progress[1]}], '
        f'"recovered_hashes": [{recovered}, {total}], '
        f'"recovered_est_hour": {est_hour}, "recovered_limit": {limit}, '
        '"devices": [ { "device_id": 1, "speed": 5 } ], "time_running": 5 }'
    )


def test_supports_status_json(monkeypatch):
    monkeypatch.setattr(
        hashcat_paths, "help_mentions", lambda b, p: p == r"--status-json\b"
    )
    assert sw.supports_status_json("hc") is True


def test_parse_line_tick():
    text, tick = sw.parse_line(tick_json(5, est_hour=7, limit=8) + "\n")
    assert text == ""
    assert tick == sw.StatusTick(
        recovered=5,
        total=10,
        est_hour=7,
        limit=8,
        progress_done=10,
        progress_total=100,
        status=3,
    )


def test_parse_line_keeps_text_glued_before_a_tick():
    text, tick = sw.parse_line("=> " + tick_json(1) + "\n")
    assert text == "=> "
    assert tick is not None and tick.recovered == 1


@pytest.mark.parametrize(
    "line",
    [
        "Session..........: s\n",
        "",
        '{ "session": "s", broken\n',
        '{ "session": "s", "status": 3 }\n',  # no recovered_hashes
        '{ "devices": [], "estimated_runtime": 5 }\n',  # --progress-only, not a tick
    ],
)
def test_parse_line_passes_everything_else_through(line):
    assert sw.parse_line(line) == (line, None)


def test_old_build_without_projection_fields_parses_as_zero():
    line = '{ "session": "s", "status": 3, "progress": [1, 2], "recovered_hashes": [1, 4] }\n'
    _, tick = sw.parse_line(line)
    assert tick is not None
    assert (tick.est_hour, tick.limit) == (0, 0)


def test_format_tick():
    _, tick = sw.parse_line(tick_json(5, est_hour=7, limit=8))
    line = sw.format_tick(tick)
    assert "5/10 recovered" in line
    assert "10.00%" in line
    assert "next hour ~7" in line
    assert "ceiling ~8" in line


def test_plateau_fires_once_when_the_count_reaches_the_last_ceiling():
    watcher = sw.PlateauWatcher()
    ticks = [
        sw.parse_line(tick_json(3, limit=0))[1],
        sw.parse_line(tick_json(5, limit=8))[1],
        # hashcat reports 0 again once done >= limit (status.c), so the
        # watcher must remember the last positive ceiling.
        sw.parse_line(tick_json(8, limit=0))[1],
        sw.parse_line(tick_json(9, limit=0))[1],
    ]
    assert [watcher.feed(t) for t in ticks] == [False, False, True, False]
    assert watcher.ceiling == 8
    assert watcher.fired is True


def test_no_ceiling_never_fires():
    watcher = sw.PlateauWatcher()
    assert watcher.feed(sw.parse_line(tick_json(10, limit=0))[1]) is False


def test_outlook():
    watcher = sw.PlateauWatcher()
    assert watcher.outlook() is None
    watcher.feed(sw.parse_line(tick_json(5, est_hour=7, limit=8))[1])
    text = watcher.outlook()
    assert "Next-hour outlook: ~7/10 recovered" in text
    assert "Projected ceiling for this attack: ~8/10" in text


def test_pump_splits_text_and_ticks():
    data = (
        "hashcat starting\n"
        + tick_json(1)
        + "\n[s]tatus [p]ause [q]uit => "
        + tick_json(2)
        + "\nStopped\n"
    ).encode()
    texts, ticks = [], []
    sw.pump(io.BytesIO(data), texts.append, ticks.append)
    assert "".join(texts) == "hashcat starting\n[s]tatus [p]ause [q]uit => Stopped\n"
    assert [t.recovered for t in ticks] == [1, 2]


def test_pump_flushes_a_prompt_without_waiting_for_a_newline():
    class OneChunk(io.BytesIO):
        def read1(self, n=-1):
            return super().read1(n)

    texts = []
    sw.pump(OneChunk(b"[q]uit => "), texts.append, lambda t: None)
    assert texts == ["[q]uit => "]


def test_pump_handles_a_tick_split_across_reads():
    payload = (tick_json(4) + "\n").encode()

    class Trickle(io.BytesIO):
        def read1(self, n=-1):
            return super().read1(7)

    ticks = []
    sw.pump(Trickle(payload), lambda s: None, ticks.append)
    assert [t.recovered for t in ticks] == [4]


def test_pump_handles_pty_line_endings():
    data = ("hashcat starting\r\n" + tick_json(3) + "\r\n").encode()
    texts, ticks = [], []
    sw.pump(io.BytesIO(data), texts.append, ticks.append)
    assert "".join(texts) == "hashcat starting\r\n"
    assert [t.recovered for t in ticks] == [3]


def test_pump_treats_a_read_error_as_eof():
    class Eio(io.RawIOBase):
        def __init__(self):
            self.calls = 0

        def read(self, n=-1):
            self.calls += 1
            if self.calls == 1:
                return b"done\n"
            raise OSError(5, "Input/output error")

    texts = []
    sw.pump(Eio(), texts.append, lambda t: None)
    assert texts == ["done\n"]


def test_parse_line_does_not_depend_on_key_order():
    line = '{ "status": 3, "recovered_hashes": [2, 4], "session": "s" }\n'
    text, tick = sw.parse_line(line)
    assert text == "" and tick is not None and tick.recovered == 2


def test_parse_line_keeps_text_after_a_tick():
    text, tick = sw.parse_line(tick_json(1) + " tail\n")
    assert tick is not None and text.strip() == "tail"


def test_plateau_fires_only_while_running():
    exhausted = tick_json(8, limit=8).replace('"status": 3', '"status": 5')
    _, done = sw.parse_line(exhausted)
    watcher = sw.PlateauWatcher()
    assert watcher.feed(done) is False
    _, running = sw.parse_line(tick_json(8, limit=8))
    assert watcher.feed(running) is True


def test_parse_line_mask_rejected():
    line = tick_json(5).replace('"status": 3,', '"status": 3, "mask_rejected": 42,')
    _, tick = sw.parse_line(line)
    assert tick.mask_rejected == 42


@pytest.mark.parametrize("value", ["-1", "true", "false", '"7"', "null"])
def test_parse_line_mask_rejected_bad_value_is_zero(value):
    line = tick_json(5).replace(
        '"status": 3,', f'"status": 3, "mask_rejected": {value},'
    )
    _, tick = sw.parse_line(line)
    assert tick.mask_rejected == 0


def test_parse_line_without_mask_rejected_is_zero():
    _, tick = sw.parse_line(tick_json(5))
    assert tick.mask_rejected == 0
