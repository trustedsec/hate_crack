"""Tests for the multi-row download board (hate_crack.progress.TransferBoard).

Parallel downloads each used to repaint the same terminal row with a
carriage return, so the bars overwrote each other and the ETA jumped between
files. The board gives each active transfer its own row.
"""

import io
from unittest.mock import MagicMock, patch

from hate_crack import progress
from hate_crack.progress import (
    TransferBoard,
    TransferProgress,
    active_board,
    new_transfer,
    transfer_board,
)


class _Tty(io.StringIO):
    def isatty(self):
        return True


class _Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def _last_frame(text):
    """The rows of the most recent repaint (after the last clear-to-end)."""
    return text.rsplit("\033[J", 1)[-1].splitlines()


def test_each_active_transfer_gets_its_own_row():
    stream, clock = _Tty(), _Clock()
    board = TransferBoard(stream=stream, clock=clock, width=100, height=40)
    a = board.slot(1000, label="alpha.rule")
    b = board.slot(2000, label="beta.rule")
    clock.now += 1
    a.update(500)
    clock.now += 1
    b.update(1000)
    rows = _last_frame(stream.getvalue())
    assert len(rows) == 2
    assert rows[0].startswith("alpha.rule") and "50.0%" in rows[0]
    assert rows[1].startswith("beta.rule") and "50.0%" in rows[1]
    assert all(len(r) < 100 for r in rows)


def test_repaints_are_throttled_across_all_rows():
    stream, clock = _Tty(), _Clock()
    board = TransferBoard(stream=stream, clock=clock, interval=0.5, width=100)
    a = board.slot(1000, label="a")
    b = board.slot(1000, label="b")
    a.update(1)
    before = stream.getvalue().count("\033[J")
    for i in range(50):
        a.update(i)
        b.update(i)
    assert stream.getvalue().count("\033[J") == before


def test_repaint_moves_up_over_the_previous_block():
    stream, clock = _Tty(), _Clock()
    board = TransferBoard(stream=stream, clock=clock, width=100)
    a = board.slot(1000, label="a")
    board.slot(1000, label="b")
    a.update(1)
    clock.now += 1
    a.update(2)
    # The second repaint must climb back over the two rows the first one drew.
    assert "\033[2F\033[J" in stream.getvalue()


def test_finished_transfer_leaves_the_block_and_log_lines_go_above():
    stream, clock = _Tty(), _Clock()
    board = TransferBoard(stream=stream, clock=clock, width=100)
    a = board.slot(1000, label="alpha")
    b = board.slot(1000, label="beta")
    a.update(10)
    a.finish()
    board.log("Downloaded alpha")
    out = stream.getvalue()
    tail = out.rsplit("\033[J", 1)[-1]
    assert tail.splitlines()[0] == "Downloaded alpha"
    assert [r for r in tail.splitlines()[1:]] and tail.splitlines()[1].startswith(
        "beta"
    )
    assert not any(r.startswith("alpha") for r in tail.splitlines())
    b.finish()


def test_rows_are_capped_to_the_terminal_height():
    stream, clock = _Tty(), _Clock()
    board = TransferBoard(stream=stream, clock=clock, width=100, height=5)
    slots = [board.slot(100, label=f"f{i}") for i in range(8)]
    slots[0].update(1)
    rows = _last_frame(stream.getvalue())
    assert len(rows) <= 4
    assert rows[-1].strip().startswith("+") and "more" in rows[-1]


def test_non_tty_writes_one_summary_line_per_transfer_and_no_escapes():
    stream, clock = io.StringIO(), _Clock()
    board = TransferBoard(stream=stream, clock=clock, width=100)
    a = board.slot(1000, label="alpha")
    a.update(1000)
    a.finish()
    board.log("Downloaded alpha")
    out = stream.getvalue()
    assert "\033" not in out and "\r" not in out
    lines = out.splitlines()
    assert lines[0].startswith("alpha") and "100.0%" in lines[0]
    assert lines[1] == "Downloaded alpha"


def test_new_transfer_uses_the_board_only_while_one_is_active():
    assert active_board() is None
    assert type(new_transfer(10, label="x")) is TransferProgress
    with transfer_board(stream=io.StringIO()) as board:
        assert active_board() is board
        slot = new_transfer(10, label="x")
        assert not isinstance(slot, TransferProgress) or slot in board._slots
        slot.finish()
    assert active_board() is None


def test_print_above_runs_the_callback_between_erase_and_repaint():
    stream, clock = _Tty(), _Clock()
    board = TransferBoard(stream=stream, clock=clock, width=100)
    board.slot(10, label="a").update(1)
    board.above(lambda: stream.write("styled message\n"))
    tail = stream.getvalue().rsplit("\033[J", 1)[-1]
    assert tail.splitlines()[0] == "styled message"
    assert tail.splitlines()[1].startswith("a")


def test_stream_response_routes_its_downloaded_line_through_the_board(tmp_path):
    from hate_crack import api

    resp = MagicMock()
    resp.headers = {"content-length": "4"}
    resp.iter_content.return_value = [b"ab", b"cd"]
    stream = _Tty()
    dest = tmp_path / "x.rule"
    ui = MagicMock()
    ui.say.side_effect = lambda m: stream.write(m + "\n")
    with (
        patch("hate_crack.api.get_ui", return_value=ui),
        transfer_board(stream=stream, width=100) as board,
    ):
        # Another download still running, so its row is on screen when the
        # "Downloaded" line prints; printed below it, the line would end up
        # inside the block and the next repaint would overwrite it.
        other = board.slot(100, label="other.rule")
        other.update(1)
        assert api._stream_response_to_file(resp, str(dest), label="x.rule")
        other.finish()
    assert dest.read_bytes() == b"abcd"
    # Printed through the UI (so styling survives), but between the board's
    # erase and its redraw, i.e. above the live rows.
    ui.say.assert_called_once_with(f"Downloaded {dest}")
    out = stream.getvalue()
    downloaded_at = out.index(f"Downloaded {dest}")
    frame = out[:downloaded_at].rsplit("\033[J", 1)[-1]
    assert frame == "", "the line must print right after the block is erased"


def test_rule_and_mask_downloads_run_under_a_board(tmp_path):
    from hate_crack import api

    seen = []

    def fake_download(*args, **kwargs):
        seen.append(progress.active_board())
        return True

    stdin = MagicMock()
    stdin.isatty.return_value = True
    listing = [{"file_name": "a.rule"}, {"file_name": "b.rule"}]
    with (
        patch("hate_crack.api.download_hashmob_rule_list", return_value=listing),
        patch("hate_crack.api.download_hashmob_rule", side_effect=fake_download),
        patch("hate_crack.api.download_hashmob_mask_list", return_value=listing),
        patch("hate_crack.api.download_hashmob_mask", side_effect=fake_download),
        patch("hate_crack.api.sys.stdin", stdin),
        patch("builtins.input", return_value="a"),
    ):
        api.list_and_download_hashmob_rules(rules_dir=str(tmp_path / "r"))
        api.list_and_download_hashmob_masks(masks_dir=str(tmp_path / "m"))
    assert len(seen) == 4
    assert all(b is not None for b in seen)
    assert active_board() is None
