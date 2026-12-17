"""--reject-masks on slow-candidate runs (#397)."""

import pytest

from hate_crack import attack_coverage as ac
from hate_crack import coverage_store as cs

MASKS = ("?d?d?d?d", "?l?l?l?l?l")


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def hash_file(tmp_path):
    path = tmp_path / "target.txt"
    path.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    ac.reset_store()
    ac.clear_target_memo()
    yield str(path)
    ac.reset_store()
    ac.clear_target_memo()


def _record(hash_file, mode="13100"):
    store = ac.get_store(hash_file)
    texts = [(i + 1, m) for i, m in enumerate(MASKS)]
    store.record(
        target=ac.target_id(hash_file),
        kind="mask",
        variant="",
        attack="Brute Force",
        wordlist_ids=(),
        rows=[(cs.NO_WORDLIST, h) for h, _ in texts],
        hash_mode=mode,
        mask_texts=texts,
    )
    return store


def _setup(monkeypatch, main_module, supported=True):
    monkeypatch.setattr(main_module, "_coverage_enabled", True)
    monkeypatch.setattr(
        main_module._hashcat_paths, "help_mentions", lambda b, p: supported
    )


SLOW = ["hashcat", "-m", "13100", "-a", "0", "-S", "h.txt", "wl.txt"]


def test_flag_added_when_slow_supported_and_masks_recorded(
    monkeypatch, main_module, hash_file
):
    _setup(monkeypatch, main_module)
    _record(hash_file)
    out = main_module._maybe_add_reject_masks(list(SLOW), hash_file, "13100")
    assert out[:-2] == SLOW
    assert out[-2] == "--reject-masks"
    assert out[-1] == hash_file + ".reject.hcmask"


def test_brain_implied_slow_does_not_get_flag(monkeypatch, main_module, hash_file):
    # hashcat refuses --reject-masks without a literal -S, even under brain
    # features 1 or 3 (verified live on v8.1.0-87).
    _setup(monkeypatch, main_module)
    _record(hash_file)
    for features in ("1", "3"):
        cmd = ["hashcat", "-m", "13100", "-a", "0", "--brain-client"]
        cmd += ["--brain-client-features", features]
        out = main_module._maybe_add_reject_masks(list(cmd), hash_file, "13100")
        assert out == cmd


def test_literal_long_slow_flag_gets_flag(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    _record(hash_file)
    cmd = ["hashcat", "-m", "13100", "-a", "0", "--slow-candidates", "--brain-client"]
    assert "--reject-masks" in main_module._maybe_add_reject_masks(
        cmd, hash_file, "13100"
    )


def test_no_flag_without_slow_candidates(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    _record(hash_file)
    cmd = ["hashcat", "-m", "13100", "-a", "0", "h.txt", "wl.txt"]
    assert main_module._maybe_add_reject_masks(list(cmd), hash_file, "13100") == cmd


def test_no_flag_when_build_lacks_option(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module, supported=False)
    _record(hash_file)
    assert main_module._maybe_add_reject_masks(list(SLOW), hash_file, "13100") == SLOW


def test_no_flag_without_recorded_masks(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    assert main_module._maybe_add_reject_masks(list(SLOW), hash_file, "13100") == SLOW


def test_no_flag_when_coverage_disabled(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    monkeypatch.setattr(main_module, "_coverage_enabled", False)
    _record(hash_file)
    assert main_module._maybe_add_reject_masks(list(SLOW), hash_file, "13100") == SLOW


def test_written_hcmask_round_trips(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    store = _record(hash_file)
    out = main_module._maybe_add_reject_masks(list(SLOW), hash_file, "13100")
    with open(out[-1]) as fh:
        lines = fh.read().splitlines()
    assert lines == store.completed_masks(ac.target_id(hash_file), "13100")


def test_operator_reject_masks_left_alone(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    _record(hash_file)
    for cmd in (
        SLOW + ["--reject-masks", "mine.hcmask"],
        SLOW + ["--reject-masks=mine"],
    ):
        assert main_module._maybe_add_reject_masks(list(cmd), hash_file, "13100") == cmd


@pytest.mark.parametrize(
    "extra",
    [
        ["-r", "x"],
        ["--rules-file", "x"],
        ["-i"],
        ["--increment-min=2"],
        ["-1", "?l?d"],
        ["--custom-charset2=?d"],
        ["--hex-charset"],
    ],
)
def test_pure_mask_run_rejects_modifiers(main_module, extra):
    assert (
        main_module._pure_mask_run(["hashcat", "-a", "3", *extra, "h", "?d?d"]) is False
    )


def test_pure_mask_run_other_attack_mode(main_module):
    assert main_module._pure_mask_run(["hashcat", "-a", "6", "h", "wl", "?d"]) is False


def test_pure_mask_run_plain(main_module):
    assert main_module._pure_mask_run(["hashcat", "-a", "3", "h", "?d?d"]) is True


def test_escape_hcmask_comma_backslash_and_leading_hash(main_module):
    assert main_module._escape_hcmask("a,b") == "a\\,b"
    assert main_module._escape_hcmask("a\\b") == "a\\\\b"
    assert main_module._escape_hcmask("#x?d") == "\\#x?d"
    assert main_module._escape_hcmask("x#?d") == "x#?d"


def test_written_file_escapes_special_masks(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    store = ac.get_store(hash_file)
    texts = [(1, "#?d?d"), (2, "?d,?d")]
    store.record(
        target=ac.target_id(hash_file),
        kind="mask",
        variant="",
        attack="Brute Force",
        wordlist_ids=(),
        rows=[(cs.NO_WORDLIST, h) for h, _ in texts],
        hash_mode="13100",
        mask_texts=texts,
    )
    out = main_module._maybe_add_reject_masks(list(SLOW), hash_file, "13100")
    with open(out[-1]) as fh:
        assert sorted(fh.read().splitlines()) == sorted(["\\#?d?d", "?d\\,?d"])


@pytest.mark.parametrize(
    "cmd, expected",
    [
        (["h", "-a", "0", "--reject-masks", "x", "w"], ["h", "-a", "0", "w"]),
        (["h", "-a", "0", "--reject-masks=x", "w"], ["h", "-a", "0", "w"]),
        (
            ["h", "-a", "0", "-S", "--reject-masks", "x", "w"],
            ["h", "-a", "0", "-S", "--reject-masks", "x", "w"],
        ),
    ],
)
def test_fallback_strips_reject_masks_unless_literal_slow(main_module, cmd, expected):
    assert main_module._strip_reject_masks_unless_slow(cmd) == expected


def test_brain_fallback_rerun_has_no_reject_masks(monkeypatch, main_module):
    cmd = [
        "h", "-a", "0", "--brain-client", "--brain-client-features", "3",
        "--reject-masks", "x", "w",
    ]  # fmt: skip
    stripped = main_module._strip_reject_masks_unless_slow(
        main_module._strip_brain_flags(cmd)
    )
    assert stripped == ["h", "-a", "0", "w"]


class _FakePopen:
    def __init__(self, cmd, **kwargs):
        self.pid = 1
        self.returncode = 1

    def wait(self, timeout=None):
        return 1

    def kill(self):
        pass

    def terminate(self):
        pass


def test_run_hcat_cmd_records_pure_masks_then_rejects_on_slow_run(
    monkeypatch, main_module, hash_file, tmp_path
):
    from unittest.mock import patch

    launched = []

    def fake_popen(cmd, **kwargs):
        launched.append(list(cmd))
        return _FakePopen(cmd)

    monkeypatch.setattr(main_module, "_brain_enabled", False)
    _setup(monkeypatch, main_module)
    monkeypatch.setattr(main_module, "non_interactive", False)
    target = ac.target_id(hash_file)
    store = ac.get_store(hash_file)
    base = ["hashcat", "-m", "13100", "-a", "3"]
    with patch.object(main_module.subprocess, "Popen", fake_popen):
        # a run with rules records no text
        spec_r = ac.CoverageSpec(hash_file=hash_file, masks=("?l?l?l",))
        main_module._run_hcat_cmd(
            [*base, "-r", "x.rule", hash_file, "?l?l?l"],
            "Brute",
            hash_file,
            coverage=spec_r,
        )
        assert store.completed_masks(target, "13100") == []
        # a pure run does
        spec = ac.CoverageSpec(hash_file=hash_file, masks=("?d?d?d",))
        main_module._run_hcat_cmd(
            [*base, hash_file, "?d?d?d"], "Brute", hash_file, coverage=spec
        )
        assert store.completed_masks(target, "13100") == ["?d?d?d"]
        launched.clear()
        main_module._run_hcat_cmd(
            ["hashcat", "-m", "13100", "-a", "0", "-S", hash_file, "wl.txt"],
            "Dictionary",
            hash_file,
        )
    argv = launched[0]
    assert argv[argv.index("--reject-masks") + 1] == hash_file + ".reject.hcmask"


def _watcher_with(rejected):
    from hate_crack import status_watch as sw

    watcher = sw.PlateauWatcher()
    watcher.last = sw.StatusTick(1, 2, 0, 0, 0, 0, 3, mask_rejected=rejected)
    return watcher


def test_summary_reports_rejected_count(main_module, capsys):
    cmd = SLOW + ["--reject-masks", "x.reject.hcmask"]
    main_module._report_mask_rejected(cmd, _watcher_with(5))
    assert (
        "[*] 5 candidates skipped by --reject-masks "
        "(already covered by completed masks)." in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "cmd,watcher",
    [
        (SLOW + ["--reject-masks", "x"], "zero"),
        (SLOW, "five"),
        (SLOW + ["--reject-masks", "x"], None),
        (SLOW + ["--reject-masks", "x"], "nolast"),
    ],
)
def test_summary_silent_otherwise(main_module, capsys, cmd, watcher):
    from hate_crack import status_watch as sw

    watcher = {
        "zero": _watcher_with(0),
        "five": _watcher_with(5),
        "nolast": sw.PlateauWatcher(),
        None: None,
    }[watcher]
    main_module._report_mask_rejected(cmd, watcher)
    assert capsys.readouterr().out == ""


def test_stale_coverage_is_dropped_before_reject_masks(
    monkeypatch, main_module, hash_file
):
    # A spec-less run (PRINCE, PCFG, ...) never enters _apply_coverage, so the
    # stale-coverage reset has to happen inside the reject-masks helper too.
    _setup(monkeypatch, main_module)
    store = ac.get_store(hash_file)
    texts = [(i + 1, m) for i, m in enumerate(MASKS)]
    store.record(
        target=ac.target_id(hash_file),
        kind="mask",
        variant="",
        attack="Brute Force",
        wordlist_ids=(),
        rows=[(cs.NO_WORDLIST, h) for h, _ in texts],
        hashcat_version="v8.1.0-4-gaaaaaaa",
        hash_mode="5300",
        mask_texts=texts,
    )
    monkeypatch.setattr(
        main_module._hashcat_paths,
        "hashcat_version",
        lambda _bin="hashcat": "v8.1.0-5-g5984dc31a",
    )
    cmd = ["hashcat", "-m", "5300", "-a", "0", "-S", "h.txt", "wl.txt"]
    assert main_module._maybe_add_reject_masks(list(cmd), hash_file, "5300") == cmd


def test_adding_the_flag_says_so(monkeypatch, main_module, hash_file):
    _setup(monkeypatch, main_module)
    _record(hash_file)
    lines = []

    class _UI:
        def say(self, msg, *a, **k):
            lines.append(msg)

    monkeypatch.setattr(main_module, "get_ui", lambda: _UI())
    main_module._maybe_add_reject_masks(list(SLOW), hash_file, "13100")
    assert lines == [
        "[*] Rejecting 2 completed mask(s) already run against this hash file "
        "(--reject-masks)."
    ]


def test_reject_masks_uses_coverage_hash_file(monkeypatch, main_module):
    seen = []

    class _Stop(Exception):
        pass

    def _spy(cmd, hf, mode):
        seen.append(hf)
        raise _Stop

    monkeypatch.setattr(main_module, "_coverage_enabled", True)
    monkeypatch.setattr(main_module, "_maybe_add_reject_masks", _spy)
    monkeypatch.setattr(main_module, "_maybe_add_brain", lambda cmd, hf, stdin: cmd)
    monkeypatch.setattr(
        main_module, "_apply_coverage", lambda cmd, *a, **k: (cmd, None, [])
    )
    monkeypatch.setattr(main_module, "_reset_stale_coverage", lambda *a: None)

    class _Cov:
        hash_file = "from-coverage.txt"

    with pytest.raises(_Stop):
        main_module._run_hcat_cmd(
            ["hashcat", "-m", "13100", "-a", "0", "x.txt", "wl"],
            "Test",
            coverage=_Cov(),
            hash_file="other.txt",
        )
    assert seen == ["from-coverage.txt"]
