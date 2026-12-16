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


def test_brain_client_features_three_counts_as_slow(
    monkeypatch, main_module, hash_file
):
    _setup(monkeypatch, main_module)
    _record(hash_file)
    cmd = [
        "hashcat",
        "-m",
        "13100",
        "-a",
        "0",
        "--brain-client",
        "--brain-client-features",
        "3",
    ]
    assert "--reject-masks" in main_module._maybe_add_reject_masks(
        cmd, hash_file, "13100"
    )
    cmd2 = cmd[:-1] + ["2"]
    assert "--reject-masks" not in main_module._maybe_add_reject_masks(
        cmd2, hash_file, "13100"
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
