"""--bypass-eta for attacks that queue masks (roadmap item 8)."""

import inspect
from unittest.mock import patch

import pytest

from hate_crack import attack_coverage as ac
from hate_crack import hashcat_paths, session_log


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def supported(monkeypatch):
    monkeypatch.setattr(
        hashcat_paths, "help_mentions", lambda b, p: p == r"--bypass-eta\b"
    )


def test_off_by_default(main_module, supported):
    with patch.object(main_module, "bypass_eta_seconds", 0):
        assert main_module._bypass_eta_args(["hashcat", "-a", "3"]) == []


def test_set_and_supported(main_module, supported):
    with patch.object(main_module, "bypass_eta_seconds", 600):
        assert main_module._bypass_eta_args(["hashcat"]) == ["--bypass-eta=600"]


def test_unsupported_build_adds_nothing_and_warns_once(main_module, monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", lambda b, p: False)
    with (
        patch.object(main_module, "bypass_eta_seconds", 600),
        patch.object(main_module, "_bypass_eta_warned", False),
        patch("hate_crack.main.get_ui") as get_ui,
    ):
        assert main_module._bypass_eta_args(["hashcat"]) == []
        assert main_module._bypass_eta_args(["hashcat"]) == []
    assert get_ui.return_value.warn.call_count == 1
    assert "--bypass-eta" in get_ui.return_value.warn.call_args.args[0]


@pytest.mark.parametrize("existing", [["--bypass-eta=30"], ["--bypass-eta", "30"]])
def test_operator_flag_in_tuning_wins(main_module, supported, existing):
    with patch.object(main_module, "bypass_eta_seconds", 600):
        assert main_module._bypass_eta_args(["hashcat", *existing]) == []


def test_config_key():
    from hate_crack.config_schema import CONFIG_SCHEMA

    row = next(e for e in CONFIG_SCHEMA if e.legacy == "bypass_eta_seconds")
    assert (row.env, row.type, row.default, row.home) == (
        "BYPASS_ETA_SECONDS",
        "int",
        0,
        "json",
    )


# Every function that hands hashcat a queue of masks. Two are absent on
# purpose: hcatLMtoNT must enumerate its LM halves completely, and hcatTokenMask
# runs -a 13 --increment as ONE queue item, so a bypass would skip the attack.
_BYPASS_ETA_SITES = (
    "hcatBruteForce",
    "hcatMarkovBruteForce",
    "hcatTopMask",
    "hcatRosettaMask",
    "hcatSmartMask",
    "hcatCorporateMasks",
    "hcatPathwellBruteForce",
    "hcatAdHocMask",
    "hcatBandrel",
    "_run_hybrid_pass",
)


@pytest.mark.parametrize("name", _BYPASS_ETA_SITES)
def test_every_queued_mask_site_asks_for_bypass_eta(main_module, name):
    assert "_bypass_eta_args(" in inspect.getsource(getattr(main_module, name))


def test_lm_to_nt_never_bypasses(main_module):
    assert "_bypass_eta_args(" not in inspect.getsource(main_module.hcatLMtoNT)


def test_token_mask_never_bypasses(main_module):
    # -a 13 --increment is one queue item covering every length, so a
    # bypass would skip the whole attack, not a slow length.
    assert "_bypass_eta_args(" not in inspect.getsource(main_module.hcatTokenMask)


def test_smart_mask_bypasses_only_the_residual_pass(main_module):
    # The per-group -a 6/7 runs are single masks; only the widened -a 3
    # .hcmask pass is a queue.
    src = inspect.getsource(main_module.hcatSmartMask)
    assert src.count("_bypass_eta_args(") == 1
    assert src.index("if residual_lines") < src.index("_bypass_eta_args(")


def test_bandrel_bypasses_in_both_loops(main_module):
    assert inspect.getsource(main_module.hcatBandrel).count("_bypass_eta_args(") == 2


def _captured_cmd(main_module, call):
    with (
        patch("hate_crack.main._run_hcat_cmd") as run,
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", "-w 3"),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch.object(main_module, "bypass_eta_seconds", 600),
        patch.object(main_module, "lineCount", return_value=0),
    ):
        call()
    return run.call_args.args[0]


def test_brute_force_gets_the_flag(main_module, supported, tmp_path):
    cmd = _captured_cmd(
        main_module,
        lambda: main_module.hcatBruteForce("0", str(tmp_path / "h.txt"), 1, 8),
    )
    assert "--bypass-eta=600" in cmd
    assert cmd.index("-w") < cmd.index("--bypass-eta=600")


def test_adhoc_single_mask_does_not_bypass(main_module, supported, tmp_path):
    cmd = _captured_cmd(
        main_module,
        lambda: main_module.hcatAdHocMask("0", str(tmp_path / "h.txt"), "?d?d?d"),
    )
    assert "--bypass-eta=600" not in cmd


def test_adhoc_increment_bypasses(main_module, supported, tmp_path):
    cmd = _captured_cmd(
        main_module,
        lambda: main_module.hcatAdHocMask(
            "0", str(tmp_path / "h.txt"), "?d?d?d", increment=True
        ),
    )
    assert "--bypass-eta=600" in cmd


def test_adhoc_hcmask_file_bypasses(main_module, supported, tmp_path):
    masks = tmp_path / "m.hcmask"
    masks.write_text("?d?d\n")
    cmd = _captured_cmd(
        main_module,
        lambda: main_module.hcatAdHocMask("0", str(tmp_path / "h.txt"), str(masks)),
    )
    assert "--bypass-eta=600" in cmd


def test_hybrid_pass_gets_the_flag(main_module, supported, tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("a\n")
    cmd = _captured_cmd(
        main_module,
        lambda: main_module._run_hybrid_pass(
            "0", str(tmp_path / "h.txt"), str(wl), "6", "?d?d"
        ),
    )
    assert "--bypass-eta=600" in cmd


# --- interplay with bypass-aware coverage ----------------------------------

EXHAUSTED = "TOP.1\tSUB.1\tstatus-after-work\t5\n"
BYPASSED = "TOP.1\tSUB.2\tstatus-after-work\t9\n"


class _FakePopen:
    def __init__(self, returncode):
        self.pid = 4242
        self.returncode = returncode

    def wait(self):
        return self.returncode

    def kill(self):
        pass


@pytest.fixture
def corp_env(tmp_path):
    hashes = tmp_path / "target.txt"
    hashes.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    masks = tmp_path / "Corporate_Masks"
    masks.mkdir()
    (masks / "corp_8.hcmask").write_text("?d?d\n?a?a?a?a?a?a?a?a\n")
    log = tmp_path / "sessions" / "target.log"
    log.parent.mkdir()
    ac.reset_store()
    ac.clear_target_memo()
    yield {"hashes": str(hashes), "masks": masks, "log": log}
    ac.reset_store()
    ac.clear_target_memo()


def _run_corporate(main_module, corp_env, writes):
    seen = []

    def fake_popen(cmd, **kwargs):
        seen.append(list(cmd))
        with open(corp_env["log"], "a") as fh:
            fh.write(writes)
        return _FakePopen(1)  # bypassed queues still exit 1 (verified)

    with (
        patch.object(main_module.subprocess, "Popen", fake_popen),
        patch.object(main_module, "_coverage_enabled", True),
        patch.object(main_module, "_brain_enabled", False),  # no brain probe
        patch.object(main_module, "non_interactive", False),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", ""),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch.object(main_module, "bypass_eta_seconds", 600),
        patch.object(main_module, "_corporate_masks_dir", str(corp_env["masks"])),
        patch.object(
            session_log,
            "candidate_log_paths",
            lambda session, hcat_bin: [str(corp_env["log"])],
        ),
        patch("builtins.input", lambda *a: "y"),
    ):
        main_module.hcatCorporateMasks("1000", corp_env["hashes"], 8, 8)
    spec = ac.CoverageSpec(
        hash_file=corp_env["hashes"],
        mask_files=(str(corp_env["masks"] / "corp_8.hcmask"),),
    )
    return seen, spec


def test_bypassed_corporate_mask_queue_is_not_recorded(
    main_module, supported, corp_env
):
    seen, spec = _run_corporate(main_module, corp_env, EXHAUSTED + BYPASSED)
    assert any("--bypass-eta=600" in cmd for cmd in seen)
    assert ac.plan_run(spec).skip is False


def test_exhausted_corporate_mask_queue_is_still_recorded(
    main_module, supported, corp_env
):
    _, spec = _run_corporate(main_module, corp_env, EXHAUSTED + EXHAUSTED)
    assert ac.plan_run(spec).skip is True
