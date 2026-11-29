"""hcatPrince engine choice and the native (-a 10) command."""

from pathlib import Path
from unittest.mock import patch

import pytest


@pytest.fixture
def main_module(hc_module):
    return hc_module._main


@pytest.fixture
def base(tmp_path):
    path = tmp_path / "base.txt"
    path.write_text("pass\n123\n")
    return path


def _patches(
    main_module, tmp_path, base, *, engine="auto", supported=True, tuning="-w 3"
):
    return [
        patch.object(main_module, "hcatBin", "hashcat"),
        patch.object(main_module, "hcatTuning", tuning),
        patch.object(main_module, "hcatPotfilePath", ""),
        patch.object(main_module, "hcatPrinceBaseList", [str(base)]),
        patch.object(main_module, "hcatOptimizedWordlists", str(tmp_path / "cache")),
        patch.object(main_module, "princeEngine", engine),
        patch.object(
            main_module, "get_rule_path", return_value="/fake/prince_optimized.rule"
        ),
        patch("hate_crack.main._add_debug_mode_for_rules", side_effect=lambda c: c),
        patch("hate_crack.main.prince_native.supports_prince", return_value=supported),
    ]


def _run(main_module, tmp_path, base, **kwargs):
    hash_file = str(tmp_path / "hashes.txt")
    Path(hash_file).write_text("dummy\n")
    attack_name = kwargs.pop("attack_name", "PRINCE")
    with (
        patch("hate_crack.main._run_hcat_cmd") as run,
        patch("hate_crack.main.subprocess.Popen") as popen,
    ):
        stack = _patches(main_module, tmp_path, base, **kwargs)
        for p in stack:
            p.start()
        try:
            main_module.hcatPrince("1000", hash_file, attack_name=attack_name)
        finally:
            for p in reversed(stack):
                p.stop()
    return run, popen, hash_file


@pytest.mark.parametrize(
    ("engine", "supported", "expected"),
    [
        ("auto", True, "native"),
        ("auto", False, "legacy"),
        ("legacy", True, "legacy"),
        ("native", False, "native"),
        ("native", True, "native"),
    ],
)
def test_prince_engine(main_module, engine, supported, expected):
    with (
        patch.object(main_module, "princeEngine", engine),
        patch.object(main_module, "hcatBin", "hashcat"),
        patch("hate_crack.main.prince_native.supports_prince", return_value=supported),
    ):
        assert main_module.prince_engine() == expected


def test_native_command_shape(main_module, tmp_path, base):
    run, popen, hash_file = _run(main_module, tmp_path, base)
    popen.assert_not_called()  # no princeprocessor process
    cmd = run.call_args.args[0]
    assert cmd[:4] == ["hashcat", "-m", "1000", hash_file]
    assert cmd[cmd.index("-a") + 1] == "10"
    assert cmd[cmd.index("-r") + 1] == "/fake/prince_optimized.rule"
    assert cmd[cmd.index("--session") + 1] == "hashes_PRINCE_native"
    assert "-O" not in cmd
    assert "--stdin-count" not in " ".join(cmd)
    assert cmd[-3:] == ["elem-cnt-min=1", "elem-cnt-max=8", "wl-max=0"]
    wordlist = cmd[-4]
    assert Path(wordlist).read_bytes() == b"pass\nPass\n123\n"
    assert run.call_args.kwargs["attack_name"] == "PRINCE"
    assert run.call_args.kwargs["hash_file"] == hash_file
    assert "coverage" not in run.call_args.kwargs
    assert "stdin" not in run.call_args.kwargs


def test_native_strips_O_from_tuning(main_module, tmp_path, base):
    run, _, _ = _run(main_module, tmp_path, base, tuning="-O -w 3")
    cmd = run.call_args.args[0]
    assert "-O" not in cmd
    assert cmd[cmd.index("-w") + 1] == "3"


def test_native_reuses_the_cached_expansion(main_module, tmp_path, base):
    run1, _, _ = _run(main_module, tmp_path, base)
    first = run1.call_args.args[0][-4]
    with patch("hate_crack.main.prince_native.write_case_permuted") as write:
        run2, _, _ = _run(main_module, tmp_path, base)
    write.assert_not_called()
    assert run2.call_args.args[0][-4] == first


def test_prince_ling_label_keeps_its_own_session(main_module, tmp_path, base):
    run, _, _ = _run(main_module, tmp_path, base, attack_name="PRINCE-LING")
    cmd = run.call_args.args[0]
    assert cmd[cmd.index("--session") + 1] == "hashes_PRINCE-LING_native"
    assert run.call_args.kwargs["attack_name"] == "PRINCE-LING"


def test_legacy_engine_keeps_the_pipe(main_module, tmp_path, base):
    prince_dir = tmp_path / "princeprocessor"
    prince_dir.mkdir()
    (prince_dir / "pp64.bin").touch()
    with (
        patch.object(main_module, "hate_path", str(tmp_path)),
        patch.object(main_module, "hcatPrinceBin", "pp64.bin"),
    ):
        run, popen, _ = _run(main_module, tmp_path, base, engine="legacy")
    assert "--case-permute" in popen.call_args.args[0]
    assert "-a" not in run.call_args.args[0]
    assert run.call_args.kwargs["stdin"] is not None


def test_native_engine_on_unsupported_build_refuses(main_module, tmp_path, base):
    with patch("hate_crack.main.get_ui") as get_ui:
        run, popen, _ = _run(
            main_module, tmp_path, base, engine="native", supported=False
        )
    run.assert_not_called()
    popen.assert_not_called()
    assert "attack mode 10" in get_ui.return_value.error.call_args.args[0]


def test_prince_engine_config_key():
    from hate_crack.config_schema import CONFIG_SCHEMA

    row = next(entry for entry in CONFIG_SCHEMA if entry.legacy == "princeEngine")
    assert row.env == "PRINCE_ENGINE"
    assert row.type == "str"
    assert row.default == "auto"
    assert row.choices == ("auto", "native", "legacy")
    assert row.home == "json"


def test_expansion_interrupt_returns_to_the_menu(main_module, tmp_path, base):
    with (
        patch(
            "hate_crack.main.prince_native.write_case_permuted",
            side_effect=KeyboardInterrupt,
        ),
        patch("hate_crack.main.get_ui") as get_ui,
    ):
        run, popen, _ = _run(main_module, tmp_path, base)
    run.assert_not_called()
    popen.assert_not_called()
    assert get_ui.return_value.say.called or get_ui.return_value.warn.called
    cache = tmp_path / "cache"
    assert not cache.exists() or not list(cache.glob("prince_casepermute_*"))


def _return_value(main_module, tmp_path, base, **kwargs):
    hash_file = str(tmp_path / "hashes.txt")
    Path(hash_file).write_text("dummy\n")
    stack = _patches(main_module, tmp_path, base, **kwargs)
    for p in stack:
        p.start()
    try:
        with (
            patch("hate_crack.main._run_hcat_cmd"),
            patch("hate_crack.main.subprocess.Popen"),
            patch("hate_crack.main.get_ui"),
        ):
            return main_module.hcatPrince("1000", hash_file)
    finally:
        for p in reversed(stack):
            p.stop()


def test_hcat_prince_returns_true_after_a_native_run(main_module, tmp_path, base):
    assert _return_value(main_module, tmp_path, base) is True


def test_hcat_prince_returns_false_on_native_refusal(main_module, tmp_path, base):
    result = _return_value(
        main_module, tmp_path, base, engine="native", supported=False
    )
    assert result is False


def test_hcat_prince_returns_false_when_base_list_missing(main_module, tmp_path, base):
    base.unlink()
    assert _return_value(main_module, tmp_path, base) is False


def test_hcat_prince_returns_true_after_a_legacy_run(main_module, tmp_path, base):
    prince_dir = tmp_path / "princeprocessor"
    prince_dir.mkdir()
    (prince_dir / "pp64.bin").touch()
    with (
        patch.object(main_module, "hate_path", str(tmp_path)),
        patch.object(main_module, "hcatPrinceBin", "pp64.bin"),
    ):
        assert _return_value(main_module, tmp_path, base, engine="legacy") is True
