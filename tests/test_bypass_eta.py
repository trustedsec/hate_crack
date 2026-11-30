"""--bypass-eta for attacks that queue masks (roadmap item 8)."""

from unittest.mock import patch

import pytest

from hate_crack import hashcat_paths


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
