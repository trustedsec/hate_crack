import re
import sys

import pytest

import hate_crack.main as hc_main


def _run_main(monkeypatch, argv):
    """Set sys.argv and run hc_main.main(), returning the exit code."""
    monkeypatch.setattr(sys, "argv", ["hate_crack.py"] + argv)
    with pytest.raises(SystemExit) as exc:
        hc_main.main()
    return exc.value.code


# ---------------------------------------------------------------------------
# 1. Top-level flags that dispatch to a handler and exit 0
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "argv, handler_attr",
    [
        (["--weakpass"], "weakpass_wordlist_menu"),
        (["--hashmob"], "download_hashmob_wordlists"),
        (["--rules"], "download_hashmob_rules"),
        (["--hashmob-masks"], "download_hashmob_masks"),
        (["--cleanup"], "cleanup_wordlist_artifacts"),
    ],
)
def test_flag_dispatches_to_handler(monkeypatch, capsys, argv, handler_attr):
    called = []
    monkeypatch.setattr(
        hc_main,
        handler_attr,
        lambda **kw: called.append(kw) or None,
    )
    code = _run_main(monkeypatch, argv)
    assert code == 0
    assert len(called) == 1


def test_download_torrent_flag(monkeypatch, capsys):
    called = []
    monkeypatch.setattr(
        hc_main,
        "download_weakpass_torrent",
        lambda download_torrent, filename, print_fn=print: called.append(filename),
    )
    code = _run_main(monkeypatch, ["--download-torrent", "somefile.txt"])
    assert code == 0
    assert called == ["somefile.txt"]


def test_download_all_torrents_flag(monkeypatch):
    called = []
    monkeypatch.setattr(
        hc_main,
        "download_all_weakpass_torrents",
        lambda fetch_all_wordlists, download_torrent, print_fn=print: called.append(
            True
        ),
    )
    code = _run_main(monkeypatch, ["--download-all-torrents"])
    assert code == 0
    assert called == [True]


def test_hashview_flag(monkeypatch):
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    called = []
    monkeypatch.setattr(hc_main, "hashview_api", lambda: called.append(True))
    code = _run_main(monkeypatch, ["--hashview"])
    assert code == 0
    assert called == [True]


def test_hashview_flag_continues_to_main_menu_after_switch(monkeypatch, tmp_path):
    """Answering yes to "Switch to this hashfile" must reach the main menu.

    ``--hashview`` used to exit 0 unconditionally after ``hashview_api()``
    returned, discarding the hashfile the user had just switched to.
    """
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr(hc_main, "hcatHashFile", None)
    monkeypatch.setattr(hc_main, "hcatHashFileOrig", None)
    # CI has no hashcat; a missing binary makes any unstubbed call fail here too.
    monkeypatch.setattr(hc_main, "hcatBin", str(tmp_path / "no-hashcat"))
    hashfile = tmp_path / "left_1_2.txt"
    hashfile.write_text("$1$abc$def\n")

    def _fake_hashview_api():
        hc_main.hcatHashFile = str(hashfile)
        hc_main.hcatHashFileOrig = str(hashfile)
        hc_main.hcatHashType = "500"

    class _ReachedMainMenu(Exception):
        pass

    def _main_menu(*_a, **_kw):
        raise _ReachedMainMenu

    monkeypatch.setattr(hc_main, "hashview_api", _fake_hashview_api)
    # Preprocessing checks the potfile with `hashcat --show` before the menu.
    monkeypatch.setattr(hc_main, "_run_hashcat_show", lambda *_a, **_kw: None)
    monkeypatch.setattr(hc_main, "interactive_menu", _main_menu)
    monkeypatch.setattr(sys, "argv", ["hate_crack.py", "--hashview"])
    with pytest.raises(_ReachedMainMenu):
        hc_main.main()


def test_download_hashview_flag_does_not_prompt(monkeypatch):
    """--download-hashview goes straight to Hashview: no menu, no discarded answer."""
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    called = []
    monkeypatch.setattr(hc_main, "hashview_api", lambda: called.append(True))
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)

    def _no_prompt(_prompt=""):
        raise AssertionError("--download-hashview must not prompt")

    monkeypatch.setattr("builtins.input", _no_prompt)
    code = _run_main(monkeypatch, ["--download-hashview"])
    assert code == 0
    assert called == [True]


def test_no_hashfile_menu_treats_cancel_as_reprompt(monkeypatch, capsys):
    """A cancel gesture must re-prompt silently, not be called invalid.

    ``interactive_menu`` returns None for a bare Enter (numbered mode) and for
    Escape (arrow mode). Every other menu treats that as its cancel option; the
    main menu re-prompts. This one used to report it as "[!] Invalid selection".
    """
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    # "" -> interactive_menu returns None (cancel), then "99" quits.
    answers = iter(["", "99"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    code = _run_main(monkeypatch, [])
    assert code == 0
    out = capsys.readouterr().out
    assert "Invalid selection" not in out, out


def test_no_hashfile_menu_still_warns_on_unrecognized_answer(monkeypatch, capsys):
    """A genuinely unrecognized answer must still warn."""
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    answers = iter(["7", "99"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    code = _run_main(monkeypatch, [])
    assert code == 0
    assert "Invalid selection" in capsys.readouterr().out


def test_no_hashfile_menu_honours_wordlist_tools_choice(monkeypatch):
    """Without the flag, the menu's own choices must still be honoured."""
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    hashview_called = []
    tools_called = []
    monkeypatch.setattr(hc_main, "hashview_api", lambda: hashview_called.append(True))
    monkeypatch.setattr(
        hc_main, "wordlist_tools_submenu", lambda: tools_called.append(True)
    )
    answers = iter(["80", "99"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    code = _run_main(monkeypatch, [])
    assert code == 0
    assert tools_called == [True]
    assert hashview_called == []


def test_no_hashfile_menu_honours_mask_tools_choice(monkeypatch):
    """Mask Tools uses its main-menu key, 83, and Quit uses 99."""
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    hashview_called = []
    mask_tools_called = []
    monkeypatch.setattr(hc_main, "hashview_api", lambda: hashview_called.append(True))
    monkeypatch.setattr(
        hc_main, "mask_tools_submenu", lambda: mask_tools_called.append(True)
    )
    answers = iter(["83", "99"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    code = _run_main(monkeypatch, [])
    assert code == 0
    assert mask_tools_called == [True]
    assert hashview_called == []


def _no_hash_menu_shown(monkeypatch):
    """Run main() with no hash file and return the items the menu offered."""
    shown = []

    def _menu(items, *_a, **_kw):
        shown.append(list(items))
        return "99"

    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr(hc_main, "interactive_menu", _menu)
    assert _run_main(monkeypatch, []) == 0
    return shown[0]


def test_no_hashfile_menu_is_the_registry_rows_that_need_no_hashfile(monkeypatch):
    """The no-hash menu is derived from MAIN_MENU, not a second list."""
    from hate_crack.menu_registry import MAIN_MENU

    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    expected = [(a.key, a.label) for a in MAIN_MENU if not a.needs_hashfile]
    assert _no_hash_menu_shown(monkeypatch) == expected


def test_no_hashfile_menu_offers_every_tool_that_needs_no_hashfile(monkeypatch):
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    keys = [key for key, _label in _no_hash_menu_shown(monkeypatch)]
    assert keys == ["80", "81", "82", "83", "94", "98", "99"]


def test_no_hashfile_menu_hides_hashview_when_unconfigured(monkeypatch):
    """Same availability rule as the full menu's option 94."""
    monkeypatch.setattr(hc_main, "hashview_api_key", "")
    keys = [key for key, _label in _no_hash_menu_shown(monkeypatch)]
    assert "94" not in keys
    assert "99" in keys


@pytest.mark.parametrize(
    "choice, handler_attr",
    [
        ("81", "rule_tools_submenu"),
        ("82", "notifications_submenu"),
        ("98", "show_readme"),
    ],
)
def test_no_hashfile_menu_dispatches_by_main_menu_key(
    monkeypatch, choice, handler_attr
):
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    called = []
    monkeypatch.setattr(hc_main, handler_attr, lambda: called.append(True))
    answers = iter([choice, "99"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert _run_main(monkeypatch, []) == 0
    assert called == [True]


def test_no_hashfile_menu_continues_once_hashview_loads_a_hashfile(
    monkeypatch, tmp_path
):
    """Choosing 94 and loading a hash file leaves the no-hash menu."""
    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("$1$abc$def\n")

    def _fake_hashview_api():
        hc_main.hcatHashFile = str(hashfile)
        hc_main.hcatHashFileOrig = str(hashfile)
        hc_main.hcatHashType = "500"

    class _ReachedMainMenu(Exception):
        pass

    menus = []

    def _menu(items, *_a, **kw):
        menus.append(kw.get("title"))
        if len(menus) == 1:
            return "94"
        raise _ReachedMainMenu

    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "hcatHashFile", None)
    monkeypatch.setattr(hc_main, "hcatHashFileOrig", None)
    monkeypatch.setattr(hc_main, "hcatHashType", None)
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr(hc_main, "hashview_api", _fake_hashview_api)
    monkeypatch.setattr(hc_main, "_run_hashcat_show", lambda *_a, **_kw: None)
    monkeypatch.setattr(hc_main, "interactive_menu", _menu)
    monkeypatch.setattr(sys, "argv", ["hate_crack.py"])
    with pytest.raises(_ReachedMainMenu):
        hc_main.main()
    assert len(menus) == 2


# ---------------------------------------------------------------------------
# 2. --weakpass --rank passthrough
# ---------------------------------------------------------------------------
def test_weakpass_rank_passthrough(monkeypatch):
    called = []
    monkeypatch.setattr(
        hc_main,
        "weakpass_wordlist_menu",
        lambda **kw: called.append(kw),
    )
    code = _run_main(monkeypatch, ["--weakpass", "--rank", "5"])
    assert code == 0
    assert called == [{"rank": 5}]


def test_weakpass_default_rank(monkeypatch):
    called = []
    monkeypatch.setattr(
        hc_main,
        "weakpass_wordlist_menu",
        lambda **kw: called.append(kw),
    )
    code = _run_main(monkeypatch, ["--weakpass"])
    assert code == 0
    assert called == [{"rank": -1}]


# ---------------------------------------------------------------------------
# 3. --potfile-path and --no-potfile-path
# ---------------------------------------------------------------------------
def test_potfile_path_flag(monkeypatch):
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "99")
    _run_main(monkeypatch, ["--potfile-path", "/tmp/test.pot"])
    assert hc_main.hcatPotfilePath == "/tmp/test.pot"


def test_no_potfile_path_flag(monkeypatch):
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "99")
    _run_main(monkeypatch, ["--no-potfile-path"])
    assert hc_main.hcatPotfilePath == ""


def test_potfile_path_empty_string_reverts_to_default(monkeypatch):
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "99")
    _run_main(monkeypatch, ["--potfile-path", ""])
    assert hc_main.hcatPotfilePath == ""


# ---------------------------------------------------------------------------
# 4. --debug flag
# ---------------------------------------------------------------------------
def test_debug_flag(monkeypatch):
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "99")
    _run_main(monkeypatch, ["--debug"])
    assert hc_main.debug_mode is True


# ---------------------------------------------------------------------------
# 5. Positional arguments: hashfile and hashtype
# ---------------------------------------------------------------------------
def test_positional_hashfile_and_hashtype(monkeypatch, tmp_path):
    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("aabbccdd\n")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    # Mock the main menu loop to prevent interactive prompts after globals are set
    monkeypatch.setattr(
        hc_main, "get_main_menu_options", lambda: {"q": ("Quit", lambda: sys.exit(0))}
    )
    monkeypatch.setattr("builtins.input", lambda _prompt="": "q")
    _run_main(monkeypatch, [str(hashfile), "1000"])
    assert hc_main.hcatHashType == "1000"
    assert hc_main.hcatHashFile is not None


def test_positional_hashfile_only_enters_menu(monkeypatch, tmp_path):
    """With only hashfile (no hashtype), falls through to the interactive menu."""
    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("aabbccdd\n")
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "99")
    code = _run_main(monkeypatch, [str(hashfile)])
    assert code == 0


def test_no_args_enters_menu(monkeypatch):
    """No arguments falls through to the interactive menu."""
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "99")
    code = _run_main(monkeypatch, [])
    assert code == 0


# ---------------------------------------------------------------------------
# 6. Hashview subcommand: download-hashes
# ---------------------------------------------------------------------------
class DummyHashviewAPI:
    def __init__(self, base_url, api_key, debug=False, verify_tls=True):
        self.calls = []

    def download_left_hashes(self, customer_id, hashfile_id, potfile_path=None):
        self.calls.append(("download_left_hashes", customer_id, hashfile_id))
        return {"output_file": "left.txt", "size": 42}


def test_hashview_download_hashes(monkeypatch, capsys):
    monkeypatch.setattr(hc_main, "HashviewAPI", DummyHashviewAPI)
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "hashview_url", "https://hv.example.com")
    code = _run_main(
        monkeypatch,
        [
            "hashview",
            "download-hashes",
            "--customer-id",
            "1",
            "--hashfile-id",
            "2",
        ],
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "42 bytes" in out


# ---------------------------------------------------------------------------
# 7. Hashview upload-hashfile-job with --limit-recovered and --no-notify-email
# ---------------------------------------------------------------------------
class DummyHashviewAPIFull:
    def __init__(self, base_url, api_key, debug=False, verify_tls=True):
        self.calls = []

    def upload_hashfile(
        self, file_path, customer_id, hash_type, file_format=5, hashfile_name=None
    ):
        self.calls.append(("upload_hashfile", file_path))
        return {"msg": "Hashfile uploaded", "hashfile_id": 456}

    def create_job(
        self, name, hashfile_id, customer_id, limit_recovered=False, notify_email=True
    ):
        self.calls.append(("create_job", limit_recovered, notify_email))
        return {"msg": "Job created", "job_id": 789}


def test_hashview_upload_hashfile_job_flags(monkeypatch, tmp_path, capsys):
    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("hash1\n")
    monkeypatch.setattr(hc_main, "HashviewAPI", DummyHashviewAPIFull)
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "hashview_url", "https://hv.example.com")
    code = _run_main(
        monkeypatch,
        [
            "hashview",
            "upload-hashfile-job",
            "--file",
            str(hashfile),
            "--customer-id",
            "1",
            "--hash-type",
            "1000",
            "--job-name",
            "TestJob",
            "--limit-recovered",
        ],
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "Hashfile uploaded" in out
    assert "Job created" in out


def test_hashview_upload_hashfile_job_no_notify_email_by_default(
    monkeypatch, tmp_path, capsys
):
    """CLI must not send notify_email - it causes the server to create the job but
    return 'Failed to add job: notify_email is invalid', hiding the created job and
    causing a second job to be created on retry."""
    captured_kwargs: dict = {}

    class TrackingAPI:
        def __init__(self, base_url, api_key, debug=False, verify_tls=True):
            pass

        def upload_hashfile(
            self, file_path, customer_id, hash_type, file_format=5, hashfile_name=None
        ):
            return {"msg": "Hashfile uploaded", "hashfile_id": 456}

        def create_job(
            self,
            name,
            hashfile_id,
            customer_id,
            limit_recovered=False,
            notify_email=None,
        ):
            captured_kwargs["notify_email"] = notify_email
            return {"msg": "Job created", "job_id": 789}

    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("hash1\n")
    monkeypatch.setattr(hc_main, "HashviewAPI", TrackingAPI)
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "hashview_url", "https://hv.example.com")
    code = _run_main(
        monkeypatch,
        [
            "hashview",
            "upload-hashfile-job",
            "--file",
            str(hashfile),
            "--customer-id",
            "1",
            "--hash-type",
            "1000",
            "--job-name",
            "TestJob",
        ],
    )
    assert code == 0
    assert captured_kwargs["notify_email"] is None


def test_hashview_upload_hashfile_job_error_response_exits_nonzero(
    monkeypatch, tmp_path, capsys
):
    """When create_job returns an error response (no job_id), exit code must be 1
    and output must show ✗ Error with a hint to check the Hashview UI."""

    class ErrorJobAPI:
        def __init__(self, base_url, api_key, debug=False, verify_tls=True):
            pass

        def upload_hashfile(
            self, file_path, customer_id, hash_type, file_format=5, hashfile_name=None
        ):
            return {"msg": "Hashfile uploaded", "hashfile_id": 456}

        def create_job(
            self,
            name,
            hashfile_id,
            customer_id,
            limit_recovered=False,
            notify_email=None,
        ):
            return {
                "msg": "Failed to add job: 'notify_email' is an invalid keyword argument for JobNotifications"
            }

    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("hash1\n")
    monkeypatch.setattr(hc_main, "HashviewAPI", ErrorJobAPI)
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "hashview_url", "https://hv.example.com")
    code = _run_main(
        monkeypatch,
        [
            "hashview",
            "upload-hashfile-job",
            "--file",
            str(hashfile),
            "--customer-id",
            "1",
            "--hash-type",
            "1000",
            "--job-name",
            "TestJob",
        ],
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "✗ Error" in out
    assert "Job ID:" not in out
    assert "Check the Hashview UI before retrying" in out


# ---------------------------------------------------------------------------
# 8. Argparse error cases (exit 2)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "argv",
    [
        ["--download-torrent"],  # missing filename
        ["hashview", "upload-cracked"],  # missing --file
        ["--potfile-path"],  # missing path argument
    ],
)
def test_argparse_missing_required_args(monkeypatch, argv):
    monkeypatch.setattr(hc_main, "hashview_api_key", "dummy")
    monkeypatch.setattr(hc_main, "hashview_url", "https://hv.example.com")
    code = _run_main(monkeypatch, argv)
    assert code == 2


def test_potfile_path_and_no_potfile_path_conflict(monkeypatch):
    """Both --potfile-path and --no-potfile-path should still parse (not mutually exclusive in argparse)."""
    monkeypatch.setattr(hc_main, "ascii_art", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "99")
    # --potfile-path wins because it's checked second in the dispatch logic
    code = _run_main(
        monkeypatch, ["--potfile-path", "/tmp/test.pot", "--no-potfile-path"]
    )
    assert code == 0
    assert hc_main.hcatPotfilePath == "/tmp/test.pot"


# ---------------------------------------------------------------------------
# 9. --help must name the right home file for the six promoted preference keys
# ---------------------------------------------------------------------------
# Each of these six CLI flags overrides a schema key whose home is
# ``config.json`` (``home="json"``). An entry for any of them in ``.env`` is
# ignored with a warning, so help text pointing at ``.env`` as the persistent
# home documents the one action guaranteed not to work. This pins that the help
# text names the JSON key instead. ``os.environ`` still overrides all six, so an
# env-var mention would be fine -- what must never come back is ".env".
_PROMOTED_FLAG_HELP_KEYS = {
    "--rank": "weakpass_min_rank",
    "--nightly": "update_channel",
    "--no-optimized-kernel": "optimizedKernelAttacks",
    "--debug": "debug",
    "--potfile-path": "hcatPotfilePath",
    "--restore-potfile": "restore_potfile_on_start",
    "--brain": "brain_enabled",
}


def _help_text(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["hate_crack.py", "--help"])
    with pytest.raises(SystemExit) as exc:
        hc_main.main()
    assert exc.value.code == 0
    return capsys.readouterr().out


def _option_help_blocks(text):
    """Map each option's flag spellings to its help paragraph.

    Parses only the options section, so the usage line -- which repeats every
    flag without its help -- cannot be mistaken for an option block.
    """
    blocks = {}
    current = None
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^  -{1,2}[^\s]", line):
            head, _, tail = stripped.partition("  ")
            current = [s.split()[0] for s in head.split(",") if s.strip()]
            for name in current:
                blocks[name] = tail.strip()
        elif current and stripped and line.startswith(" " * 8):
            for name in current:
                blocks[name] = (blocks[name] + " " + stripped).strip()
        elif not stripped:
            current = None
    return blocks


def test_promoted_flag_help_never_calls_env_the_persistent_home(monkeypatch, capsys):
    from hate_crack.config_schema import BY_LEGACY

    blocks = _option_help_blocks(_help_text(monkeypatch, capsys))
    for flag, legacy_key in _PROMOTED_FLAG_HELP_KEYS.items():
        assert BY_LEGACY[legacy_key].home == "json", (
            f"{legacy_key} is no longer json-homed; update this test and the "
            f"{flag} help string together"
        )
        assert flag in blocks, f"{flag} missing from the --help options section"
        chunk = blocks[flag]
        assert ".env" not in chunk, (
            f"{flag} help text names .env, but {legacy_key} lives in config.json; "
            "a .env entry for it is ignored with a warning"
        )
        assert "config.json" in chunk, (
            f"{flag} help text should name config.json as the persistent home "
            f"of {legacy_key}"
        )
        assert legacy_key in chunk, (
            f"{flag} help text should name the config.json key {legacy_key}"
        )
