import pytest

from hate_crack import brain


@pytest.fixture
def wired(hc_module, monkeypatch, tmp_path):
    # hc_module is the root hate_crack.py proxy; `._main` is the real module
    # whose globals the wiring reads. This is the pattern
    # tests/test_coverage_wiring.py already uses -- setting an attribute on
    # the proxy would not reach main's globals.
    main = hc_module._main
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text("$2a$05$abc\n")
    monkeypatch.setattr(
        brain,
        "ensure_server",
        lambda cfg, **kw: brain.BrainServer("127.0.0.1", 6863, "pw", True),
    )
    monkeypatch.setattr(brain, "is_slow", lambda mode, cfg, **kw: mode == 3200)
    monkeypatch.setattr(main, "_brain_enabled", True)
    # main is session-shared, so these two latches must be reset per test or
    # they leak into every later test in the session -- the same class of
    # leak already fixed for `_brain_enabled` in tests/test_brain_cli.py.
    monkeypatch.setattr(main, "_brain_notice_ok_printed", False)
    monkeypatch.setattr(main, "_brain_notice_fail_printed", False)
    return main, str(hash_file)


def test_brain_flags_added_for_a_slow_mode(wired, monkeypatch):
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert "-z" in cmd
    assert cmd[cmd.index("--brain-host") + 1] == "127.0.0.1"


def test_no_brain_flags_for_a_fast_mode(wired, monkeypatch):
    main, hash_file = wired
    # hashcat 7 semantics: fast modes get no brain (8+ is covered below).
    monkeypatch.setattr(
        main._hashcat_paths, "hashcat_major_version", lambda _b="hashcat": 7
    )
    monkeypatch.setattr(main, "hcatHashType", "1000")
    assert "-z" not in main._maybe_add_brain(["hashcat", "-m", "1000"], hash_file, None)


def test_no_brain_for_a_piped_generator(wired, monkeypatch):
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, object())
    assert "-z" not in cmd


def test_no_brain_when_potfile_disable_is_present(wired, monkeypatch):
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(
        ["hashcat", "-m", "3200", "--potfile-disable"], hash_file, None
    )
    assert "-z" not in cmd


def test_operator_brain_flags_in_tuning_are_left_alone(wired, monkeypatch):
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(
        ["hashcat", "-m", "3200", "--brain-host", "10.0.0.9"], hash_file, None
    )
    assert cmd.count("--brain-host") == 1
    assert "-z" not in cmd


def test_disabled_globally_adds_nothing(wired, monkeypatch):
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    monkeypatch.setattr(main, "_brain_enabled", False)
    assert "-z" not in main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)


def test_unreachable_server_degrades_to_no_brain(wired, monkeypatch):
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    monkeypatch.setattr(brain, "ensure_server", lambda cfg, **kw: None)
    assert "-z" not in main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)


def test_non_numeric_hash_type_degrades_to_no_brain(wired, monkeypatch):
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", None)
    assert "-z" not in main._maybe_add_brain(["hashcat"], hash_file, None)


@pytest.mark.parametrize("a_value", ["0", "1", "3"])
def test_brain_engages_for_attack_modes_hashcat_accepts(wired, monkeypatch, a_value):
    # hashcat v7.1.2, verified empirically: -a 0, 1 and 3 accept --brain-client.
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(
        ["hashcat", "-m", "3200", "-a", a_value], hash_file, None
    )
    assert "-z" in cmd


@pytest.mark.parametrize("a_value", ["6", "7"])
def test_brain_refused_for_hybrid_attack_modes(wired, monkeypatch, a_value):
    # hashcat v7.1.2, verified empirically: -a 6 and -a 7 (hybrid) refuse
    # --brain-client outright ("Invalid attack mode (-a) value specified in
    # brain-client mode.", exit 255). Hybrid, Smart Mask hybrid groups,
    # Fingerprint and extensive_crack's hybrid phases all use these modes
    # against slow hashes, so this guard is what keeps them from failing
    # outright when brain_enabled is the default true.
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(
        ["hashcat", "-m", "3200", "-a", a_value], hash_file, None
    )
    assert "-z" not in cmd
    assert cmd == ["hashcat", "-m", "3200", "-a", a_value]


def test_brain_engages_when_no_attack_mode_operand_is_present(wired, monkeypatch):
    # No `-a` in the command at all: hashcat defaults to straight mode (0),
    # which accepts brain-client, so this must not be treated as a refusal.
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert "-z" in cmd


def test_brain_refused_for_an_unparseable_attack_mode(wired, monkeypatch):
    # An `-a` value that cannot be parsed as an integer means we do not know
    # what attack mode hashcat will actually run -- possibly one of the
    # hybrid modes brain refuses outright. The guard exists to be
    # conservative about commands it does not understand, so this must
    # refuse brain rather than fall through to "no -a means straight mode."
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(
        ["hashcat", "-m", "3200", "-a", "not-a-number"], hash_file, None
    )
    assert "-z" not in cmd
    assert cmd == ["hashcat", "-m", "3200", "-a", "not-a-number"]


def test_brain_refused_for_a_trailing_bare_attack_mode_flag(wired, monkeypatch):
    # `-a` with nothing after it is malformed the same way an unparseable
    # value is -- unknown attack mode, so stay conservative.
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(["hashcat", "-m", "3200", "-a"], hash_file, None)
    assert "-z" not in cmd
    assert cmd == ["hashcat", "-m", "3200", "-a"]


def test_notices_delatch_on_each_state_transition(wired, monkeypatch, capsys):
    # A single shared latch would let whichever notice fired first
    # permanently suppress the other for the rest of the process. With
    # ensure_server revalidating on every call, brain can flip between
    # reachable and unreachable within one session, and the operator must
    # be told on every such transition, not just the first one ever.
    main, hash_file = wired
    monkeypatch.setattr(main, "hcatHashType", "3200")
    monkeypatch.setattr(main, "_brain_notice_ok_printed", False)
    monkeypatch.setattr(main, "_brain_notice_fail_printed", False)

    monkeypatch.setattr(
        brain,
        "ensure_server",
        lambda cfg, **kw: brain.BrainServer("127.0.0.1", 6863, "pw", True),
    )
    main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert "Brain enabled" in capsys.readouterr().out

    # Still reachable: no repeat notice.
    main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert capsys.readouterr().out == ""

    # Server drops.
    monkeypatch.setattr(brain, "ensure_server", lambda cfg, **kw: None)
    main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert "no brain server could be" in capsys.readouterr().out

    # Still down: no repeat notice.
    main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert capsys.readouterr().out == ""

    # Recovers: the operator must be told again.
    monkeypatch.setattr(
        brain,
        "ensure_server",
        lambda cfg, **kw: brain.BrainServer("127.0.0.1", 6863, "pw", True),
    )
    main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert "Brain enabled" in capsys.readouterr().out


@pytest.fixture
def fast8(wired, monkeypatch):
    """hashcat 8 with brain_fast_hashes unset (default on)."""
    main, hash_file = wired
    monkeypatch.setattr(
        main._hashcat_paths, "hashcat_major_version", lambda _b="hashcat": 8
    )
    monkeypatch.setitem(main.config_parser, "brain_client_features", 3)
    monkeypatch.delitem(main.config_parser, "brain_fast_hashes", raising=False)
    return main, hash_file


def _features(cmd):
    return cmd[cmd.index("--brain-client-features") + 1]


def test_fast_mode_gets_features_2_on_hashcat_8(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setattr(main, "hcatHashType", "1000")
    cmd = main._maybe_add_brain(["hashcat", "-m", "1000"], hash_file, None)
    assert "-z" in cmd
    assert _features(cmd) == "2"


def test_slow_mode_keeps_configured_features_on_hashcat_8(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(["hashcat", "-m", "3200"], hash_file, None)
    assert _features(cmd) == "3"


def test_fast_mode_gets_no_brain_on_hashcat_7(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setattr(
        main._hashcat_paths, "hashcat_major_version", lambda _b="hashcat": 7
    )
    monkeypatch.setattr(main, "hcatHashType", "1000")
    assert "-z" not in main._maybe_add_brain(["hashcat", "-m", "1000"], hash_file, None)


def test_fast_mode_gets_no_brain_when_version_unknown(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setattr(
        main._hashcat_paths, "hashcat_major_version", lambda _b="hashcat": None
    )
    monkeypatch.setattr(main, "hcatHashType", "1000")
    assert "-z" not in main._maybe_add_brain(["hashcat", "-m", "1000"], hash_file, None)


def test_brain_fast_hashes_false_disables_fast_brain(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setitem(main.config_parser, "brain_fast_hashes", False)
    monkeypatch.setattr(main, "hcatHashType", "1000")
    assert "-z" not in main._maybe_add_brain(["hashcat", "-m", "1000"], hash_file, None)


@pytest.mark.parametrize(
    "extra, attack",
    [
        (["--potfile-disable"], "0"),
        ([], "6"),
        ([], "7"),
    ],
)
def test_fast_brain_keeps_the_exclusions(fast8, monkeypatch, extra, attack):
    main, hash_file = fast8
    monkeypatch.setattr(main, "hcatHashType", "1000")
    cmd = ["hashcat", "-m", "1000", "-a", attack, *extra]
    assert "-z" not in main._maybe_add_brain(cmd, hash_file, None)


def test_fast_brain_skipped_for_a_piped_generator(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setattr(main, "hcatHashType", "1000")
    assert "-z" not in main._maybe_add_brain(
        ["hashcat", "-m", "1000"], hash_file, object()
    )


class _UI:
    def __init__(self):
        self.said = []

    def say(self, msg, *a, **k):
        self.said.append(msg)

    def warn(self, msg, *a, **k):
        self.said.append(msg)


@pytest.mark.parametrize(
    "mode, features, expect_s",
    [("1000", 3, False), ("3200", 3, True), ("3200", 2, False)],
)
def test_s_notice_only_when_features_imply_host_generation(
    fast8, monkeypatch, mode, features, expect_s
):
    main, hash_file = fast8
    ui = _UI()
    monkeypatch.setattr(main, "get_ui", lambda: ui)
    monkeypatch.setitem(main.config_parser, "brain_client_features", features)
    monkeypatch.setattr(main, "hcatHashType", mode)
    main._maybe_add_brain(["hashcat", "-m", mode], hash_file, None)
    text = " ".join(ui.said)
    assert "Brain enabled" in text
    assert ("-S" in text) is expect_s


# PRINCE (-a 10) has a keyspace hashcat cannot compute up front, so it cannot
# reserve brain positions for it: with --brain-client-features 2 hashcat exits
# 254, "The keyspace is unknown and can pass 2^64 positions, which a brain
# cannot reserve. Use --brain-client-features 1." (verified on v8.0.0-255;
# features 1 and 3 run, and known keyspaces past 2^64 -- long -a 3 masks --
# run with 2).


def test_prince_on_a_fast_mode_runs_without_brain(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setattr(main, "hcatHashType", "1000")
    cmd = main._maybe_add_brain(["hashcat", "-m", "1000", "-a", "10"], hash_file, None)
    assert "-z" not in cmd


def test_prince_on_a_slow_mode_configured_for_2_uses_1(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setitem(main.config_parser, "brain_client_features", 2)
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(["hashcat", "-m", "3200", "-a", "10"], hash_file, None)
    assert _features(cmd) == "1"


def test_prince_on_a_slow_mode_keeps_features_3(fast8, monkeypatch):
    main, hash_file = fast8
    monkeypatch.setattr(main, "hcatHashType", "3200")
    cmd = main._maybe_add_brain(["hashcat", "-m", "3200", "-a", "10"], hash_file, None)
    assert _features(cmd) == "3"


@pytest.mark.parametrize("attack", ["0", "1", "3", "4"])
def test_known_keyspace_attacks_keep_features_2(fast8, monkeypatch, attack):
    main, hash_file = fast8
    monkeypatch.setattr(main, "hcatHashType", "1000")
    cmd = main._maybe_add_brain(
        ["hashcat", "-m", "1000", "-a", attack], hash_file, None
    )
    assert _features(cmd) == "2"
