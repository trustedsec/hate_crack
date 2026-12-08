"""Non-interactive subcommands for the menu attacks (issue #340).

``tests/test_noninteractive.py`` covers the original four commands (quick,
dict, brute, topmask) and the ``build_rule_chains`` grammar. This file covers
the seventeen added for #340 and the spec table that drives them.
"""

import os
from types import SimpleNamespace

import pytest

from hate_crack import noninteractive as ni


# --------------------------------------------------------------------------
# Spec table contract
# --------------------------------------------------------------------------


def test_every_spec_has_a_runner_and_unique_name():
    names = [spec.name for spec in ni.ATTACK_SPECS]
    assert len(names) == len(set(names)), "duplicate subcommand name"
    for spec in ni.ATTACK_SPECS:
        assert callable(spec.run), f"{spec.name} has no runner"
        assert spec.help, f"{spec.name} has no help text"


def test_registered_subparsers_match_attack_commands_exactly():
    """Equality, not containment, in both directions. main.py keys its
    `non_interactive` global off membership in ATTACK_COMMANDS, so a name that
    reached the subparsers but not the tuple would run the attack with every
    interactive prompt still live; a name in the tuple with no subparser can
    never be invoked."""
    import argparse

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    ni.add_attack_subparsers(subparsers)
    assert set(subparsers.choices) == set(ni.ATTACK_COMMANDS)
    assert set(ni._SPECS_BY_NAME) == set(ni.ATTACK_COMMANDS)


def test_issue_340_attacks_are_all_present():
    """The seventeen names #340 asks for, plus the original four."""
    expected = {
        "quick",
        "dict",
        "brute",
        "topmask",
        # no-argument tier
        "fingerprint",
        "combinator",
        "hybrid",
        "pathwell",
        "prince",
        "pcfg",
        "pcfghints",
        "princeling",
        "smartmask",
        "corporate",
        # one-argument tier
        "bandrel",
        "permute",
        "adhocmask",
        "tokenmask",
        "association",
        "table",
        "ngram",
        "combipow",
        "spoonman",
        "omen",
        "loopback",
    }
    assert set(ni.ATTACK_COMMANDS) == expected


def test_unknown_command_returns_2():
    """#340 consistency note 2: exit 2 must never be conflated with "ran".
    A caller pointed at an older hate_crack gets 2 on every invocation."""
    ctx = SimpleNamespace()
    assert ni.run_noninteractive(ctx, SimpleNamespace(command="no-such-attack")) == 2


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _spy_ctx(tmp_path, **overrides):
    """A stand-in for the main module recording every hcat* call."""
    calls = []

    def rec(name):
        def _fn(*a, **k):
            calls.append((name, a, k))

        return _fn

    wordlists = tmp_path / "wordlists"
    wordlists.mkdir(exist_ok=True)
    rules = tmp_path / "rules"
    rules.mkdir(exist_ok=True)

    ctx = SimpleNamespace(
        calls=calls,
        hcatHashType="1000",
        hcatHashFile=str(tmp_path / "hashes.txt"),
        rulesDirectory=str(rules),
        hcatWordlists=str(wordlists),
        hcatFingerprintWordlist=[],
        hcatCombinationWordlist=[],
        hcatHybridlist=[],
        resolve_path=lambda p: os.path.abspath(os.path.expanduser(p)) if p else None,
        _prime_coverage_decision=lambda *a, **k: {},
        _omen_model_dir=lambda: str(tmp_path / "omen-model"),
        _omen_model_is_valid=lambda d: True,
        _open_wordlist=lambda p: open(p),
        pcfg_engine=lambda: "legacy",
    )
    for name in (
        "hcatFingerprint",
        "hcatCombination",
        "hcatHybrid",
        "hcatPathwellBruteForce",
        "hcatPrince",
        "hcatPCFG",
        "hcatPCFGNative",
        "hcatPCFGHints",
        "hcatPrinceLing",
        "hcatSmartMask",
        "hcatCorporateMasks",
        "hcatBandrel",
        "hcatPermute",
        "hcatAdHocMask",
        "hcatNgramX",
        "hcatCombipow",
        "hcatSpoonman",
        "hcatOmen",
        "hcatQuickDictionary",
    ):
        setattr(ctx, name, rec(name))
    for k, v in overrides.items():
        setattr(ctx, k, v)
    return ctx


def _parse(argv):
    """Parse through the real subparsers, so defaults are the shipped ones."""
    import argparse

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    ni.add_attack_subparsers(subparsers)
    return parser.parse_args(argv)


def _wordlist(tmp_path, name, lines=("password",)):
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n")
    return p


# --------------------------------------------------------------------------
# No-argument tier
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command,func",
    [
        ("pathwell", "hcatPathwellBruteForce"),
        ("prince", "hcatPrince"),
        ("pcfg", "hcatPCFG"),
        ("princeling", "hcatPrinceLing"),
    ],
)
def test_bare_attacks_dispatch_with_hashtype_and_hashfile(tmp_path, command, func):
    ctx = _spy_ctx(tmp_path)
    args = _parse([command, ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [(func, ("1000", ctx.hcatHashFile), {})]


def test_fingerprint_passes_every_flag_through(tmp_path):
    wl = _wordlist(tmp_path, "frags.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "fingerprint",
            ctx.hcatHashFile,
            "1000",
            "--max-expander-len",
            "24",
            "--run-hybrid-on-expanded",
            "--dictionary-wordlist",
            str(wl),
            "--keyspace-limit",
            "1000",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatFingerprint"
    assert a == ("1000", ctx.hcatHashFile)
    assert k["max_expander_len"] == 24
    assert k["run_hybrid_on_expanded"] is True
    assert k["dictionary_wordlist"] == os.path.abspath(str(wl))
    assert k["keyspace_limit"] == 1000


def test_fingerprint_defaults_match_the_function_defaults(tmp_path):
    """A bare `fingerprint` must reproduce hcatFingerprint's own defaults --
    None for the wordlist means "fall back to config", which is not the same
    as "" (skip)."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(["fingerprint", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    _, _, k = ctx.calls[0]
    assert k["max_expander_len"] == 21
    assert k["run_hybrid_on_expanded"] is False
    assert k["dictionary_wordlist"] is None
    assert k["keyspace_limit"] is None


def test_fingerprint_no_dictionary_wordlist_skips_rather_than_defaulting(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["fingerprint", ctx.hcatHashFile, "1000", "--no-dictionary-wordlist"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["dictionary_wordlist"] == ""


@pytest.mark.parametrize("bad", ["6", "37", "0"])
def test_fingerprint_rejects_out_of_range_expander_length(tmp_path, bad):
    """The interactive prompt enforces 7-36; the scripted path must too,
    rather than handing hashcat a length that silently does nothing."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(["fingerprint", ctx.hcatHashFile, "1000", "--max-expander-len", bad])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_fingerprint_rejects_negative_keyspace_limit(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["fingerprint", ctx.hcatHashFile, "1000", "--keyspace-limit", "-1"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_fingerprint_missing_dictionary_wordlist_returns_1(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "fingerprint",
            ctx.hcatHashFile,
            "1000",
            "--dictionary-wordlist",
            str(tmp_path / "nope.txt"),
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_smartmask_passes_keyspace_limit(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["smartmask", ctx.hcatHashFile, "1000", "--keyspace-limit", "500"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == (
        "hcatSmartMask",
        ("1000", ctx.hcatHashFile),
        {"keyspace_limit": 500},
    )


def test_smartmask_defaults_to_none(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["smartmask", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["keyspace_limit"] is None


def test_corporate_omits_unset_lengths_so_function_defaults_apply(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["corporate", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == ("hcatCorporateMasks", ("1000", ctx.hcatHashFile), {})


def test_corporate_passes_explicit_lengths(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["corporate", ctx.hcatHashFile, "1000", "--min", "9", "--max", "12"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2] == {"minLen": 9, "maxLen": 12}


@pytest.mark.parametrize(
    "command,func,config_attr",
    [
        ("combinator", "hcatCombination", "hcatCombinationWordlist"),
        ("hybrid", "hcatHybrid", "hcatHybridlist"),
    ],
)
def test_wordlist_attacks_default_to_config(tmp_path, command, func, config_attr):
    """No --wordlist means None, which is the sentinel each function uses to
    fall back to its configured list."""
    ctx = _spy_ctx(tmp_path)
    args = _parse([command, ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == (func, ("1000", ctx.hcatHashFile), {"wordlists": None})


def test_combinator_accepts_multiple_wordlists(tmp_path):
    a = _wordlist(tmp_path, "a.txt")
    b = _wordlist(tmp_path, "b.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        ["combinator", ctx.hcatHashFile, "1000", "--wordlist", str(a), str(b)]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["wordlists"] == [
        os.path.abspath(str(a)),
        os.path.abspath(str(b)),
    ]


def test_combinator_rejects_a_single_wordlist(tmp_path):
    """hcatCombination needs at least two; one would abort inside the attack
    after the run had already been reported as started."""
    a = _wordlist(tmp_path, "a.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(["combinator", ctx.hcatHashFile, "1000", "--wordlist", str(a)])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_hybrid_accepts_a_single_wordlist(tmp_path):
    a = _wordlist(tmp_path, "a.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(["hybrid", ctx.hcatHashFile, "1000", "--wordlist", str(a)])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["wordlists"] == [os.path.abspath(str(a))]


def test_wordlist_attacks_reject_a_missing_file(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "combinator",
            ctx.hcatHashFile,
            "1000",
            "--wordlist",
            str(tmp_path / "gone.txt"),
            str(tmp_path / "also-gone.txt"),
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


# --------------------------------------------------------------------------
# One-argument tier
# --------------------------------------------------------------------------


def test_bandrel_passes_company_without_prompting(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["bandrel", ctx.hcatHashFile, "1000", "--company", "Acme,Acme Corp"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == (
        "hcatBandrel",
        ("1000", ctx.hcatHashFile),
        {"company_name": "Acme,Acme Corp"},
    )


def test_bandrel_requires_company(tmp_path):
    with pytest.raises(SystemExit):
        _parse(["bandrel", str(tmp_path / "h.txt"), "1000"])


def test_bandrel_rejects_a_blank_company(tmp_path):
    """The interactive loop refuses an empty answer; --company "" must not
    slip past it into a baseword list built from nothing."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(["bandrel", ctx.hcatHashFile, "1000", "--company", "   "])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_permute_dispatches_with_wordlist(tmp_path):
    wl = _wordlist(tmp_path, "names.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(["permute", ctx.hcatHashFile, "1000", "--wordlist", str(wl)])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == (
        "hcatPermute",
        ("1000", ctx.hcatHashFile, os.path.abspath(str(wl))),
        {},
    )


def test_permute_missing_wordlist_returns_1(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        ["permute", ctx.hcatHashFile, "1000", "--wordlist", str(tmp_path / "no.txt")]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_adhocmask_dispatches_a_literal_mask(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["adhocmask", ctx.hcatHashFile, "1000", "--mask", "?u?l?l?d?d"])
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatAdHocMask"
    assert a == ("1000", ctx.hcatHashFile, "?u?l?l?d?d")
    assert k["increment"] is False


def test_adhocmask_increment_flags_enable_increment(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "adhocmask",
            ctx.hcatHashFile,
            "1000",
            "--mask",
            "?a?a?a?a",
            "--increment-min",
            "4",
            "--increment-max",
            "8",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    k = ctx.calls[0][2]
    assert k["increment"] is True
    assert k["increment_min"] == "4"
    assert k["increment_max"] == "8"


def test_adhocmask_rejects_inverted_increment_range(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "adhocmask",
            ctx.hcatHashFile,
            "1000",
            "--mask",
            "?a?a",
            "--increment-min",
            "9",
            "--increment-max",
            "3",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_adhocmask_accepts_an_hcmask_file(tmp_path):
    maskfile = tmp_path / "corp.hcmask"
    maskfile.write_text("?u?l?l?l?d?d?d\n")
    ctx = _spy_ctx(tmp_path)
    args = _parse(["adhocmask", ctx.hcatHashFile, "1000", "--mask", str(maskfile)])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][1][2] == str(maskfile)


def test_ngram_dispatches_with_corpus_and_group_size(tmp_path):
    corpus = _wordlist(tmp_path, "corpus.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "ngram",
            ctx.hcatHashFile,
            "1000",
            "--corpus",
            str(corpus),
            "--group-size",
            "4",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == (
        "hcatNgramX",
        ("1000", ctx.hcatHashFile, os.path.abspath(str(corpus))),
        {"group_size": 4},
    )


def test_ngram_group_size_defaults_to_3(tmp_path):
    corpus = _wordlist(tmp_path, "corpus.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(["ngram", ctx.hcatHashFile, "1000", "--corpus", str(corpus)])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["group_size"] == 3


def test_combipow_dispatches_with_spaces_by_default(tmp_path):
    wl = _wordlist(tmp_path, "words.txt", ["alpha", "beta", "gamma"])
    ctx = _spy_ctx(tmp_path)
    args = _parse(["combipow", ctx.hcatHashFile, "1000", "--wordlist", str(wl)])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][1][3] is True


def test_combipow_no_spaces_flag(tmp_path):
    wl = _wordlist(tmp_path, "words.txt", ["alpha", "beta"])
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        ["combipow", ctx.hcatHashFile, "1000", "--wordlist", str(wl), "--no-spaces"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][1][3] is False


def test_combipow_rejects_an_oversized_wordlist(tmp_path):
    """combipow generates 2^n-1 combinations; the interactive path refuses
    over 63 lines and the scripted path must too rather than launching a run
    that cannot finish."""
    wl = _wordlist(tmp_path, "big.txt", [f"w{i}" for i in range(64)])
    ctx = _spy_ctx(tmp_path)
    args = _parse(["combipow", ctx.hcatHashFile, "1000", "--wordlist", str(wl)])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_combipow_accepts_exactly_63_lines(tmp_path):
    wl = _wordlist(tmp_path, "edge.txt", [f"w{i}" for i in range(63)])
    ctx = _spy_ctx(tmp_path)
    args = _parse(["combipow", ctx.hcatHashFile, "1000", "--wordlist", str(wl)])
    assert ni.run_noninteractive(ctx, args) == 0
    assert [c[0] for c in ctx.calls] == ["hcatCombipow"]


def test_spoonman_dispatches_with_corpus(tmp_path):
    corpus = _wordlist(tmp_path, "cracked.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(["spoonman", ctx.hcatHashFile, "1000", "--corpus", str(corpus)])
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatSpoonman"
    assert a == ("1000", ctx.hcatHashFile, os.path.abspath(str(corpus)))
    assert k == {"coverage": None, "baseword_cap": None}


def test_spoonman_passes_rule_coverage_and_baseword_cap(tmp_path):
    corpus = _wordlist(tmp_path, "cracked.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "spoonman",
            ctx.hcatHashFile,
            "1000",
            "--corpus",
            str(corpus),
            "--rule-coverage",
            "95",
            "--baseword-cap",
            "5000",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2] == {"coverage": 95, "baseword_cap": 5000}


def test_omen_dispatches_with_max_candidates(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["omen", ctx.hcatHashFile, "1000", "--max-candidates", "1000000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == (
        "hcatOmen",
        ("1000", ctx.hcatHashFile, 1000000),
        {},
    )


def test_omen_without_a_trained_model_returns_1(tmp_path):
    """Training needs a corpus and is a long separate operation, so the
    scripted path refuses rather than silently training."""
    ctx = _spy_ctx(tmp_path, _omen_model_is_valid=lambda d: False)
    args = _parse(["omen", ctx.hcatHashFile, "1000", "--max-candidates", "100"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_omen_rejects_non_positive_max_candidates(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["omen", ctx.hcatHashFile, "1000", "--max-candidates", "0"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


# --------------------------------------------------------------------------
# PCFG -- engine chosen by ctx.pcfg_engine(): native (-a 4) or legacy pipe
# --------------------------------------------------------------------------


def test_pcfg_native_with_rulesets_and_costmax(tmp_path):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "native")
    args = _parse(
        [
            "pcfg",
            ctx.hcatHashFile,
            "1000",
            "--ruleset",
            "alpha",
            "--ruleset",
            "beta",
            "--costmax",
            "40",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        (
            "hcatPCFGNative",
            ("1000", ctx.hcatHashFile),
            {"rulesets": ["alpha", "beta"], "costmax": 40},
        )
    ]


def test_pcfg_native_bare_passes_no_kwargs(tmp_path):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "native")
    args = _parse(["pcfg", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [("hcatPCFGNative", ("1000", ctx.hcatHashFile), {})]


@pytest.mark.parametrize("bad", ["0", "-5"])
def test_pcfg_native_rejects_nonpositive_costmax_with_exit_1(tmp_path, bad):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "native")
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--costmax", bad])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfg_native_refused_run_exits_1(tmp_path):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "native")
    ctx.hcatPCFGNative = lambda *a, **k: False
    args = _parse(["pcfg", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 1


def test_pcfg_legacy_rejects_costmax_with_exit_1(tmp_path):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "legacy")
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--costmax", "40"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfg_legacy_rejects_ruleset_with_exit_1(tmp_path):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "legacy")
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--ruleset", "alpha"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfg_legacy_bare_calls_hcatPCFG(tmp_path):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "legacy")
    args = _parse(["pcfg", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [("hcatPCFG", ("1000", ctx.hcatHashFile), {})]


def _native(tmp_path):
    return _spy_ctx(tmp_path, pcfg_engine=lambda: "native")


def test_pcfg_native_with_mask(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--mask", "?u?l?l?d"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        ("hcatPCFGNative", ("1000", ctx.hcatHashFile), {"mask": "?u?l?l?d"})
    ]


def test_pcfg_native_with_repeated_contains(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(
        ["pcfg", ctx.hcatHashFile, "1000", "--contains", "a", "--contains", "b"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        ("hcatPCFGNative", ("1000", ctx.hcatHashFile), {"contains": ["a", "b"]})
    ]


def test_pcfg_native_with_pwmin_pwmax(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--pwmin", "6", "--pwmax", "12"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        ("hcatPCFGNative", ("1000", ctx.hcatHashFile), {"pwmin": 6, "pwmax": 12})
    ]


def test_pcfg_native_with_rulesets_and_weights(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(
        [
            "pcfg",
            ctx.hcatHashFile,
            "1000",
            "--ruleset",
            "a",
            "--ruleset",
            "b",
            "--weights",
            "9:1",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        (
            "hcatPCFGNative",
            ("1000", ctx.hcatHashFile),
            {"rulesets": ["a", "b"], "weights": [9, 1]},
        )
    ]


@pytest.mark.parametrize("bad", ["9:x", "9::1", "", "9:1:"])
def test_pcfg_native_malformed_weights_exit_1(tmp_path, bad):
    ctx = _native(tmp_path)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--weights", bad])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfg_native_lone_weight_is_forwarded(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--weights", "9"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        ("hcatPCFGNative", ("1000", ctx.hcatHashFile), {"weights": [9]})
    ]


def test_pcfg_native_weight_ruleset_mismatch_refused_exits_1(tmp_path):
    ctx = _native(tmp_path)
    seen = []

    def refuse(*a, **k):
        seen.append((a, k))
        return False

    ctx.hcatPCFGNative = refuse
    args = _parse(
        [
            "pcfg",
            ctx.hcatHashFile,
            "1000",
            "--ruleset",
            "a",
            "--ruleset",
            "b",
            "--weights",
            "9",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert seen == [
        (("1000", ctx.hcatHashFile), {"rulesets": ["a", "b"], "weights": [9]})
    ]


@pytest.mark.parametrize("flag", ["--pwmin", "--pwmax"])
def test_pcfg_native_rejects_zero_length_bound(tmp_path, flag):
    ctx = _native(tmp_path)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", flag, "0"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfg_native_invalid_combination_refused_exits_1(tmp_path):
    ctx = _native(tmp_path)
    seen = []

    def refuse(*a, **k):
        seen.append((a, k))
        return False

    ctx.hcatPCFGNative = refuse
    args = _parse(
        ["pcfg", ctx.hcatHashFile, "1000", "--mask", "?l?l", "--contains", "a"]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert seen == [(("1000", ctx.hcatHashFile), {"mask": "?l?l", "contains": ["a"]})]


@pytest.mark.parametrize(
    "extra",
    [
        ["--mask", "?l?l"],
        ["--contains", "a"],
        ["--pwmin", "6"],
        ["--pwmax", "12"],
        ["--weights", "9:1"],
        ["--costmax", "40"],
    ],
)
def test_pcfg_legacy_rejects_each_native_only_flag(tmp_path, extra):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "legacy")
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", *extra])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


# --------------------------------------------------------------------------
def _train_spy(tmp_path, trained="/x/hashes.txt.pcfg", weight=70):
    return _spy_ctx(
        tmp_path,
        pcfg_engine=lambda: "native",
        hcatPCFGTrainCracked=lambda: trained,
        pcfg_train_weight=lambda: weight,
        pcfgNativeRuleset="default-passwords",
    )


def test_pcfg_train_cracked_merges_with_stock(tmp_path):
    ctx = _train_spy(tmp_path)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--train-cracked"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        (
            "hcatPCFGNative",
            ("1000", ctx.hcatHashFile),
            {
                "rulesets": ["/x/hashes.txt.pcfg", "default-passwords"],
                "weights": [70, 30],
            },
        )
    ]


def test_pcfg_train_weight_splits_remainder_across_rulesets(tmp_path):
    ctx = _train_spy(tmp_path)
    args = _parse(
        [
            "pcfg",
            ctx.hcatHashFile,
            "1000",
            "--train-cracked",
            "--train-weight",
            "61",
            "--ruleset",
            "alpha",
            "--ruleset",
            "beta",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    kwargs = ctx.calls[0][2]
    assert kwargs["rulesets"] == ["/x/hashes.txt.pcfg", "alpha", "beta"]
    assert kwargs["weights"] == [61, 20, 19]


def test_pcfg_train_explicit_weights_need_one_per_ruleset(tmp_path):
    ctx = _train_spy(tmp_path)
    ok = _parse(
        ["pcfg", ctx.hcatHashFile, "1000", "--train-cracked", "--weights", "6:4"]
    )
    assert ni.run_noninteractive(ctx, ok) == 0
    assert ctx.calls[0][2]["weights"] == [6, 4]
    ctx.calls.clear()
    bad = _parse(
        ["pcfg", ctx.hcatHashFile, "1000", "--train-cracked", "--weights", "6"]
    )
    assert ni.run_noninteractive(ctx, bad) == 1
    assert ctx.calls == []


def test_pcfg_train_weight_conflicts_with_weights(tmp_path):
    ctx = _train_spy(tmp_path)
    args = _parse(
        [
            "pcfg",
            ctx.hcatHashFile,
            "1000",
            "--train-cracked",
            "--train-weight",
            "60",
            "--weights",
            "6:4",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


@pytest.mark.parametrize("bad", ["0", "100"])
def test_pcfg_train_weight_out_of_range_exits_1(tmp_path, bad):
    ctx = _train_spy(tmp_path)
    args = _parse(
        ["pcfg", ctx.hcatHashFile, "1000", "--train-cracked", "--train-weight", bad]
    )
    assert ni.run_noninteractive(ctx, args) == 1


def test_pcfg_train_weight_requires_train_cracked(tmp_path):
    ctx = _train_spy(tmp_path)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--train-weight", "60"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfg_train_failure_runs_stock_and_exits_0(tmp_path):
    ctx = _train_spy(tmp_path, trained=None)
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", "--train-cracked"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [("hcatPCFGNative", ("1000", ctx.hcatHashFile), {})]


def test_pcfg_train_failure_keeps_explicit_stock_weights(tmp_path):
    ctx = _train_spy(tmp_path, trained=None)
    args = _parse(
        [
            "pcfg",
            ctx.hcatHashFile,
            "1000",
            "--train-cracked",
            "--ruleset",
            "alpha",
            "--ruleset",
            "beta",
            "--weights",
            "5:3:2",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2] == {"rulesets": ["alpha", "beta"], "weights": [3, 2]}


def test_pcfg_train_failure_drops_all_zero_stock_weights(tmp_path):
    ctx = _train_spy(tmp_path, trained=None)
    args = _parse(
        ["pcfg", ctx.hcatHashFile, "1000", "--train-cracked", "--weights", "100:0"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [("hcatPCFGNative", ("1000", ctx.hcatHashFile), {})]


@pytest.mark.parametrize("flags", [["--train-cracked"], ["--train-weight", "60"]])
def test_pcfg_legacy_refuses_train_flags(tmp_path, flags):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "legacy")
    args = _parse(["pcfg", ctx.hcatHashFile, "1000", *flags])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


# PCFG hints (native only)
# --------------------------------------------------------------------------


def test_pcfghints_with_hintwords_and_pwmax(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(
        [
            "pcfghints",
            ctx.hcatHashFile,
            "1000",
            "--hintwords",
            "alpha, beta,,",
            "--pwmax",
            "12",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        (
            "hcatPCFGHints",
            ("1000", ctx.hcatHashFile),
            {"hintwords": ["alpha", "beta"], "pwmax": 12},
        )
    ]


def test_pcfghints_rank_and_repeat(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(
        [
            "pcfghints",
            ctx.hcatHashFile,
            "1000",
            "--hintwords",
            "alpha",
            "--hintrank",
            "flat",
            "--hintrepeat",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        (
            "hcatPCFGHints",
            ("1000", ctx.hcatHashFile),
            {"hintwords": ["alpha"], "hintrank": "flat", "hintrepeat": True},
        )
    ]


def test_pcfghints_without_hint_source_exits_1(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(["pcfghints", ctx.hcatHashFile, "1000", "--pwmax", "12"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfghints_empty_hintwords_counts_as_no_source(tmp_path):
    ctx = _native(tmp_path)
    args = _parse(["pcfghints", ctx.hcatHashFile, "1000", "--hintwords", " , "])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfghints_legacy_engine_exits_1(tmp_path):
    ctx = _spy_ctx(tmp_path, pcfg_engine=lambda: "legacy")
    args = _parse(["pcfghints", ctx.hcatHashFile, "1000", "--hintwords", "alpha"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfghints_hintfile_must_be_a_file(tmp_path):
    ctx = _native(tmp_path)
    missing = str(tmp_path / "nope.txt")
    args = _parse(["pcfghints", ctx.hcatHashFile, "1000", "--hintfile", missing])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfghints_hintfile_existing_is_forwarded(tmp_path):
    ctx = _native(tmp_path)
    hints = tmp_path / "hints.txt"
    hints.write_text("alpha\n")
    args = _parse(["pcfghints", ctx.hcatHashFile, "1000", "--hintfile", str(hints)])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        ("hcatPCFGHints", ("1000", ctx.hcatHashFile), {"hintfile": str(hints)})
    ]


def test_pcfghints_hintfile_expands_user(tmp_path, monkeypatch):
    ctx = _native(tmp_path)
    (tmp_path / "hints.txt").write_text("alpha\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    args = _parse(["pcfghints", ctx.hcatHashFile, "1000", "--hintfile", "~/hints.txt"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2] == {"hintfile": str(tmp_path / "hints.txt")}


def test_pcfghints_refused_exits_1(tmp_path):
    ctx = _native(tmp_path)
    ctx.hcatPCFGHints = lambda *a, **k: False
    (tmp_path / "hints.txt").write_text("alpha\n")
    args = _parse(
        [
            "pcfghints",
            ctx.hcatHashFile,
            "1000",
            "--hintwords",
            "alpha",
            "--hintfile",
            str(tmp_path / "hints.txt"),
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1


def test_pcfghints_rejects_unknown_hintrank():
    with pytest.raises(SystemExit):
        _parse(
            [
                "pcfghints",
                "h.txt",
                "1000",
                "--hintwords",
                "alpha",
                "--hintrank",
                "bogus",
            ]
        )


# --------------------------------------------------------------------------
# Loopback -- mirrors attacks.loopback_attack, NOT hcatRecycle
# --------------------------------------------------------------------------


def test_loopback_runs_quick_dictionary_against_an_empty_wordlist(tmp_path):
    """Menu option 11 builds an empty wordlist and re-runs rules against the
    already-cracked plaintexts via hcatQuickDictionary(loopback=True). It does
    not call hcatRecycle, whose count argument is an internal gate used only by
    extensive_crack."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "best64.rule").write_text(":\n")
    ctx = _spy_ctx(tmp_path)
    args = _parse(["loopback", ctx.hcatHashFile, "1000", "--rules", "best64.rule"])
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatQuickDictionary"
    assert k["loopback"] is True
    assert k["attack_name"] == "Loopback"
    empty = a[3]
    assert os.path.basename(empty) == "empty.txt"
    assert os.path.isfile(empty)
    assert os.path.getsize(empty) == 0


def test_loopback_runs_each_rule_token_as_its_own_pass(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "best64.rule").write_text(":\n")
    (rules / "d3ad0ne.rule").write_text(":\n")
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "loopback",
            ctx.hcatHashFile,
            "1000",
            "--rules",
            "best64.rule",
            "d3ad0ne.rule",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert len(ctx.calls) == 2


def test_loopback_shares_one_coverage_decision_across_passes(tmp_path):
    """attacks.loopback_attack primes the decision once so the skip prompt
    reflects the whole batch; the scripted path must pass the same object."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.rule").write_text(":\n")
    (rules / "b.rule").write_text(":\n")
    sentinel = {"primed": True}
    ctx = _spy_ctx(tmp_path, _prime_coverage_decision=lambda *a, **k: sentinel)
    args = _parse(["loopback", ctx.hcatHashFile, "1000", "--rules", "a.rule", "b.rule"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert [c[2]["coverage_decision"] for c in ctx.calls] == [sentinel, sentinel]


def test_loopback_unknown_rule_returns_1(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["loopback", ctx.hcatHashFile, "1000", "--rules", "ghost.rule"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


# --------------------------------------------------------------------------
# --exit-code-on-skip applies uniformly to the new commands
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["fingerprint"],
        ["prince"],
        ["smartmask"],
        ["corporate"],
        ["permute", "--wordlist", "WL"],
        ["ngram", "--corpus", "WL"],
    ],
)
def test_exit_code_on_skip_applies_to_new_commands(tmp_path, argv):
    """#340 consistency note 1: exit 3 when coverage judged the attack
    redundant and launched nothing."""
    wl = _wordlist(tmp_path, "wl.txt")
    argv = [a if a != "WL" else str(wl) for a in argv]
    ctx = _spy_ctx(tmp_path)
    ctx.reset_run_counters = lambda: None
    ctx.run_counters = lambda: (0, 3)  # nothing launched, three skipped
    args = _parse([argv[0], ctx.hcatHashFile, "1000"] + argv[1:])
    args.exit_code_on_skip = True
    assert ni.run_noninteractive(ctx, args) == ni.SKIPPED_BY_COVERAGE


def test_skip_exit_code_is_not_returned_without_the_flag(tmp_path):
    ctx = _spy_ctx(tmp_path)
    ctx.reset_run_counters = lambda: None
    ctx.run_counters = lambda: (0, 3)
    args = _parse(["prince", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0


def test_skip_exit_code_not_returned_when_something_launched(tmp_path):
    ctx = _spy_ctx(tmp_path)
    ctx.reset_run_counters = lambda: None
    ctx.run_counters = lambda: (1, 2)
    args = _parse(["prince", ctx.hcatHashFile, "1000"])
    args.exit_code_on_skip = True
    assert ni.run_noninteractive(ctx, args) == 0


# --------------------------------------------------------------------------
# End-to-end through main(), which is where `non_interactive` gets set
# --------------------------------------------------------------------------


def _run_main(monkeypatch, argv):
    import sys

    import hate_crack.main as hc_main

    monkeypatch.setattr(sys, "argv", ["hate_crack.py"] + argv)
    # main()'s pre-dispatch potfile-recovery step shells out to the real
    # hashcat binary, which is absent in CI.
    monkeypatch.setattr(hc_main, "_run_hashcat_show", lambda *a, **k: None)
    with pytest.raises(SystemExit) as excinfo:
        hc_main.main()
    return excinfo.value.code


def _ntlm_hashfile(tmp_path):
    hf = tmp_path / "hashes.txt"
    hf.write_text("aad3b435b51404eeaad3b435b51404ee\n")
    return hf


@pytest.mark.parametrize(
    "command,func",
    [
        ("fingerprint", "hcatFingerprint"),
        ("prince", "hcatPrince"),
        ("pcfg", "hcatPCFG"),
        ("pathwell", "hcatPathwellBruteForce"),
        ("smartmask", "hcatSmartMask"),
        ("corporate", "hcatCorporateMasks"),
    ],
)
def test_main_dispatches_new_commands_without_prompting(
    monkeypatch, tmp_path, command, func
):
    """Membership in ATTACK_COMMANDS is what sets main()'s `non_interactive`
    global, which in turn suppresses the coverage prompts these attacks reach
    via _prompt_coverage_filter. If a name were registered as a subparser but
    missing from the tuple, this would hang on input() instead."""
    import hate_crack.main as hc_main

    hf = _ntlm_hashfile(tmp_path)
    calls = []
    monkeypatch.setattr(hc_main, func, lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr(
        "builtins.input",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("prompted")),
    )
    # pcfg_engine() probes the installed hashcat for -a 4; pin the legacy
    # engine so this test does not depend on the machine it runs on.
    monkeypatch.setattr(hc_main, "pcfg_engine", lambda: "legacy")
    assert _run_main(monkeypatch, [command, str(hf), "1000"]) == 0
    assert len(calls) == 1


def test_main_bandrel_does_not_prompt_for_company(monkeypatch, tmp_path):
    import hate_crack.main as hc_main

    hf = _ntlm_hashfile(tmp_path)
    calls = []
    monkeypatch.setattr(hc_main, "hcatBandrel", lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr(
        "builtins.input",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("prompted")),
    )
    code = _run_main(monkeypatch, ["bandrel", str(hf), "1000", "--company", "Acme"])
    assert code == 0
    assert calls[0][1]["company_name"] == "Acme"


def test_main_reports_bad_input_as_exit_1(monkeypatch, tmp_path):
    hf = _ntlm_hashfile(tmp_path)
    code = _run_main(
        monkeypatch,
        ["permute", str(hf), "1000", "--wordlist", str(tmp_path / "missing.txt")],
    )
    assert code == 1


def test_main_unknown_subcommand_exits_2(monkeypatch, tmp_path):
    """#340 consistency note 2, end to end: argparse itself exits 2 for a
    subcommand this version does not have, so a caller running against an
    older hate_crack can tell "unsupported" from "ran and found nothing"."""
    hf = _ntlm_hashfile(tmp_path)
    assert _run_main(monkeypatch, ["prince", str(hf), "1000", "--bogus-flag"]) == 2


# --------------------------------------------------------------------------
# adhocmask increment bounds -- these mirror attacks._prompt_increment, which
# enforces "a positive whole number, or blank" and keeps blanks as "" so an
# omitted bound stays hashcat's own default.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["abc", "-2", "0", "3.5"])
def test_adhocmask_rejects_a_non_positive_integer_bound(tmp_path, bad):
    """A bad bound must be exit 1, not a ValueError traceback out of int()."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "adhocmask",
            ctx.hcatHashFile,
            "1000",
            "--mask",
            "?a?a",
            "--increment-min",
            bad,
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_adhocmask_increment_over_the_full_keyspace(tmp_path):
    """The interactive path allows "increment? yes" with both bounds blank.
    --increment reaches that state; deriving it from the bounds alone cannot."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        ["adhocmask", ctx.hcatHashFile, "1000", "--mask", "?a?a", "--increment"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    k = ctx.calls[0][2]
    assert k["increment"] is True
    assert k["increment_min"] == ""
    assert k["increment_max"] == ""


def test_adhocmask_bounds_imply_increment_without_the_flag(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "adhocmask",
            ctx.hcatHashFile,
            "1000",
            "--mask",
            "?a?a",
            "--increment-max",
            "6",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    k = ctx.calls[0][2]
    assert k["increment"] is True
    assert k["increment_min"] == ""
    assert k["increment_max"] == "6"


# --------------------------------------------------------------------------
# Review findings: divergences from the interactive path that ran silently
# --------------------------------------------------------------------------


def _combinator_ctx(tmp_path):
    ctx = _spy_ctx(tmp_path)
    for name in ("hcatCombinator3", "hcatCombinatorX"):

        def rec(n=name):
            def _fn(*a, **k):
                ctx.calls.append((n, a, k))

            return _fn

        setattr(ctx, name, rec())
    return ctx


def test_combinator_routes_three_wordlists_to_combinator3(tmp_path):
    """hcatCombination hard-slices to wordlists[:2] (main.py), so sending it
    three would silently drop the third. attacks.combinator_crack routes 3 to
    hcatCombinator3 and the scripted path must do the same."""
    ws = [str(_wordlist(tmp_path, f"w{i}.txt")) for i in range(3)]
    ctx = _combinator_ctx(tmp_path)
    args = _parse(["combinator", ctx.hcatHashFile, "1000", "--wordlist", *ws])
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatCombinator3"
    assert len(a[2]) == 3


def test_combinator_routes_four_wordlists_to_combinatorx(tmp_path):
    ws = [str(_wordlist(tmp_path, f"w{i}.txt")) for i in range(4)]
    ctx = _combinator_ctx(tmp_path)
    args = _parse(["combinator", ctx.hcatHashFile, "1000", "--wordlist", *ws])
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatCombinatorX"
    assert len(a[2]) == 4


def test_combinator_separator_forces_combinatorx(tmp_path):
    """attacks.combinator_crack sends any separator to hcatCombinatorX, since
    neither of the other two can insert one."""
    ws = [str(_wordlist(tmp_path, f"w{i}.txt")) for i in range(2)]
    ctx = _combinator_ctx(tmp_path)
    args = _parse(
        ["combinator", ctx.hcatHashFile, "1000", "--wordlist", *ws, "--separator", "-"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatCombinatorX"
    assert a[3] == "-"


def test_combinator_two_wordlists_still_uses_hcat_combination(tmp_path):
    ws = [str(_wordlist(tmp_path, f"w{i}.txt")) for i in range(2)]
    ctx = _combinator_ctx(tmp_path)
    args = _parse(["combinator", ctx.hcatHashFile, "1000", "--wordlist", *ws])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][0] == "hcatCombination"


@pytest.mark.parametrize("bad", ["80", "100", "1"])
def test_spoonman_rejects_an_underived_rule_coverage(tmp_path, bad):
    """rulegen only ever writes rules.top{50,75,95,99}.rule. Any other value
    makes the cache check miss on every run (so the expensive derivation
    repeats) and then falls back to the FULL rule set via
    capped_rules.get(N, rules_path) -- an operator who asked for a small rule
    set silently gets the largest one."""
    corpus = _wordlist(tmp_path, "corpus.txt")
    ctx = _spy_ctx(tmp_path)
    with pytest.raises(SystemExit):
        _parse(
            [
                "spoonman",
                ctx.hcatHashFile,
                "1000",
                "--corpus",
                str(corpus),
                "--rule-coverage",
                bad,
            ]
        )


@pytest.mark.parametrize("good", [50, 75, 95, 99])
def test_spoonman_accepts_every_derived_rule_coverage(tmp_path, good):
    corpus = _wordlist(tmp_path, "corpus.txt")
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        [
            "spoonman",
            ctx.hcatHashFile,
            "1000",
            "--corpus",
            str(corpus),
            "--rule-coverage",
            str(good),
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["coverage"] == good


def test_adhocmask_rejects_a_missing_hcmask_file(tmp_path):
    """attacks.adhoc_mask_crack refuses a mask file that does not exist. Passed
    through, hashcat treats the path as a LITERAL mask, enumerates one
    candidate and exits 0 -- so a typo reads to a scripted caller as an attack
    that ran and found nothing."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(
        ["adhocmask", ctx.hcatHashFile, "1000", "--mask", str(tmp_path / "typo.hcmask")]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_adhocmask_still_accepts_a_literal_mask_with_no_separator(tmp_path):
    """The path check must not catch an ordinary mask."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(["adhocmask", ctx.hcatHashFile, "1000", "--mask", "?u?l?l?d"])
    assert ni.run_noninteractive(ctx, args) == 0


@pytest.mark.parametrize("blank", [",", " , ", ",,,"])
def test_bandrel_rejects_a_company_that_yields_no_basewords(tmp_path, blank):
    """hcatBandrel builds its baseword list from the comma-split components,
    so "," passes a non-empty check while contributing nothing."""
    ctx = _spy_ctx(tmp_path)
    args = _parse(["bandrel", ctx.hcatHashFile, "1000", "--company", blank])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_pcfghints_from_pipal_merges_with_hintwords(tmp_path):
    ctx = _native(tmp_path)
    ctx.pipal = lambda: ["beta", "gamma"]
    args = _parse(
        [
            "pcfghints",
            ctx.hcatHashFile,
            "1000",
            "--hintwords",
            "alpha,beta",
            "--from-pipal",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls == [
        (
            "hcatPCFGHints",
            ("1000", ctx.hcatHashFile),
            {"hintwords": ["alpha", "beta", "gamma"]},
        )
    ]
    assert os.path.isfile(ctx.hcatHashFile + ".hints")


@pytest.mark.parametrize("pipal_result", [None, []])
def test_pcfghints_from_pipal_without_basewords_exits_1(tmp_path, pipal_result):
    ctx = _native(tmp_path)
    ctx.pipal = lambda: pipal_result
    args = _parse(["pcfghints", ctx.hcatHashFile, "1000", "--from-pipal"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


# --------------------------------------------------------------------------
# tokenmask (hashcat -a 13)
# --------------------------------------------------------------------------


def _tokenmask_ctx(tmp_path, monkeypatch, supported=True, result=True):
    from hate_crack import tokenmask

    ctx = _spy_ctx(tmp_path, hcatBin="hashcat", hcatPath=str(tmp_path / "hc"))
    ctx.hcatTokenMask = lambda *a, **k: (
        ctx.calls.append(("hcatTokenMask", a, k)) or result
    )
    monkeypatch.setattr(tokenmask, "supports_tokenmask", lambda b: supported)
    monkeypatch.setattr(tokenmask, "tokenset_search_dirs", lambda *a, **k: [])
    return ctx


def test_tokenmask_is_registered():
    assert "tokenmask" in ni.ATTACK_COMMANDS


def test_tokenmask_parses_dash_digit_options():
    args = _parse(["tokenmask", "h.txt", "0", "--mask", "?1?d", "-1", "cyrillic"])
    assert args.charset1 == "cyrillic"
    assert args.charset2 is None


def test_tokenmask_inline_charset(tmp_path, monkeypatch):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    args = _parse(
        ["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1?1?d", "-1", "?l?d"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatTokenMask"
    assert a == ("1000", ctx.hcatHashFile, "?1?1?d", {1: "?l?d"})
    assert k["increment"] is False


def test_tokenmask_file_charset(tmp_path, monkeypatch):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    f = tmp_path / "tok.tokenset"
    f.write_text("ab\ncd\n")
    args = _parse(
        ["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1?d", "-1", str(f)]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][1][3] == {1: str(f)}


def test_tokenmask_tokenset_name(tmp_path, monkeypatch):
    from hate_crack import tokenmask

    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    monkeypatch.setattr(
        tokenmask, "list_tokensets", lambda dirs: [("cyrillic", "/x/cyrillic.tokenset")]
    )
    args = _parse(
        ["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1?d", "-1", "cyrillic"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][1][3] == {1: "/x/cyrillic.tokenset"}


def test_tokenmask_missing_charset_for_used_slot(tmp_path, monkeypatch, capsys):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    args = _parse(["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1?2", "-1", "?l"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []
    assert "?2 is used by the mask but -2 was not given" in capsys.readouterr().out


def test_tokenmask_mask_without_slots(tmp_path, monkeypatch, capsys):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    args = _parse(["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?d?d"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []
    assert "uses no ?1-?8 slot" in capsys.readouterr().out


def test_tokenmask_rejects_a_mask_file(tmp_path, monkeypatch, capsys):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    mf = tmp_path / "m?1.hcmask"
    mf.write_text("?1?d\n")
    args = _parse(
        ["tokenmask", ctx.hcatHashFile, "1000", "--mask", str(mf), "-1", "?l"]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []
    assert "mask files are not supported" in capsys.readouterr().out


def test_tokenmask_unsupported_hashcat(tmp_path, monkeypatch, capsys):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch, supported=False)
    args = _parse(["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1", "-1", "?l"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []
    assert "no attack mode 13" in capsys.readouterr().out


def test_tokenmask_ascii_widens_a_file_slot(tmp_path, monkeypatch):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    f = tmp_path / "tok.tokenset"
    f.write_text("ab\n")
    args = _parse(
        [
            "tokenmask",
            ctx.hcatHashFile,
            "1000",
            "--mask",
            "?1?d",
            "-1",
            str(f),
            "--ascii",
            "1",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][1][3] == {1: "?l?u?2", 2: str(f)}


def test_tokenmask_ascii_needs_a_file_slot(tmp_path, monkeypatch):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    for extra in (["-1", "?l", "--ascii", "1"], ["-1", "?l", "--ascii", "2"]):
        args = _parse(["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1?d", *extra])
        assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_tokenmask_increment_bounds(tmp_path, monkeypatch):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    args = _parse(
        [
            "tokenmask",
            ctx.hcatHashFile,
            "1000",
            "--mask",
            "?1?1",
            "-1",
            "?l",
            "--increment-min",
            "1",
            "--increment-max",
            "2",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    k = ctx.calls[0][2]
    assert (k["increment"], k["increment_min"], k["increment_max"]) == (True, "1", "2")


def test_tokenmask_rejects_inverted_increment(tmp_path, monkeypatch):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    args = _parse(
        [
            "tokenmask",
            ctx.hcatHashFile,
            "1000",
            "--mask",
            "?1?1",
            "-1",
            "?l",
            "--increment-min",
            "3",
            "--increment-max",
            "2",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


def test_tokenmask_refusal_returns_1(tmp_path, monkeypatch):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch, result=False)
    args = _parse(["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1", "-1", "?l"])
    assert ni.run_noninteractive(ctx, args) == 1


def test_tokenmask_warns_when_name_matches_no_tokenset(tmp_path, monkeypatch, capsys):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    args = _parse(
        ["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1?d", "-1", "cyrilic"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    out = capsys.readouterr().out
    assert out.count("No tokenset named 'cyrilic' was found") == 1
    assert ctx.calls[0][1][3] == {1: "cyrilic"}


def test_tokenmask_no_warning_for_inline_charset(tmp_path, monkeypatch, capsys):
    ctx = _tokenmask_ctx(tmp_path, monkeypatch)
    args = _parse(
        ["tokenmask", ctx.hcatHashFile, "1000", "--mask", "?1?d", "-1", "?l?d"]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    assert "No tokenset named" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("command", "func"), [("prince", "hcatPrince"), ("princeling", "hcatPrinceLing")]
)
def test_prince_commands_exit_1_when_the_attack_is_refused(tmp_path, command, func):
    ctx = _spy_ctx(tmp_path)
    setattr(ctx, func, lambda *a, **k: False)
    args = _parse([command, ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 1


@pytest.mark.parametrize(
    ("command", "func"), [("prince", "hcatPrince"), ("princeling", "hcatPrinceLing")]
)
def test_prince_commands_exit_0_when_the_attack_ran(tmp_path, command, func):
    ctx = _spy_ctx(tmp_path)
    setattr(ctx, func, lambda *a, **k: True)
    args = _parse([command, ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0


def test_fingerprint_max_runtime_passes_through(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["fingerprint", ctx.hcatHashFile, "1000", "--max-runtime", "900"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["runtime_limit"] == 900


def test_fingerprint_max_runtime_defaults_to_none(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["fingerprint", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2]["runtime_limit"] is None


def test_fingerprint_rejects_negative_max_runtime(tmp_path):
    ctx = _spy_ctx(tmp_path)
    args = _parse(["fingerprint", ctx.hcatHashFile, "1000", "--max-runtime", "-1"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []


# --------------------------------------------------------------------------
# association (hashcat -a 9)
# --------------------------------------------------------------------------


def _association_ctx(
    tmp_path, monkeypatch, supported=True, result=True, hash_type="5600"
):
    from hate_crack import association

    ctx = _spy_ctx(tmp_path, hcatBin="hashcat")
    ctx.hcatHashType = hash_type
    ctx.hcatAssociation = lambda *a, **k: (
        ctx.calls.append(("hcatAssociation", a, k)) or result
    )
    monkeypatch.setattr(association, "supports_association", lambda b: supported)
    return ctx


def test_association_defaults(tmp_path, monkeypatch):
    ctx = _association_ctx(tmp_path, monkeypatch)
    args = _parse(["association", ctx.hcatHashFile, "5600"])
    assert ni.run_noninteractive(ctx, args) == 0
    name, _a, kwargs = ctx.calls[0]
    assert name == "hcatAssociation"
    assert kwargs == {"phases": ("words", "rules"), "rule_file": None, "rule_max": None}


def test_association_rule_name_resolves_in_rules_directory(tmp_path, monkeypatch):
    ctx = _association_ctx(tmp_path, monkeypatch)
    rule = os.path.join(ctx.rulesDirectory, "x.rule")
    with open(rule, "w") as fh:
        fh.write(":\n")
    args = _parse(
        [
            "association",
            ctx.hcatHashFile,
            "5600",
            "--rule",
            "x.rule",
            "--rule-max",
            "50",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    kwargs = ctx.calls[0][2]
    assert kwargs["rule_file"] == rule
    assert kwargs["rule_max"] == 50


def test_association_refuses_ntlm(tmp_path, monkeypatch, capsys):
    ctx = _association_ctx(tmp_path, monkeypatch, hash_type="1000")
    args = _parse(["association", ctx.hcatHashFile, "1000"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []
    assert "unsalted" in capsys.readouterr().out


def test_association_refuses_unsupported_hashcat(tmp_path, monkeypatch, capsys):
    ctx = _association_ctx(tmp_path, monkeypatch, supported=False)
    args = _parse(["association", ctx.hcatHashFile, "5600"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert "2026-09-12" in capsys.readouterr().out


def test_association_rejects_rule_without_rules_phase(tmp_path, monkeypatch, capsys):
    ctx = _association_ctx(tmp_path, monkeypatch)
    args = _parse(
        [
            "association",
            ctx.hcatHashFile,
            "5600",
            "--phases",
            "words",
            "--rule-max",
            "5",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []
    assert "rules phase" in capsys.readouterr().out


def test_association_missing_rule_file(tmp_path, monkeypatch, capsys):
    ctx = _association_ctx(tmp_path, monkeypatch)
    args = _parse(["association", ctx.hcatHashFile, "5600", "--rule", "nope.rule"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert "nope.rule" in capsys.readouterr().out


def test_association_refusal_returns_1(tmp_path, monkeypatch):
    ctx = _association_ctx(tmp_path, monkeypatch, result=False)
    args = _parse(["association", ctx.hcatHashFile, "5600"])
    assert ni.run_noninteractive(ctx, args) == 1


# --------------------------------------------------------------------------
# --rule on hybrid / corporate (rules outside -a 0)
# --------------------------------------------------------------------------


def _mask_rule_ctx(tmp_path, monkeypatch, supported=True):
    from hate_crack import mask_rules

    ctx = _spy_ctx(tmp_path, hcatBin="hashcat")
    monkeypatch.setattr(mask_rules, "supports_mask_rules", lambda b: supported)
    rule = os.path.join(ctx.rulesDirectory, "x.rule")
    with open(rule, "w") as fh:
        fh.write("c\n")
    return ctx, rule


def test_hybrid_rule(tmp_path, monkeypatch):
    ctx, rule = _mask_rule_ctx(tmp_path, monkeypatch)
    args = _parse(["hybrid", ctx.hcatHashFile, "1000", "--rule", "x.rule"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0] == (
        "hcatHybrid",
        ("1000", ctx.hcatHashFile),
        {"wordlists": None, "rule_file": rule},
    )


def test_corporate_rule(tmp_path, monkeypatch):
    ctx, rule = _mask_rule_ctx(tmp_path, monkeypatch)
    args = _parse(["corporate", ctx.hcatHashFile, "1000", "--rule", "x.rule"])
    assert ni.run_noninteractive(ctx, args) == 0
    assert ctx.calls[0][2] == {"rule_file": rule}


@pytest.mark.parametrize("command", ["hybrid", "corporate"])
def test_rule_refused_without_support(tmp_path, monkeypatch, capsys, command):
    ctx, _ = _mask_rule_ctx(tmp_path, monkeypatch, supported=False)
    args = _parse([command, ctx.hcatHashFile, "1000", "--rule", "x.rule"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert ctx.calls == []
    assert "2026-09-20" in capsys.readouterr().out


@pytest.mark.parametrize("command", ["hybrid", "corporate"])
def test_missing_rule_refused(tmp_path, monkeypatch, capsys, command):
    ctx, _ = _mask_rule_ctx(tmp_path, monkeypatch)
    args = _parse([command, ctx.hcatHashFile, "1000", "--rule", "nope.rule"])
    assert ni.run_noninteractive(ctx, args) == 1
    assert "nope.rule" in capsys.readouterr().out


# --------------------------------------------------------------------------
# table (hashcat -a 5)
# --------------------------------------------------------------------------


def _table_ctx(tmp_path, monkeypatch, supported=True, result=True):
    from hate_crack import table_attack

    ctx = _spy_ctx(tmp_path, hcatBin="hashcat", hcatPath="", hcatHashType="0")
    ctx.hcatTable = lambda *a, **k: ctx.calls.append(("hcatTable", a, k)) or result
    monkeypatch.setattr(table_attack, "supports_table", lambda b: supported)
    monkeypatch.setattr(
        table_attack,
        "list_tables",
        lambda dirs: [("toggle", "/t/toggle.table"), ("layouts/ru", "/t/ru.table")],
    )
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n")
    return ctx, str(wl)


def test_table_names_and_settings(tmp_path, monkeypatch):
    ctx, wl = _table_ctx(tmp_path, monkeypatch)
    args = _parse(
        [
            "table",
            ctx.hcatHashFile,
            "0",
            "--wordlist",
            wl,
            "--table",
            "toggle",
            "--table",
            "layouts/ru",
            "--cap",
            "8",
            "--no-identity",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    name, a, k = ctx.calls[0]
    assert name == "hcatTable"
    assert a == (
        "0",
        ctx.hcatHashFile,
        os.path.abspath(wl),
        ["/t/toggle.table", "/t/ru.table"],
    )
    assert k == {
        "cap": 8,
        "single": False,
        "identity": False,
        "template": False,
        "maxperm": None,
    }


def test_table_template_and_maxperm(tmp_path, monkeypatch):
    ctx, wl = _table_ctx(tmp_path, monkeypatch)
    args = _parse(
        [
            "table",
            ctx.hcatHashFile,
            "0",
            "--wordlist",
            wl,
            "--table",
            "toggle",
            "--template",
            "--maxperm",
            "0",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 0
    name, _a, k = ctx.calls[0]
    assert name == "hcatTable"
    assert k["template"] is True
    assert k["maxperm"] == 0


def test_table_requires_a_table(tmp_path, monkeypatch):
    ctx, wl = _table_ctx(tmp_path, monkeypatch)
    with pytest.raises(SystemExit):
        _parse(["table", ctx.hcatHashFile, "0", "--wordlist", wl])


def test_table_unknown_name(tmp_path, monkeypatch, capsys):
    ctx, wl = _table_ctx(tmp_path, monkeypatch)
    args = _parse(
        ["table", ctx.hcatHashFile, "0", "--wordlist", wl, "--table", "klingon"]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert "klingon" in capsys.readouterr().out


def test_table_single_with_no_identity_is_refused(tmp_path, monkeypatch, capsys):
    ctx, wl = _table_ctx(tmp_path, monkeypatch)
    args = _parse(
        [
            "table",
            ctx.hcatHashFile,
            "0",
            "--wordlist",
            wl,
            "--table",
            "toggle",
            "--single",
            "--no-identity",
        ]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert "single" in capsys.readouterr().out


def test_table_unsupported_hashcat(tmp_path, monkeypatch, capsys):
    ctx, wl = _table_ctx(tmp_path, monkeypatch, supported=False)
    args = _parse(
        ["table", ctx.hcatHashFile, "0", "--wordlist", wl, "--table", "toggle"]
    )
    assert ni.run_noninteractive(ctx, args) == 1
    assert "mode 5" in capsys.readouterr().out


def test_table_missing_wordlist(tmp_path, monkeypatch):
    ctx, _ = _table_ctx(tmp_path, monkeypatch)
    args = _parse(
        ["table", ctx.hcatHashFile, "0", "--wordlist", "nope.txt", "--table", "toggle"]
    )
    assert ni.run_noninteractive(ctx, args) == 1


def test_table_refusal_returns_1(tmp_path, monkeypatch):
    ctx, wl = _table_ctx(tmp_path, monkeypatch, result=False)
    args = _parse(
        ["table", ctx.hcatHashFile, "0", "--wordlist", wl, "--table", "toggle"]
    )
    assert ni.run_noninteractive(ctx, args) == 1
