"""hate_crack.association: helpers for hashcat's account-aware -a 9."""

import re

import pytest

from hate_crack import association, hashcat_paths

HELP_WITH = (
    "  Association      | $1$   | hashcat -a 9 -m 500 example500.hash "
    "1word.dict -r rules/best66.rule\n"
    "  Association      | $1$   | hashcat -a 9 -m 500 user500.hash "
    "-r rules/best66.rule\n"
)
HELP_WITHOUT = HELP_WITH.splitlines()[0] + "\n"


def _help(text):
    return lambda _bin, pattern: bool(re.search(pattern, text, re.MULTILINE))


def test_supports_association_true(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", _help(HELP_WITH))
    assert association.supports_association("hashcat") is True


def test_supports_association_false_on_wordlist_only_build(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "help_mentions", _help(HELP_WITHOUT))
    assert association.supports_association("hashcat") is False


@pytest.mark.parametrize(
    ("mode", "line", "user"),
    [
        ("5600", "alice::CORP:1122334455667788:00112233:0101000000", "alice"),
        ("5500", "bob::CORP:aabb:ccdd:1122", "bob"),
        (
            "13100",
            "$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db.corp.local:1433*$ab$cd",
            "svc_sql",
        ),
        ("38500", "$krb5tgs$3$*user$realm$test/spn*$bf12$dd84", "user"),
        ("19700", "$krb5tgs$18$srv_http$synacktiv.local$849e$9486", "srv_http"),
        ("39100", "$krb5tgs$1$user$realm$0a47$71dc", "user"),
        ("18200", "$krb5asrep$23$jsmith@corp.local:3e15$0074", "jsmith"),
        ("35400", "$krb5asrep$23$jsmith:3e15$0074", "jsmith"),
        ("32100", "$krb5asrep$17$user$EXAMPLE.COM$a419$c094", "user"),
        ("38600", "$krb5asrep$3$user$realm$a2af$73fa", "user"),
        ("7500", "$krb5pa$23$user$realm$salt$5cbb", "user"),
        ("19800", "$krb5pa$17$hashcat$HASHCATDOMAIN.COM$a177", "hashcat"),
        ("39400", "$krb5pa$23$user$realm$b351$36a5", "user"),
    ],
)
def test_extract_username(mode, line, user):
    assert association.extract_username(mode, line) == user


@pytest.mark.parametrize(
    ("mode", "line"),
    [
        # NetNTLMv1 captures can carry no user at all.
        ("5500", "::5V4T:ada0:0556"),
        # The user-less TGS-REP form: the first field is the checksum, and
        # taking it as a username would feed hex junk to every phase.
        ("13100", "$krb5tgs$23$b548e10f5694ae018d7ad63c257af7dc$35e8"),
        ("18200", "$krb5asrep$23$3e156ada591263b8aab0965f5aebd837$0074"),
        ("7500", "$krb5pa$23$$realm$salt$5cbb"),
        # A mode with no extractor.
        ("1000", "alice:8846f7eaee8fb117ad06bdd830b7586c"),
    ],
)
def test_extract_username_none(mode, line):
    assert association.extract_username(mode, line) is None


def test_association_kind():
    assert association.association_kind("5600") == "extract"
    assert association.association_kind("13100") == "extract"
    assert association.association_kind("22000") == "native"
    assert association.association_kind("1000") is None
    assert association.association_kind("0") is None


def test_refusal_reason_explains_ntlm():
    msg = association.refusal_reason("1000")
    assert "unsalted" in msg
    assert "5600" in msg


def test_refusal_reason_generic_names_the_mode():
    msg = association.refusal_reason("1800")
    assert "1800" in msg
    assert "13100" in msg


def test_write_account_file_prefixes_and_skips(tmp_path):
    src = tmp_path / "h.txt"
    src.write_text(
        "alice::CORP:11:22:33\n\n# comment\n::NOUSER:11:22:33\r\nbob::CORP:44:55:66\n"
    )
    dst = tmp_path / "h.txt.assoc"
    assert association.write_account_file("5600", str(src), str(dst)) == (2, 1)
    assert dst.read_text() == "alice:alice::CORP:11:22:33\nbob:bob::CORP:44:55:66\n"


def test_write_account_file_keeps_non_utf8_bytes(tmp_path):
    src = tmp_path / "h.txt"
    src.write_bytes(b"j\xe9r\xf4me::CORP:11:22:33\n")
    dst = tmp_path / "out"
    association.write_account_file("5600", str(src), str(dst))
    assert dst.read_bytes() == b"j\xe9r\xf4me:j\xe9r\xf4me::CORP:11:22:33\n"


def test_build_settings_default():
    assert association.build_settings(association.DEFAULT_PHASES) == [
        "phases=words,rules"
    ]


def test_build_settings_orders_cheapest_first_and_dedupes():
    assert association.build_settings(["rules", "words", "rules"]) == [
        "phases=words,rules"
    ]


def test_build_settings_rule_options():
    assert association.build_settings(["words", "rules"], "/r/x.rule", 300) == [
        "phases=words,rules",
        "rules.rulefile=/r/x.rule",
        "rules.rulemax=300",
    ]


@pytest.mark.parametrize(
    ("phases", "rule_file", "rule_max", "needle"),
    [
        (["bogus"], None, None, "bogus"),
        ([], None, None, "at least one"),
        (["words"], "/r/x.rule", None, "rules phase"),
        (["words"], None, 10, "rules phase"),
        (["rules"], None, 0, "greater than 0"),
    ],
)
def test_build_settings_rejects(phases, rule_file, rule_max, needle):
    with pytest.raises(ValueError, match=needle):
        association.build_settings(phases, rule_file, rule_max)
