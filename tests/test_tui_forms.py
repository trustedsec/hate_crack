import argparse
import pathlib

import pytest

from hate_crack import noninteractive
from hate_crack.noninteractive import ATTACK_SPECS
from hate_crack.tui import forms

SPECS = {s.name: s for s in ATTACK_SPECS}


def _parser(spec):
    p = argparse.ArgumentParser(prog=spec.name)
    if spec.add_arguments is not None:
        spec.add_arguments(p)
    return p


@pytest.mark.parametrize("name", sorted(SPECS))
def test_every_attack_spec_renders(name):
    forms.fields_for(SPECS[name])


def test_none_add_arguments_gives_no_fields():
    assert forms.fields_for(SPECS["prince"]) == []


def test_quick_fields():
    by_flag = {f.flag: f for f in forms.fields_for(SPECS["quick"])}
    assert by_flag["--wordlist"].kind == "text"
    assert by_flag["--wordlist"].required
    assert by_flag["--rules"].kind == "multi"
    assert by_flag["--rules"].dest == "rule_files"


@pytest.mark.parametrize(
    "name,values,cli",
    [
        (
            "quick",
            {"wordlist": "w.txt", "rule_files": ["a.rule+b.rule"]},
            ["--wordlist", "w.txt", "--rules", "a.rule+b.rule"],
        ),
        ("brute", {"min_len": 1, "max_len": 7}, ["--min", "1", "--max", "7"]),
        ("combinator", {"wordlists": ["a", "b", "c"]}, ["--wordlist", "a", "b", "c"]),
    ],
)
def test_round_trip_matches_cli(name, values, cli):
    spec = SPECS[name]
    argv = forms.build_argv(spec, values)
    assert forms.validate(spec, argv) is None
    assert _parser(spec).parse_args(argv) == _parser(spec).parse_args(cli)


def test_dash_and_space_values_survive():
    spec = SPECS["quick"]
    argv = forms.build_argv(spec, {"wordlist": "-weird list.txt"})
    assert "--wordlist=-weird list.txt" in argv
    assert _parser(spec).parse_args(argv).wordlist == "-weird list.txt"


def test_short_only_flags_round_trip():
    spec = SPECS["tokenmask"]
    argv = forms.build_argv(spec, {"mask": "?1?1", "charset1": "-ab c"})
    assert "-1=-ab c" in argv
    assert forms.validate(spec, argv) is None
    assert _parser(spec).parse_args(argv).charset1 == "-ab c"


def test_dash_led_nargs_item_is_refused():
    with pytest.raises(forms.FormError):
        forms.build_argv(SPECS["quick"], {"wordlist": "w", "rule_files": ["-x"]})


def test_missing_required_is_reported_not_exited():
    msg = forms.validate(SPECS["quick"], [])
    assert isinstance(msg, str)
    assert "--wordlist" in msg


def test_switch_emitted_only_when_not_default():
    spec = next(
        s for s in ATTACK_SPECS if any(f.kind == "switch" for f in forms.fields_for(s))
    )
    f = next(f for f in forms.fields_for(spec) if f.kind == "switch")
    assert forms.build_argv(spec, {f.dest: f.default}) == []
    assert forms.build_argv(spec, {f.dest: not f.default}) == [f.flag]


def test_unsupported_action_raises():
    def add(p):
        p.add_argument("--n", action="count")

    spec = noninteractive.AttackSpec("x", "x", add, lambda c, a: 0)
    with pytest.raises(forms.UnsupportedField):
        forms.fields_for(spec)


@pytest.mark.parametrize("kw", [{"action": "append"}, {"nargs": "+"}])
def test_multi_choice_is_unsupported(kw):
    def add(p):
        p.add_argument("--m", choices=["a", "b"], **kw)

    spec = noninteractive.AttackSpec("x", "x", add, lambda c, a: 0)
    with pytest.raises(forms.UnsupportedField):
        forms.fields_for(spec)


def test_forms_has_no_textual_import():
    src = pathlib.Path(forms.__file__).read_text()
    assert "textual" not in src.replace("must not import textual", "")
