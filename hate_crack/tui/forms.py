"""Form model for the TUI, derived from ``noninteractive.ATTACK_SPECS``.

Each spec's ``add_arguments`` callback is replayed onto a scratch parser and
the resulting actions are described as :class:`Field` rows, so a new attack
row shows up in the TUI with no TUI edit. :func:`build_argv` turns form values
back into argv, always in the ``--flag=value`` form so values that start with a
dash or contain spaces survive. This module must not import textual.
"""

import argparse
from dataclasses import dataclass
from typing import Literal, NoReturn

from hate_crack.noninteractive import AttackSpec


class FormError(ValueError):
    """Form values cannot be expressed as argv, or argv failed to parse."""


class UnsupportedField(Exception):
    """An argparse action the form model has no mapping for."""


@dataclass(frozen=True)
class Field:
    dest: str
    flag: str
    kind: Literal["text", "int", "switch", "choice", "multi"]
    required: bool
    default: object
    help: str
    choices: tuple[str, ...] = ()
    append: bool = False


class _RaisingParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise FormError(message)


def _scratch_parser(spec: AttackSpec) -> argparse.ArgumentParser:
    parser = _RaisingParser(prog=spec.name, add_help=False)
    if spec.add_arguments is not None:
        spec.add_arguments(parser)
    return parser


def _flag_of(spec: AttackSpec, action: argparse.Action) -> str:
    # Prefer the first long option; tokenmask's -1..-8 have only a short form.
    longs = [o for o in action.option_strings if o.startswith("--")]
    flags = longs or list(action.option_strings)
    if not flags:
        raise UnsupportedField(spec.name, action.dest)
    return flags[0]


def fields_for(spec: AttackSpec) -> list[Field]:
    fields: list[Field] = []
    for action in _scratch_parser(spec)._actions:
        if isinstance(action, argparse._HelpAction):
            continue
        flag = _flag_of(spec, action)
        common = dict(
            dest=action.dest,
            flag=flag,
            required=bool(action.required),
            default=action.default,
            help=action.help or "",
        )
        if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
            fields.append(Field(kind="switch", **common))
        elif isinstance(action, (argparse._StoreAction, argparse._AppendAction)):
            is_append = isinstance(action, argparse._AppendAction)
            is_multi = is_append or action.nargs in ("+", "*")
            if action.choices is not None and is_multi:
                raise UnsupportedField(spec.name, action.dest)
            if action.choices is not None:
                fields.append(
                    Field(
                        kind="choice",
                        choices=tuple(str(c) for c in action.choices),
                        **common,
                    )
                )
            elif is_multi:
                fields.append(Field(kind="multi", append=is_append, **common))
            elif action.type is int:
                fields.append(Field(kind="int", **common))
            else:
                fields.append(Field(kind="text", **common))
        else:
            raise UnsupportedField(spec.name, action.dest)
    return fields


def _empty(value: object) -> bool:
    return value is None or value == "" or value == []


def build_argv(spec: AttackSpec, values: dict[str, object]) -> list[str]:
    argv: list[str] = []
    for field in fields_for(spec):
        if field.dest not in values:
            continue
        value = values[field.dest]
        if field.kind == "switch":
            if value != field.default:
                argv.append(field.flag)
        elif field.kind == "multi":
            if _empty(value):
                continue
            items = [
                str(i) for i in (value if isinstance(value, (list, tuple)) else [value])
            ]
            if field.append:
                argv.extend(f"{field.flag}={i}" for i in items)
            else:
                bad = [i for i in items if i.startswith("-")]
                if bad:
                    raise FormError(
                        f"{field.flag} cannot take a value that starts with '-': {bad[0]}"
                    )
                argv.extend([field.flag, *items])
        elif not _empty(value):
            argv.append(f"{field.flag}={value}")
    return argv


def validate(spec: AttackSpec, argv: list[str]) -> str | None:
    try:
        _scratch_parser(spec).parse_args(argv)
    except FormError as exc:
        return str(exc)
    return None
