"""HashviewAPI.COMMON_HASH_TYPES: the per-type sweep's list."""

import re
from pathlib import Path

from hate_crack.api import HashviewAPI

NEW_KERBEROS_MODES = (
    35300,
    35400,
    38500,
    38600,
    39000,
    39100,
    39200,
    39300,
    39400,
    19800,
    19900,
    32100,
    32200,
)


def test_new_kerberos_modes_are_swept():
    for mode in NEW_KERBEROS_MODES:
        assert mode in HashviewAPI.COMMON_HASH_TYPES, mode


def test_no_duplicates():
    types = HashviewAPI.COMMON_HASH_TYPES
    assert len(types) == len(set(types))


def test_new_modes_come_last():
    """The sweep gives up on the remaining types after too many timeouts, so
    the rare modes go after every established one."""
    types = list(HashviewAPI.COMMON_HASH_TYPES)
    first_new = min(types.index(mode) for mode in NEW_KERBEROS_MODES)
    assert first_new > types.index(22000)
    assert types[first_new:] == list(NEW_KERBEROS_MODES)


def test_every_readme_kerberos_mode_is_swept():
    """The README table and the tuple must not drift apart."""
    readme = Path(__file__).resolve().parent.parent / "README.md"
    text = readme.read_text(encoding="utf-8")
    section = text.split("### Kerberos hash modes", 1)[1].split("\n### ", 1)[0]
    modes = set()
    for line in section.splitlines():
        if line.startswith("|"):
            first = line.split("|")[1]
            modes.update(int(n) for n in re.findall(r"\b\d{4,5}\b", first))
    assert {13100, 7500, 19800, 39400} <= modes
    missing = modes - set(HashviewAPI.COMMON_HASH_TYPES)
    assert not missing, sorted(missing)
