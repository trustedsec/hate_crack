"""HashviewAPI.COMMON_HASH_TYPES: the per-type sweep's list (item 16)."""

from hate_crack.api import HashviewAPI

NEW_KERBEROS_MODES = (35300, 35400, 38500, 38600, 39000, 39100, 39200, 39300, 39400)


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
