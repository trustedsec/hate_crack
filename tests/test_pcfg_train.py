"""Tests for hate_crack.pcfg_train: training-set building and helpers."""

import os
import time
from collections import Counter

from hate_crack import pcfg_train

NT_A = "a" * 32
NT_B = "b" * 32
NT_C = "c" * 32


def _write(path, data: bytes):
    path.write_bytes(data)
    return str(path)


def test_paths_sit_beside_the_hash_file():
    paths = pcfg_train.TrainPaths.for_hashfile("/x/hashes.txt")
    assert paths.grammar == "/x/hashes.txt.pcfg"
    assert paths.training == "/x/hashes.txt.pcfg.train"
    assert paths.log == "/x/hashes.txt.pcfg.log"


def test_pwdump_weights_by_account(tmp_path):
    orig = _write(
        tmp_path / "dump.txt",
        (
            f"u1:1001:aad3:{NT_A}:::\n"
            f"u2:1002:aad3:{NT_A}:::\n"
            f"u3:1003:aad3:{NT_A.upper()}:::\n"
            f"u4:1004:aad3:{NT_B}:::\n"
        ).encode(),
    )
    out = _write(
        tmp_path / "dump.txt.nt.out", f"{NT_A}:alpha1\n{NT_B}:beta2\n".encode()
    )
    train = tmp_path / "t.train"
    stats = pcfg_train.build_training_set(out, orig, str(train), field=4)
    assert train.read_bytes() == b"3 alpha1\n1 beta2\n"
    assert stats == pcfg_train.TrainingSet(cracked=2, accounts=4, malformed=0)


def test_user_hash_uses_field_two(tmp_path):
    orig = _write(tmp_path / "u.txt", f"u1:{NT_A}\nu2:{NT_A}\n".encode())
    out = _write(tmp_path / "u.txt.nt.out", f"{NT_A}:alpha1\n".encode())
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, orig, str(train), field=2)
    assert train.read_bytes() == b"2 alpha1\n"


def test_plain_list_counts_duplicate_lines(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n{NT_A}\n{NT_B}\n".encode())
    out = _write(tmp_path / "h.txt.out", f"{NT_A}:alpha1\n{NT_B}:beta2\n".encode())
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"2 alpha1\n1 beta2\n"


def test_salted_hashes_weigh_one_each(tmp_path):
    hashes = _write(
        tmp_path / "h.txt", b"user1::DOM:1122:aa:bb\nuser2::DOM:3344:cc:dd\n"
    )
    out = _write(
        tmp_path / "h.txt.out",
        b"user1::DOM:1122:aa:bb:alpha1\nuser2::DOM:3344:cc:dd:alpha1\n",
    )
    train = tmp_path / "t.train"
    stats = pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"1 alpha1\n1 alpha1\n"
    assert stats.cracked == 2


def test_unmatched_key_still_weighs_one(tmp_path):
    hashes = _write(tmp_path / "h.txt", b"something-else\n")
    out = _write(tmp_path / "h.txt.out", f"{NT_C}:gamma3\n".encode())
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"1 gamma3\n"


def test_malformed_lines_are_skipped_and_counted(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n".encode())
    out = _write(
        tmp_path / "h.txt.out", f"no-colon-here\n{NT_B}:\n\n{NT_A}:alpha1\n".encode()
    )
    train = tmp_path / "t.train"
    stats = pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"1 alpha1\n"
    assert stats.malformed == 2


def test_plaintext_bytes_pass_through_unchanged(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n{NT_B}\n{NT_C}\n".encode())
    raw = b"caf\xc3\xa9" + b"9"
    out = _write(
        tmp_path / "h.txt.out",
        f"{NT_A}:$HEX[616c7068613a31]\n".encode()
        + NT_B.encode()
        + b":"
        + raw
        + b"\n"
        + f"{NT_C}:two words\n".encode(),
    )
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == (
        b"1 $HEX[616c7068613a31]\n" + b"1 " + raw + b"\n" + b"1 two words\n"
    )


def test_training_file_is_private(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n".encode())
    out = _write(tmp_path / "h.txt.out", f"{NT_A}:alpha1\n".encode())
    train = tmp_path / "t.train"
    train.write_text("old")
    os.chmod(train, 0o644)
    pcfg_train.build_training_set(out, hashes, str(train))
    assert (os.stat(train).st_mode & 0o777) == 0o600


def test_count_cracked_counts_unique_wellformed_keys(tmp_path):
    out = _write(
        tmp_path / "h.out",
        f"{NT_A}:alpha1\n{NT_A}:alpha1\n{NT_B}:beta2\nbroken\n".encode(),
    )
    assert pcfg_train.count_cracked(out) == 2
    assert pcfg_train.count_cracked(str(tmp_path / "missing.out")) == 0


def test_is_stale(tmp_path):
    out = tmp_path / "h.out"
    out.write_text("x")
    grammar = tmp_path / "h.pcfg"
    assert pcfg_train.is_stale(str(out), str(grammar)) is True
    grammar.mkdir()
    old = time.time() - 100
    os.utime(out, (old, old))
    assert pcfg_train.is_stale(str(out), str(grammar)) is False
    os.utime(out, None)
    os.utime(grammar, (old, old))
    assert pcfg_train.is_stale(str(out), str(grammar)) is True


def test_resolve_setting_accepts_in_range():
    assert pcfg_train.resolve_setting("pcfgTrainWeight", 80, 70, 1, 99) == (80, None)
    assert pcfg_train.resolve_setting("pcfgTrainMinCracked", 0, 100, 0) == (0, None)


def test_resolve_setting_falls_back_with_a_warning():
    for bad in (0, 100, -1, "70", True):
        value, warning = pcfg_train.resolve_setting("pcfgTrainWeight", bad, 70, 1, 99)
        assert value == 70
        assert "pcfgTrainWeight" in warning and "1-99" in warning
    value, warning = pcfg_train.resolve_setting(
        "pcfgTrainExtensiveRuntime", -5, 3600, 0
    )
    assert value == 3600
    assert "0 or greater" in warning


def test_hash_counts_ignores_lines_not_in_the_cracked_set(tmp_path):
    path = _write(tmp_path / "h.txt", b"x\nx\ny\n")
    assert pcfg_train._hash_counts(path, None, {b"x"}) == Counter({b"x": 2})
