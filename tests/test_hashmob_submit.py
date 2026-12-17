import hashlib

from hate_crack.hashmob_submit import (
    Found,
    infer_mode_from_filename,
    is_verifiable_mode,
    parse_show_line,
    prepare_founds,
    submitted_key,
    wire_line,
)


def _md5(plain: bytes) -> str:
    return hashlib.md5(plain).hexdigest()  # nosec B324


def test_parse_show_line_unsalted():
    h = _md5(b"hc-fixture-1")
    assert parse_show_line(f"{h}:{b'hc-fixture-1'.hex()}") == Found(h, b"hc-fixture-1")


def test_parse_show_line_plain_with_colon():
    h = _md5(b"hc:fix:ture")
    assert parse_show_line(f"{h}:{b'hc:fix:ture'.hex()}") == Found(h, b"hc:fix:ture")


def test_parse_show_line_salted():
    assert parse_show_line("abcd:somesalt:" + b"x".hex()) == Found(
        "abcd:somesalt", b"x"
    )


def test_parse_show_line_rejects_noise():
    for line in (
        "",
        "no colon",
        "Hash parsing error: bad",
        "* Token length exception",
        "abcd:zz",
    ):
        assert parse_show_line(line) is None


def test_parse_show_line_empty_plain():
    assert parse_show_line("abcd:") == Found("abcd", b"")


def test_infer_mode_from_filename():
    assert infer_mode_from_filename("combined_left_all_1000.txt") == 1000
    assert infer_mode_from_filename("/x/combined_left_premium_0.txt") == 0
    assert infer_mode_from_filename("combined_left_official_22000.txt") == 22000
    assert infer_mode_from_filename("hashes.txt") is None
    assert infer_mode_from_filename("combined_left_bogus_1000.txt") is None


def test_is_verifiable_mode():
    for mode in (0, 100, 900, 1000, 1400, 1700):
        assert is_verifiable_mode(mode)
    for mode in (10, 3200, 22000):
        assert not is_verifiable_mode(mode)


def test_prepare_verified():
    f = Found(_md5(b"hc-fixture-1"), b"hc-fixture-1")
    result = prepare_founds(0, [f], set())
    assert result.verified == [f]
    assert not result.unverified and not result.invalid


def test_prepare_rejects_wrong_plaintext():
    f = Found(_md5(b"hc-fixture-1"), b"hc-fixture-2")
    result = prepare_founds(0, [f], set())
    assert not result.verified
    assert len(result.invalid) == 1
    assert result.invalid[0][0] == f
    assert "does not match" in result.invalid[0][1]


def test_prepare_salted_mode_is_unverified():
    f = Found("abcd:salt", b"hc-fixture-1")
    result = prepare_founds(10, [f], set())
    assert result.unverified == [f]
    assert not result.verified and not result.invalid


def test_prepare_skips_empty_plaintext():
    f = Found(_md5(b""), b"")
    result = prepare_founds(0, [f], set())
    assert result.invalid == [(f, "empty plaintext")]


def test_prepare_skips_cached():
    f = Found(_md5(b"hc-fixture-1"), b"hc-fixture-1")
    result = prepare_founds(0, [f], {submitted_key(f, 0)})
    assert result.already_submitted == 1
    assert not result.verified and not result.unverified and not result.invalid


def test_prepare_dedupes_within_input():
    f = Found(_md5(b"hc-fixture-1"), b"hc-fixture-1")
    result = prepare_founds(0, [f, f], set())
    assert result.verified == [f]


def test_wire_line():
    assert wire_line(Found("hash", b"hc-fixture-1")) == "hash:hc-fixture-1"
    assert wire_line(Found("hash", b"\xff\x00")) == "hash:$HEX[ff00]"
    assert wire_line(Found("hash:salt", b"hc-fixture-1")) == "hash:salt:hc-fixture-1"
