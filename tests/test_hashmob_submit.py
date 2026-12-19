import hashlib
from unittest.mock import MagicMock, patch

import pytest
import requests

from hate_crack import api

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


def test_parse_show_line_unwraps_hashcat_hex():
    h = _md5(b"hc:fix")
    wrapped = b"$HEX[68633a666978]"
    assert parse_show_line(f"{h}:{wrapped.hex()}") == Found(h, b"hc:fix")


def test_parse_show_line_unwraps_only_one_level():
    h = _md5(b"x")
    wrapped = b"$HEX[" + b"$HEX[6869]".hex().encode() + b"]"
    assert parse_show_line(f"{h}:{wrapped.hex()}") == Found(h, b"$HEX[6869]")


@pytest.mark.parametrize("raw", [b"$HEX[686]", b"$HEX[zz]", b"x$HEX[6869]"])
def test_parse_show_line_leaves_invalid_hex_wrapper(raw):
    h = _md5(b"x")
    assert parse_show_line(f"{h}:{raw.hex()}") == Found(h, raw)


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


def test_prepare_literal_hex_shaped_plaintext_verifies():
    plain = b"$HEX[6869]"
    f = Found(_md5(plain), plain)
    result = prepare_founds(0, [f], set())
    assert result.verified == [f]
    assert not result.invalid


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
    assert wire_line(Found("hash", b"a\nb")) == "hash:$HEX[610a62]"
    assert wire_line(Found("hash", b"a\rb")) == "hash:$HEX[610d62]"
    assert wire_line(Found("hash", b"$HEX[6869]")) == "hash:$HEX[244845585b363836395d]"
    assert wire_line(Found("hash", b"hc:fix")) == "hash:hc:fix"


def _resp(status=200, body=None, headers=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = body if body is not None else {}
    r.headers = headers or {}
    return r


@pytest.fixture
def submit_env(tmp_path):
    cache = tmp_path / "cache.txt"
    limiter = MagicMock()
    with (
        patch("hate_crack.api.requests.post") as post,
        patch("hate_crack.api.get_hashmob_api_key", return_value="k"),
        patch("hate_crack.api._hashmob_limiter", limiter),
        patch("hate_crack.hashview_cache._cache_path", lambda: cache),
        patch("hate_crack.api.time.sleep") as sleep,
    ):
        yield post, cache, sleep


def _entries(n):
    return [(f"h{i}:hc-fixture-{i}", f"key{i}") for i in range(n)]


def _cached(cache):
    return cache.read_text().split() if cache.exists() else []


def test_submit_posts_documented_payload(submit_env):
    post, _cache, _ = submit_env
    post.return_value = _resp(200)
    result = api.submit_hashmob_founds(0, _entries(2))
    assert post.call_count == 1
    args, kwargs = post.call_args
    assert args[0] == api.HASHMOB_SUBMIT_URL
    assert kwargs["json"] == {
        "algorithm": 0,
        "founds": ["h0:hc-fixture-0", "h1:hc-fixture-1"],
    }
    assert kwargs["headers"] == {"api-key": "k"}
    assert result.submitted == 2
    assert result.failed == 0


def test_submit_batches(submit_env):
    post, _cache, _ = submit_env
    post.return_value = _resp(200)
    result = api.submit_hashmob_founds(0, _entries(5), batch_size=2)
    sizes = [len(c.kwargs["json"]["founds"]) for c in post.call_args_list]
    assert sizes == [2, 2, 1]
    assert result.submitted == 5


def test_submit_caches_only_accepted_batches(submit_env):
    post, cache, _ = submit_env
    post.side_effect = [
        _resp(200),
        _resp(422, {"error_message": {"founds": ["bad found"]}}),
        _resp(200),
    ]
    result = api.submit_hashmob_founds(0, _entries(6), batch_size=2)
    assert result.submitted == 4
    assert result.failed == 2
    assert _cached(cache) == ["key0", "key1", "key4", "key5"]
    assert any("bad found" in e for e in result.errors)


def test_submit_connection_error_stops_and_reports(submit_env):
    post, cache, _ = submit_env
    post.side_effect = [_resp(200), requests.ConnectionError("down")]
    result = api.submit_hashmob_founds(0, _entries(5), batch_size=2)
    assert post.call_count == 2
    assert _cached(cache) == ["key0", "key1"]
    assert result.submitted == 2
    assert result.failed == 3
    assert result.errors


def test_submit_server_error_stops_and_reports(submit_env):
    post, cache, _ = submit_env
    post.side_effect = [_resp(200), _resp(500), _resp(200)]
    result = api.submit_hashmob_founds(0, _entries(6), batch_size=2)
    assert post.call_count == 2
    assert _cached(cache) == ["key0", "key1"]
    assert result.submitted == 2
    assert result.failed == 4
    assert any("500" in e for e in result.errors)


def test_submit_retries_on_429(submit_env):
    post, _cache, sleep = submit_env
    post.side_effect = [_resp(429, headers={"Retry-After": "0"}), _resp(200)]
    result = api.submit_hashmob_founds(0, _entries(3))
    assert post.call_count == 2
    assert sleep.called
    assert result.submitted == 3


def test_submit_without_api_key_sends_nothing(submit_env):
    post, cache, _ = submit_env
    with patch("hate_crack.api.get_hashmob_api_key", return_value=None):
        result = api.submit_hashmob_founds(0, _entries(3))
    post.assert_not_called()
    assert result.failed == 3
    assert result.submitted == 0
    assert len(result.errors) == 1
    assert "HASHMOB_API_KEY" in result.errors[0]
    assert _cached(cache) == []


def test_submit_empty_entries_sends_nothing(submit_env):
    post, _cache, _ = submit_env
    result = api.submit_hashmob_founds(0, [])
    post.assert_not_called()
    assert (result.submitted, result.failed, result.errors) == (0, 0, [])
