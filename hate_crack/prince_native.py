"""Helpers for hashcat's built-in PRINCE attack (``-a 10``).

Pure functions only: nothing here talks to the UI or owns hashcat globals, so
the probe, the settings and the case-permute expansion are testable without a
hashcat build.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable, Iterator

from hate_crack import hashcat_paths

_MODE10_PATTERN = r"^\s*10 \| PRINCE\b"

# The feed's elem-cnt-max ceiling: "past 8 the longer chains are skipped"
# (feed_prince.so's own option help). princeprocessor's pipe went to 16.
ELEM_CNT_MAX = 8

# princeprocessor's defaults, counted in source words (pp.c's ``wl_cnt``).
PP_WL_MAX = 10_000_000
PP_PW_MAX = 16

# Bump when the expansion's content rules change, so a cache built by earlier
# code is not reused.
_CACHE_VERSION = "v2"


def supports_prince(hcat_bin: str) -> bool:
    """True when *hcat_bin* lists attack mode 10 (PRINCE) in ``--help``.

    Any failure to ask (missing binary, timeout) is False, so an unknown build
    takes the princeprocessor pipe rather than a hashcat error.
    """
    return hashcat_paths.help_mentions(hcat_bin, _MODE10_PATTERN)


# Same lru_cache-style interface pcfg_native keeps; the cache lives in
# hashcat_paths.
setattr(supports_prince, "cache_clear", hashcat_paths.reset_help_cache)


def build_settings(
    *,
    elem_cnt_min: int = 1,
    elem_cnt_max: int = ELEM_CNT_MAX,
    pw_min: int | None = None,
    pw_max: int | None = None,
) -> list[str]:
    """``key=value`` settings positionals for ``hashcat -a 10 <wordlist>``.

    Raises ValueError for anything the feed would refuse, so the reason shows
    before a GPU context is created.
    """
    if elem_cnt_min < 1:
        raise ValueError("elem-cnt-min must be at least 1")
    if elem_cnt_max > ELEM_CNT_MAX:
        raise ValueError(f"elem-cnt-max cannot exceed {ELEM_CNT_MAX}")
    if elem_cnt_min > elem_cnt_max:
        raise ValueError("elem-cnt-min must not exceed elem-cnt-max")
    if pw_min is not None and pw_min < 1:
        raise ValueError("pw-min must be at least 1")
    if pw_min is not None and pw_max is not None and pw_min > pw_max:
        raise ValueError("pw-min must not exceed pw-max")
    # wl-max=0: the cap is applied to source words by case_permute, and the
    # feed's own default would count entries of the already-expanded file.
    settings = [
        f"elem-cnt-min={elem_cnt_min}",
        f"elem-cnt-max={elem_cnt_max}",
        "wl-max=0",
    ]
    if pw_min is not None:
        settings.append(f"pw-min={pw_min}")
    if pw_max is not None:
        settings.append(f"pw-max={pw_max}")
    return settings


def case_permute(
    lines: Iterable[bytes],
    limit: int = PP_WL_MAX,
    max_len: int = PP_PW_MAX,
) -> Iterator[bytes]:
    """princeprocessor's ``--case-permute`` and wordlist cap, as an expansion.

    pp adds each word, then the word with its first byte upper-cased and
    lower-cased when those differ (``pp.c``, the ``case_permute`` block). It
    does that while loading the wordlist, before any chaining, so expanding
    the list up front and handing it to ``-a 10`` yields the same candidate
    set. ``bytes.upper()`` touches ASCII only, matching ``toupper`` in the C
    locale.

    The loader's ``wl_cnt`` counts source words: it skips blank lines and
    words longer than ``pw-max`` before counting, and stops once *limit*
    words have been loaded. The same words are counted here, so a list longer
    than the cap is cut at the same source word (hashcat's feed would count
    the expanded entries instead, which is why ``build_settings`` turns its
    own cap off). Duplicates are dropped, first occurrence kept, as pp's
    ``--dupe-check`` default and the feed both do; the seen-set holds one
    bytes object per distinct entry, which is acceptable at the cap's scale.
    """
    seen: set[bytes] = set()
    loaded = 0
    for raw in lines:
        word = raw.rstrip(b"\r\n")
        if not word or len(word) > max_len:
            continue
        variants = [word]
        first = word[:1]
        for variant in (first.upper(), first.lower()):
            if variant != first:
                variants.append(variant + word[1:])
        for entry in variants:
            if entry not in seen:
                seen.add(entry)
                yield entry
        loaded += 1
        if limit > 0 and loaded >= limit:
            return


def write_case_permuted(src_path: str, dst_path: str, limit: int = PP_WL_MAX) -> int:
    """Write the case-permuted expansion of *src_path* to *dst_path*.

    Written to a per-process temp name and renamed into place, so neither an
    interrupted build nor two concurrent builds can leave a truncated or
    interleaved cache behind. Returns the number of lines written.
    """
    tmp_path = f"{dst_path}.{os.getpid()}.tmp"
    count = 0
    try:
        with open(src_path, "rb") as src, open(tmp_path, "wb") as dst:
            for word in case_permute(src, limit=limit):
                dst.write(word + b"\n")
                count += 1
        os.replace(tmp_path, dst_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return count


def case_permuted_path(base_path: str, cache_dir: str) -> str | None:
    """Cache path for *base_path*'s expansion, or None if it cannot be stat'd.

    Keyed on realpath, size and mtime_ns, the identity the coverage store
    uses for wordlists, so an edited base list gets a new file and the old one
    stays valid for any session that still points at it.
    """
    try:
        stat = os.stat(base_path)
    except OSError:
        return None
    identity = f"{_CACHE_VERSION}\0{os.path.realpath(base_path)}\0{stat.st_size}\0{stat.st_mtime_ns}"
    key = hashlib.blake2b(identity.encode(), digest_size=8).hexdigest()
    stem = os.path.splitext(os.path.basename(base_path))[0]
    return os.path.join(
        cache_dir, f"prince_casepermute_{_CACHE_VERSION}_{stem}_{key}.txt"
    )
