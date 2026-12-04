"""Helpers for hashcat's attack mode 12, where a mask positions the words.

``?w`` is a word from the first wordlist and ``?q`` (optional, after ``?w``)
one from the second, so ``-a 1 -j '$-' base base`` is the mask ``?w-?q``, and
a combinator's whole separator loop fits in one ``.hcmask`` file.

Pure functions only: no UI, no hashcat globals.
"""

from collections.abc import Iterable

from hate_crack import hashcat_paths

# Matches both " 12 | Hybrid, mask says where the word goes" (554c1207a,
# 2026-08-11) and the later " 12 | Hybrid, the mask positions the word".
_MODE12_PATTERN = r"^\s*12 \| Hybrid\b"

# Coverage variant for a run whose ?q wordlist is the same file as its ?w
# wordlist. The spec keys only the ?w wordlist, so the variant is what says
# the second one is identical; a run pairing two different lists must not
# share it.
SAME_WORDLIST_VARIANT = "a12:q=w"

_ESCAPES = {"?": "??", ",": "\\,", "\\": "\\\\"}


def supports_mask_hybrid(hcat_bin: str) -> bool:
    """True when *hcat_bin* lists attack mode 12 in ``--help``."""
    return hashcat_paths.help_mentions(hcat_bin, _MODE12_PATTERN)


setattr(supports_mask_hybrid, "cache_clear", hashcat_paths.reset_help_cache)


def escape_hcmask_literal(text: str) -> str:
    """Escape *text* so an ``.hcmask`` line reads it as literal characters."""
    return "".join(_ESCAPES.get(ch, ch) for ch in text)


def _usable(separators: Iterable[str]) -> list[str]:
    seen: list[str] = []
    for separator in separators:
        if not separator or "\n" in separator or "\r" in separator or separator in seen:
            continue
        seen.append(separator)
    return seen


def middle_lines(separators: Iterable[str]) -> list[str]:
    """``?w<separator>?q`` per separator: what ``-a 1 -j '$<separator>'`` produced."""
    return [f"?w{escape_hcmask_literal(s)}?q" for s in _usable(separators)]


def thorough_lines(separators: Iterable[str]) -> list[str]:
    """The Thorough Combinator's four passes, in the order they ran.

    Plain (``-a 1``), left (``-j``), right (``-k``), then both.
    """
    escaped = [escape_hcmask_literal(s) for s in _usable(separators)]
    return (
        ["?w?q"]
        + [f"?w{s}?q" for s in escaped]
        + [f"?w?q{s}" for s in escaped]
        + [f"?w{s}?q{s}" for s in escaped]
    )


def write_hcmask(lines: Iterable[str], path: str) -> None:
    """Write one mask per line, byte-exact (``read_entries`` decodes the same)."""
    with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        for line in lines:
            fh.write(f"{line}\n")
