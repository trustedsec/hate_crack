"""Pure parsing, validation and formatting for submitting founds to Hashmob.

No network and no subprocess here. A "found" is a cracked hash paired with its
raw plaintext bytes, read from `hashcat --show --outfile-format 1,3` style
output where the plaintext is hex-encoded.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Iterable

from hate_crack.api import _digest_for_type, _validate_cracked_pair
from hate_crack.hashview_cache import cache_key
from hate_crack.plaintext import encode_hex_wrapper

SUBMITTED_SCOPE = "hashmob-submitted"

_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})*$")
# hashcat hex-wraps plaintexts it cannot store raw (colons, odd bytes) in the
# potfile, and --show prints that literal text, so `--outfile-format 1,3`
# hex-encodes the wrapper itself rather than the plaintext.
_HASHCAT_HEX_WRAP_RE = re.compile(rb"\$HEX\[((?:[0-9a-fA-F]{2})*)\]")
_COMBINED_LEFT_RE = re.compile(r"^combined_left_(?:all|official|premium)_(\d+)\.txt$")


@dataclass(frozen=True)
class Found:
    hash: str  # hash[:salt] exactly as hashcat printed it
    plain: bytes  # raw plaintext bytes


@dataclass
class PreparedFounds:
    verified: list[Found] = field(default_factory=list)
    unverified: list[Found] = field(default_factory=list)  # mode not checkable
    invalid: list[tuple[Found, str]] = field(default_factory=list)
    already_submitted: int = 0


def parse_show_line(line: str) -> Found | None:
    """Parse `hash[:salt]:hexplain`; return None for anything else."""
    left, colon, right = line.strip().rpartition(":")
    if not colon or not left:
        return None
    if not _HEX_RE.match(right):
        return None
    plain = bytes.fromhex(right)
    wrapped = _HASHCAT_HEX_WRAP_RE.fullmatch(plain)
    if wrapped:
        # Exactly one level: hashcat wraps a plaintext that itself begins
        # with "$HEX[", so a single unwrap is exact.
        plain = bytes.fromhex(wrapped.group(1).decode())
    return Found(left, plain)


def infer_mode_from_filename(path: str) -> int | None:
    m = _COMBINED_LEFT_RE.match(os.path.basename(path))
    return int(m.group(1)) if m else None


def is_verifiable_mode(mode: int) -> bool:
    return _digest_for_type(str(mode), b"") is not None


def submitted_key(found: Found, mode: int) -> str:
    return cache_key(found.hash, mode, scope=SUBMITTED_SCOPE)


def prepare_founds(
    mode: int, founds: Iterable[Found], cache: set[str]
) -> PreparedFounds:
    out = PreparedFounds()
    verifiable = is_verifiable_mode(mode)
    seen: set[Found] = set()
    for found in founds:
        if found in seen:
            continue
        seen.add(found)
        if submitted_key(found, mode) in cache:
            out.already_submitted += 1
            continue
        if not found.plain:
            out.invalid.append((found, "empty plaintext"))
            continue
        if verifiable:
            ok, reason = _validate_cracked_pair(
                str(mode), found.hash, "$HEX[" + found.plain.hex() + "]"
            )
            if not ok:
                out.invalid.append((found, reason))
                continue
            out.verified.append(found)
        else:
            out.unverified.append(found)
    return out


def _wire_plain(plain: bytes) -> str:
    """Raw text when it is unambiguous on the wire, else a ``$HEX[...]`` wrapper.

    Wrapped when the bytes are not UTF-8, contain a line break (the payload is
    line-oriented), or already start with ``$HEX[`` (so the receiver cannot
    mistake a literal for a wrapper). Colons stay raw: wrapping them would
    depend on Hashmob decoding ``$HEX[]``, which is unconfirmed.
    """
    if b"\n" in plain or b"\r" in plain or plain.startswith(b"$HEX["):
        return "$HEX[" + plain.hex() + "]"
    return encode_hex_wrapper(plain)


def wire_line(found: Found) -> str:
    return f"{found.hash}:{_wire_plain(found.plain)}"
