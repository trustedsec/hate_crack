"""Coverage recorded by a hashcat build that predates a fix for its hash mode.

Coverage says "these candidates were tried against this hash file". For a few
hash modes, older hashcat builds tried them and still could not have cracked
some hashes -- the parser rejected valid lines, a kernel's early check threw
out valid tickets, or a crack was written in a form that no longer matches.
Once a build with the fix is installed, that coverage is a claim about work
that was not effectively done, so it is dropped and the ground runs again.

Builds are compared by their ``git describe`` position
``(major, minor, patch, commits since the tag)``. That is a total order along
hashcat's mainline, which is what release and nightly builds are cut from; a
build from a fork or a side branch can misorder.
"""

from __future__ import annotations

import re
from typing import Iterable, NamedTuple

_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-(\d+)-g[0-9a-f]+)?")


class ParserFix(NamedTuple):
    fixed_in: tuple[int, int, int, int]
    commit: str
    summary: str


_KRB_TGS = ParserFix(
    (8, 0, 0, 212),
    "fc7a5fc6",
    "TGS-REP tickets at DER length boundaries were rejected",
)
_KRB_ASREP = ParserFix(
    (8, 0, 0, 98), "e9b5c68c", "AS-REP tickets with tag 0x7a never cracked"
)
_HOST_CHECK = ParserFix(
    (8, 0, 0, 216), "4daf9b0a", "a pause could skip candidates in the host check"
)
_IKE = ParserFix(
    (8, 1, 0, 5),
    "5984dc31",
    "cracked hash lines were written changed, so older potfile entries stop "
    "matching (2dc30805), and the optimized kernels loaded long-nonce hashes "
    "they could never crack",
)

_WPA_FT = ParserFix(
    (8, 0, 0, 260),
    "2735bc38",
    "key-version-2 FT handshakes were rejected and distinct EAPOL records were merged",
)

# hash mode -> the hashcat change after which coverage from an older build is
# stale. Each entry's position is the `git describe` of the named hashcat
# commit on hashcat's mainline; check one with `git describe --tags <commit>`
# in a hashcat clone.
PARSER_FIXES: dict[str, ParserFix] = {
    "7500": ParserFix(
        (8, 0, 0, 55),
        "fd81fa7c",
        "variable-length encrypted timestamps failed to load",
    ),
    "18200": _KRB_ASREP,
    "35400": _KRB_ASREP,
    "13100": _KRB_TGS,
    "19600": _KRB_TGS,
    "19700": _KRB_TGS,
    "35300": _KRB_TGS,
    "38500": _KRB_TGS,
    "11600": ParserFix(
        (8, 0, 0, 216),
        "4daf9b0a",
        "a stopped launch reported false cracks and a pause could skip candidates",
    ),
    "17240": _HOST_CHECK,
    "23800": _HOST_CHECK,
    "2300": ParserFix(
        (8, 0, 0, 216),
        "4daf9b0a",
        "entries differing only in KDF digest or cipher were dropped as duplicates",
    ),
    "39400": ParserFix(
        (8, 0, 0, 241), "22e231f6", "shorter pre-auth timestamps failed to load"
    ),
    "5300": _IKE,
    "5400": _IKE,
    "22000": _WPA_FT,
    "22001": _WPA_FT,
    "25400": ParserFix(
        (8, 1, 0, 30),
        "0273d26f",
        "crack lines with a user password were written without a separator, "
        "so --show never matched them",
    ),
    "47200": ParserFix(
        (8, 1, 0, 85), "759f53a4", "PLX-bridge drives never cracked on Intel GPUs"
    ),
}


def parse_version(text: str) -> tuple[int, int, int, int] | None:
    """``v8.0.0-255-g01bcc9677`` -> ``(8, 0, 0, 255)``; a bare tag counts 0."""
    match = _VERSION_RE.match((text or "").strip())
    if not match:
        return None
    major, minor, patch, ahead = match.groups()
    return (int(major), int(minor), int(patch), int(ahead or 0))


def is_stale(hash_mode: str, recorded: str, current: str) -> bool:
    """Is coverage ``recorded`` by one build stale under the ``current`` one?

    Only when the current build is known to contain the fix. An unknown
    recorded build -- every row written before the store tracked builds --
    counts as older, which only costs a redundant run.
    """
    fix = PARSER_FIXES.get(hash_mode)
    if fix is None:
        return False
    now = parse_version(current)
    if now is None or now < fix.fixed_in:
        return False
    then = parse_version(recorded)
    return then is None or then < fix.fixed_in


def stale_versions(
    builds: Iterable[tuple[str, str]], hash_mode: str, current: str
) -> list[str]:
    """Recorded build strings (``""`` = unknown) that make this mode's coverage stale.

    A run recorded under another mode is left out; ``""`` (a run recorded
    before modes were tracked) is assumed to be this hash file's mode.
    """
    return sorted(
        {
            version
            for version, mode in builds
            if mode in (hash_mode, "") and is_stale(hash_mode, version, current)
        }
    )
