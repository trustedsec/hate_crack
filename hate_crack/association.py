"""Helpers for hashcat's account-aware association attack (``-a 9``).

Given a hash file and no wordlist, hashcat 8 builds candidates for each hash
out of that hash's own account name and tries them against that hash only.
Its generic splitter reads the account from a ``user:`` prefix, so modes that
carry the username *inside* the hash (NetNTLM, Kerberos) need a copy of the
hash file with that prefix added. That copy is what this module writes.

Pure functions only: no UI, no hashcat globals.
"""

import re
from typing import Iterable

from hate_crack import hashcat_paths

# The usage row for the hash-file-only form; it arrived with that form
# (hashcat 387cfdda3, 2026-08-07). 7.x lists "9 | Association" too, so the
# mode line itself cannot tell the two apart.
_ACCOUNT_FORM_PATTERN = r"-a 9 -m 500 user500\.hash"

PHASES: tuple[str, ...] = ("words", "rules", "pcfg")
DEFAULT_PHASES: tuple[str, ...] = ("words", "rules")

# Modes whose hashcat module answers module_hash_hints itself (WPA: the ESSID
# and both MACs), so the hash file is used as it is.
NATIVE_HINT_MODES: frozenset[str] = frozenset({"22000"})

_NETNTLM = re.compile(r"^([^:]+)::")
# RC4 and DES TGS-REP put the account between "*" and the realm. The
# user-less form starts with the checksum, which must not count as a name.
_TGS_STAR = re.compile(r"^\$krb5tgs\$(?:23|3)\$\*([^$*]+)\$")
_TGS_PLAIN = re.compile(r"^\$krb5tgs\$(?:17|18|1)\$([^$*]+)\$")
_ASREP_RC4 = re.compile(r"^\$krb5asrep\$23\$([^$@:]+)[@:]")
_ASREP_PLAIN = re.compile(r"^\$krb5asrep\$(?:17|18|1|3)\$([^$]+)\$")
_PREAUTH = re.compile(r"^\$krb5pa\$\d+\$([^$]+)\$")

USERNAME_PATTERNS: dict[str, re.Pattern[str]] = {
    "5500": _NETNTLM,
    "5600": _NETNTLM,
    "13100": _TGS_STAR,
    "35300": _TGS_STAR,
    "38500": _TGS_STAR,
    "19600": _TGS_PLAIN,
    "19700": _TGS_PLAIN,
    "39100": _TGS_PLAIN,
    "18200": _ASREP_RC4,
    "35400": _ASREP_RC4,
    "32100": _ASREP_PLAIN,
    "32200": _ASREP_PLAIN,
    "38600": _ASREP_PLAIN,
    "39200": _ASREP_PLAIN,
    "7500": _PREAUTH,
    "19800": _PREAUTH,
    "19900": _PREAUTH,
    "39000": _PREAUTH,
    "39300": _PREAUTH,
    "39400": _PREAUTH,
}


def supports_association(hcat_bin: str) -> bool:
    """True when *hcat_bin* has the account-aware (hash file only) ``-a 9``."""
    return hashcat_paths.help_mentions(hcat_bin, _ACCOUNT_FORM_PATTERN)


setattr(supports_association, "cache_clear", hashcat_paths.reset_help_cache)


def association_kind(hash_type: str) -> str | None:
    """``"extract"`` (write a prefixed copy), ``"native"``, or None (refuse)."""
    if hash_type in USERNAME_PATTERNS:
        return "extract"
    if hash_type in NATIVE_HINT_MODES:
        return "native"
    return None


def extract_username(hash_type: str, line: str) -> str | None:
    """The account name inside one hash line, or None when it has none."""
    pattern = USERNAME_PATTERNS.get(hash_type)
    if pattern is None:
        return None
    match = pattern.match(line)
    if match is None or not match.group(1):
        return None
    return match.group(1)


def refusal_reason(hash_type: str) -> str:
    """Why *hash_type* cannot run the association attack."""
    if hash_type == "1000":
        return (
            "NTLM (1000) is unsalted: every account shares one salt, so "
            "hashcat cannot pair a candidate with one account. Association "
            "needs a salted mode with a username in each hash, such as "
            "NetNTLMv2 (5600) or Kerberos (13100, 18200)."
        )
    supported = ", ".join(sorted({*USERNAME_PATTERNS, *NATIVE_HINT_MODES}, key=int))
    return (
        f"Hash mode {hash_type} is not supported by the association attack. "
        f"It needs a salted mode whose hashes carry a username: {supported}."
    )


def write_account_file(hash_type: str, src: str, dst: str) -> tuple[int, int]:
    """Write ``user:<line>`` for each hash line of *src* that has a username.

    Blank lines and ``#`` comments are dropped silently; lines with no
    username are counted as skipped. Bytes round-trip unchanged.
    """
    written = skipped = 0
    with (
        open(src, encoding="utf-8", errors="surrogateescape", newline="") as fin,
        open(dst, "w", encoding="utf-8", errors="surrogateescape", newline="") as fout,
    ):
        for raw in fin:
            line = raw.rstrip("\r\n")
            if not line.strip() or line.startswith("#"):
                continue
            user = extract_username(hash_type, line)
            if user is None:
                skipped += 1
                continue
            fout.write(f"{user}:{line}\n")
            written += 1
    return written, skipped


def build_settings(
    phases: Iterable[str],
    rule_file: str | None = None,
    rule_max: int | None = None,
) -> list[str]:
    """The ``key=value`` arguments for ``-a 9``, phases cheapest first.

    hashcat refuses a setting for a phase the run is not doing, so the rule
    options are refused here unless the rules phase is selected.
    """
    wanted = {p.strip() for p in phases if p.strip()}
    unknown = sorted(wanted - set(PHASES))
    if unknown:
        raise ValueError(
            f"unknown phase(s): {', '.join(unknown)}; choose from {', '.join(PHASES)}"
        )
    if not wanted:
        raise ValueError("choose at least one phase")
    ordered = [p for p in PHASES if p in wanted]
    settings = [f"phases={','.join(ordered)}"]
    if (rule_file or rule_max is not None) and "rules" not in wanted:
        raise ValueError("a rule file or rule count needs the rules phase")
    if rule_file:
        settings.append(f"rules.rulefile={rule_file}")
    if rule_max is not None:
        if rule_max <= 0:
            raise ValueError("the rule count must be greater than 0")
        settings.append(f"rules.rulemax={rule_max}")
    return settings
