"""Ask the configured hashcat whether it runs rule functions newer than 8.0.0.

hashcat added two JtR rule functions after v8.0.0:

* ``AN"STR"`` inserts the string STR at position N, prepends it for N = 0 and
  appends it for N = z. Any character not in STR can delimit it.
* ``NnXY`` replaces occurrence n (counted from 0) of character X with Y.

``--help`` does not list rule functions, so each op is asked a known-answer
question through ``hashcat_paths.stdout_probe``: apply one rule to a literal
word and compare the single candidate with the one a supporting build prints.
Any other outcome means unsupported, so an unknown build keeps today's
behavior. ``stdout_probe`` memoizes per binary, rule and expected answer.
"""

from __future__ import annotations

from . import hashcat_paths

PROBE_WORD = "password"

# op -> (rule, the one candidate a supporting hashcat prints for PROBE_WORD).
# Verified against hashcat v8.0.0-255. A3 rather than A0/Az so the insert
# path is exercised; N1 rather than N0 so the 0-based count is.
KNOWN_ANSWERS: dict[str, tuple[str, str]] = {
    "A": ('A3"xy"', "pasxysword"),
    "N": ("N1sS", "pasSword"),
}

PROBED_OPS: frozenset[str] = frozenset(KNOWN_ANSWERS)


def supports_rule_op(hcat_bin: str, op: str) -> bool:
    """True when *hcat_bin* applies *op*'s known-answer rule as expected."""
    if not hcat_bin or op not in KNOWN_ANSWERS:
        return False
    rule, expected = KNOWN_ANSWERS[op]
    # The word goes in as an -a 3 mask, which avoids a temp wordlist. This is
    # safe: any build with these ops (hashcat fe3c41be, 2026-11) also applies
    # rules in -a 3 (ddf052b13, 2026-09), and a build that does not reads as
    # unsupported, which is today's behavior.
    return hashcat_paths.stdout_probe(
        hcat_bin, ("-a", "3", PROBE_WORD), expected, rule=rule
    )


def supported_rule_ops(hcat_bin: str) -> frozenset[str]:
    """The subset of :data:`PROBED_OPS` that *hcat_bin* runs."""
    return frozenset(op for op in sorted(PROBED_OPS) if supports_rule_op(hcat_bin, op))


def reset_cache() -> None:
    """Drop the memoized probes (used by tests).

    Clears hashcat_paths' ``help_mentions`` and ``stdout_probe`` caches
    process-wide, not just this module's entries.
    """
    hashcat_paths.reset_help_cache()
