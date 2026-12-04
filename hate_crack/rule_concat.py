"""Joining rule files into one list with hashcat's ``--rules-concat``.

Several ``-r`` files normally *chain*: every rule of the first is combined
with every rule of the second (the product). ``--rules-concat`` (hashcat
9d9040c60, 2026-09-10) instead runs them as one list, so the rule counts add.
Running the files one after another tries exactly the same candidates, which
is the fallback on a build without the flag.

Chain strings use the same unquoted ``-r <path>`` form as the rest of the
rule pickers, because every consumer splits them with ``shlex.split``.
"""

from hate_crack import hashcat_paths

CONCAT_FLAG = "--rules-concat"


def supports_rules_concat(hcat_bin: str) -> bool:
    """True when *hcat_bin* lists ``--rules-concat`` in ``--help``."""
    return hashcat_paths.help_mentions(hcat_bin, r"--rules-concat\b")


setattr(supports_rules_concat, "cache_clear", hashcat_paths.reset_help_cache)


def chains_for(paths: list[str], supported: bool) -> list[str]:
    """Chain strings that run *paths* as one concatenated rule list."""
    if not paths:
        return []
    if len(paths) == 1:
        return [f"-r {paths[0]}"]
    if supported:
        return [" ".join(f"-r {path}" for path in paths) + f" {CONCAT_FLAG}"]
    return [f"-r {path}" for path in paths]
