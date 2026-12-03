"""The directories hate_crack hands hashcat: ``--cache-path`` (and, later, ``--profile-dir``).

hashcat refuses a ``--cache-path`` that is not an existing directory, with exit
254 and before any work, and it does not create one: "creating it here would
turn a typo into a directory" (``src/folder.c``). One bad value in config would
therefore kill every attack in a session. Everything here validates up front
and falls back to hashcat's own default, with a warning, rather than passing a
flag hashcat will reject.

hashcat pre-scans argv for these flags and the *last* occurrence wins, so a
value an operator put in ``hcatTuning`` would fight the one hate_crack appends.
``extract_tuning_flag`` pulls it out so each flag reaches hashcat exactly once.

Pure apart from the capability probe (``hashcat_paths.help_mentions``), which
callers run once per session from ``main()``, never at import.
"""

from __future__ import annotations

import os
import shlex
from typing import NamedTuple

from hate_crack import hashcat_paths

CACHE_PATH_PATTERN = r"--cache-path\b"


class DirSetting(NamedTuple):
    """A resolved directory flag: the path to pass, or ``None`` for none."""

    path: str | None
    warnings: tuple[str, ...]


def extract_tuning_flag(tuning: str, flag: str) -> tuple[str | None, str]:
    """Remove every ``flag VALUE`` / ``flag=VALUE`` from *tuning*.

    Returns the value of the last occurrence (hashcat's own rule) and the
    remaining tuning string. When the flag does not occur, *tuning* is
    returned exactly as given, so an unrelated string is never re-quoted.
    """
    tokens = shlex.split(tuning or "")
    kept: list[str] = []
    value: str | None = None
    found = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == flag:
            found = True
            if index + 1 < len(tokens):
                value = tokens[index + 1]
                index += 2
            else:
                index += 1
            continue
        if token.startswith(flag + "="):
            found = True
            value = token.split("=", 1)[1] or value
            index += 1
            continue
        kept.append(token)
        index += 1
    if not found:
        return None, tuning
    return value, " ".join(shlex.quote(token) for token in kept)


def choose_setting(
    config_value: object, tuning_value: str | None, *, key: str, flag: str
) -> tuple[str, tuple[str, ...]]:
    """Pick between the config key and a value found in ``hcatTuning``.

    The config key wins when both are set; a tuning value is adopted only
    when the key is empty, so the flag still gets validated.
    """
    configured = (str(config_value) if config_value is not None else "").strip()
    if tuning_value is None:
        return configured, ()
    if not configured:
        return tuning_value, (
            f"[*] Using {flag} {tuning_value} from hcatTuning; "
            f"set {key} in config.json instead.",
        )
    if configured == tuning_value:
        return configured, ()
    return configured, (
        f"[!] Ignoring {flag} {tuning_value} in hcatTuning: {key} is set to "
        f"{configured}.",
    )


def _absolute(value: str, base_dir: str) -> str:
    path = os.path.expanduser(value)
    if not os.path.isabs(path):
        path = os.path.join(base_dir, path)
    return os.path.abspath(path)


def resolve_cache_path(raw: object, *, base_dir: str, hcat_bin: str) -> DirSetting:
    """Validate an ``hcatCachePath`` value.

    Never creates the directory: a shared cache is usually a mount, and a
    local directory standing in for a missing mount would silently split the
    team's cache.
    """
    value = (str(raw) if raw is not None else "").strip()
    if not value:
        return DirSetting(None, ())
    path = _absolute(value, base_dir)
    if not hashcat_paths.help_mentions(hcat_bin, CACHE_PATH_PATTERN):
        return DirSetting(
            None,
            (
                f"[!] hcatCachePath is set to {path}, but this hashcat has no "
                "--cache-path; it keeps its default cache.",
            ),
        )
    if not os.path.isdir(path):
        return DirSetting(
            None,
            (
                f"[!] hcatCachePath {path} is not an existing directory. hashcat "
                "would refuse every attack (exit 254), and hate_crack does not "
                "create it, so hashcat keeps its default cache. Create or mount "
                "it and restart.",
            ),
        )
    return DirSetting(path, ())
