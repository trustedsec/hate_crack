"""The directories hate_crack hands hashcat: ``--cache-path`` and ``--profile-dir``.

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
PROFILE_DIR_PATTERN = r"--profile-dir\b"


class DirSetting(NamedTuple):
    """A resolved directory flag: the path to pass, or ``None`` for none."""

    path: str | None
    warnings: tuple[str, ...]
    created: bool = False


def _scan_tuning_flag(
    tuning: str, flag: str
) -> tuple[str | None, list[str], bool, bool]:
    """Walk *tuning*; return (value, kept tokens, found, dangling).

    A separate-argument value is taken only when the next token exists and
    does not start with ``-``, matching ``main._tuning_option_groups``. A
    flag without one is dangling: the bare flag is dropped and the next
    token stays in the tuning.
    """
    tokens = shlex.split(tuning or "")
    kept: list[str] = []
    value: str | None = None
    found = False
    dangling = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == flag:
            found = True
            nxt = tokens[index + 1] if index + 1 < len(tokens) else None
            if nxt is not None and not nxt.startswith("-"):
                value = nxt
                index += 2
            else:
                dangling = True
                index += 1
            continue
        if token.startswith(flag + "="):
            found = True
            value = token.split("=", 1)[1] or value
            index += 1
            continue
        kept.append(token)
        index += 1
    return value, kept, found, dangling


def extract_tuning_flag(tuning: str, flag: str) -> tuple[str | None, str]:
    """Remove every ``flag VALUE`` / ``flag=VALUE`` from *tuning*.

    Returns the value of the last occurrence (hashcat's own rule) and the
    remaining tuning string. When the flag does not occur, *tuning* is
    returned exactly as given, so an unrelated string is never re-quoted.
    A flag with no value (end of string, or followed by another option) is
    dropped and the following option is kept; see ``tuning_flag_is_dangling``.
    """
    value, kept, found, _ = _scan_tuning_flag(tuning, flag)
    if not found:
        return None, tuning
    return value, " ".join(shlex.quote(token) for token in kept)


def tuning_flag_is_dangling(tuning: str, flag: str) -> bool:
    """True when *flag* occurs in *tuning* without a directory after it."""
    return _scan_tuning_flag(tuning, flag)[3]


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


def resolve_cache_path(
    raw: object,
    *,
    base_dir: str,
    hcat_bin: str,
    source: str = "hcatCachePath",
) -> DirSetting:
    """Validate an ``hcatCachePath`` value.

    *source* names where the value came from, for the warnings.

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
                f"[!] {source} is set to {path}, but this hashcat has no "
                "--cache-path; it keeps its default cache.",
            ),
        )
    if not os.path.isdir(path):
        return DirSetting(
            None,
            (
                f"[!] {source} ({path}) is not an existing directory. hashcat "
                "would refuse every attack (exit 254), and hate_crack does not "
                "create it, so hashcat keeps its default cache. Create or mount "
                "it and restart.",
            ),
        )
    return DirSetting(path, ())


def resolve_profile_dir(
    raw: object, *, cwd: str, hcat_bin: str, source: str = "hcatProfileDir"
) -> DirSetting:
    """Validate, and create if needed, an ``hcatProfileDir`` value.

    hashcat refuses a profile that does not exist (exit 254), but unlike a
    shared cache a per-engagement profile is expected to be new, so it is
    created here with the same 0700 hashcat uses for its own data
    directory. The 0700 mode applies to the profile directory itself, not
    to parents created on the way; an existing directory is used as-is and
    keeps its mode. ``created`` on the result says whether this call made
    the directory. A relative value is taken from *cwd*, so a single
    relative setting gives every engagement directory its own profile.
    *source* names where the value came from, for the warnings.
    """
    value = (str(raw) if raw is not None else "").strip()
    if not value:
        return DirSetting(None, ())
    path = _absolute(value, cwd)
    if not hashcat_paths.help_mentions(hcat_bin, PROFILE_DIR_PATTERN):
        return DirSetting(
            None,
            (
                f"[!] {source} is set to {path}, but this hashcat has no "
                "--profile-dir; the potfile and sessions stay in its default "
                "directory.",
            ),
        )
    if os.path.exists(path) and not os.path.isdir(path):
        return DirSetting(
            None,
            (f"[!] {source} {path} exists and is not a directory; ignoring it.",),
        )
    existed = os.path.isdir(path)
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
    except OSError as exc:
        return DirSetting(
            None, (f"[!] Cannot create {source} {path}: {exc}; ignoring it.",)
        )
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        return DirSetting(None, (f"[!] {source} {path} is not writable; ignoring it.",))
    return DirSetting(path, (), created=not existed)
