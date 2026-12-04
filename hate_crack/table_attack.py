"""Helpers for hashcat's table attack (``-a 5``).

Each token of a wordlist word is replaced from one or more tables (leetspeak,
case, emoji, keyboard layouts), choosing independently at every position.

Pure functions only: nothing here talks to the UI or owns hashcat globals.
"""

import hashlib
import os

from hate_crack import hashcat_paths

# Matches hashcat's "5 | Table, ..." attack-mode line in ``--help``. The
# wording has changed between releases, so only the leading "Table" is pinned.
_MODE5_PATTERN = r"^\s*5 \| Table\b"
TABLE_SUFFIX = ".table"
_LAYOUTS = "layouts"
_READ_CHUNK = 1024 * 1024


def supports_table(hcat_bin: str) -> bool:
    """True when *hcat_bin* lists attack mode 5 (Table) in ``--help``."""
    return hashcat_paths.help_mentions(hcat_bin, _MODE5_PATTERN)


setattr(supports_table, "cache_clear", hashcat_paths.reset_help_cache)


def table_search_dirs(hcat_bin: str = "", hcat_path: str = "") -> list[str]:
    """Candidate ``tables`` directories, highest priority first."""
    return hashcat_paths.share_search_dirs("tables", hcat_bin, hcat_path)


def list_tables(dirs: list[str]) -> list[tuple[str, str]]:
    """``(name, absolute_path)`` for each table in *dirs* and their
    ``layouts`` subfolder, sorted by name. The first directory with a name
    wins; missing directories are skipped."""
    found: dict[str, str] = {}
    for directory in dirs:
        for sub, prefix in (("", ""), (_LAYOUTS, f"{_LAYOUTS}/")):
            folder = os.path.join(directory, sub) if sub else directory
            try:
                entries = sorted(os.listdir(folder))
            except OSError:
                continue
            for entry in entries:
                if not entry.endswith(TABLE_SUFFIX):
                    continue
                path = os.path.join(folder, entry)
                if not os.path.isfile(path):
                    continue
                name = prefix + entry[: -len(TABLE_SUFFIX)]
                found.setdefault(name, os.path.abspath(path))
    return sorted(found.items())


def resolve_table(value: str, tables: list[tuple[str, str]]) -> str | None:
    """A typed table (file path, or a listed name with or without the
    suffix) as a path, or None when it matches nothing."""
    value = value.strip()
    if not value:
        return None
    expanded = os.path.expanduser(value)
    if os.path.isfile(expanded):
        return os.path.abspath(expanded)
    bare = value.removesuffix(TABLE_SUFFIX)
    for name, path in tables:
        if name == bare:
            return path
    return None


def is_layout(name_or_path: str) -> bool:
    """True for a keyboard-layout table, which converts whole words and so
    is meant to run with ``identity=0``."""
    parts = name_or_path.replace(os.path.sep, "/").split("/")
    return _LAYOUTS in parts[:-1]


def build_settings(
    cap: int | None = None,
    single: bool = False,
    identity: bool = True,
    template: bool = False,
    maxperm: int | None = None,
) -> list[str]:
    """The ``key=value`` arguments that follow the tables. Defaults are
    left out, so a default run's arguments are just the tables."""
    if not identity and single:
        raise ValueError("identity=0 cannot be combined with single=1")
    settings: list[str] = []
    if cap is not None:
        if cap < 0:
            raise ValueError("cap must be 0 or more")
        settings.append(f"cap={cap}")
    if single:
        settings.append("single=1")
    if not identity:
        settings.append("identity=0")
    if template:
        settings.append("template=1")
    if maxperm is not None:
        if maxperm < 0:
            raise ValueError("maxperm must be 0 or more")
        settings.append(f"maxperm={maxperm}")
    return settings


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(_READ_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def coverage_variant(tables: list[str], settings: list[str]) -> str | None:
    """The coverage variant for one table run: each table's content hash,
    in order, then the settings. None when a table cannot be read.

    hashcat documents that a cap changes the attack's identity the way
    editing the table does, so settings are part of the key. Order is kept
    because ``cap`` keeps the first replacements in table order.
    """
    try:
        digests = [_sha256(path) for path in tables]
    except OSError:
        return None
    return "table:" + ":".join(digests) + "|" + ",".join(settings)
