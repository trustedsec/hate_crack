"""Resolve the per-user directories hashcat keeps its state in.

hashcat <= 6 kept everything under ``~/.hashcat``. hashcat 7 moved per-user
data to ``$XDG_DATA_HOME/hashcat`` (default ``~/.local/share/hashcat``) and the
kernel cache to ``$XDG_CACHE_HOME/hashcat`` (default ``~/.cache/hashcat``). It
prints a notice for as long as the old directory exists and never migrates or
deletes anything itself, so the directory has to be dealt with by hand.

That matters here because hate_crack used to ship the pre-7 potfile path as its
default *and* ``os.makedirs()`` it on every hashcat invocation. The old
directory therefore reappeared the moment hate_crack ran, so hashcat's notice
could never be cleared, and ``--potfile-path`` pointed at an empty file while
hashcat's real potfile sat in the new location -- cracks made outside
hate_crack were invisible to it.

The ``"auto"`` sentinel exists so the shipped default is a fixed literal (the
config drift-guard compares ``config.json.example`` against the schema) while
still resolving to whatever the installed hashcat actually uses. ``""`` keeps
its existing meaning: pass no ``--potfile-path`` at all.
"""

from __future__ import annotations

from collections.abc import Sequence
import os
import re
import shutil
import subprocess
import tempfile
from functools import lru_cache
from typing import NamedTuple, Optional

# The config value that means "ask the installed hashcat where its data lives".
AUTO = "auto"

_POTFILE_NAME = "hashcat.potfile"

# hashcat 7 is the release that moved per-user state out of ~/.hashcat.
_XDG_MAJOR = 7

_version_cache: dict[str, Optional[int]] = {}
_version_string_cache: dict[str, str] = {}

# The --profile-dir in force for this run, set by main once the build is known
# to support it. A module variable rather than a parameter so that
# session_log can read it without spawning hashcat.
_profile_dir: Optional[str] = None


def set_profile_dir(path: Optional[str]) -> None:
    """Point hashcat's per-user state at *path* (``None``/``""`` clears it)."""
    global _profile_dir
    _profile_dir = os.path.abspath(path) if path else None


def profile_dir() -> Optional[str]:
    """The active ``--profile-dir``, or ``None``. Never runs hashcat."""
    return _profile_dir


def reset_version_cache() -> None:
    """Drop the memoized ``hashcat --version`` lookups (used by tests)."""
    _version_cache.clear()
    _version_string_cache.clear()


@lru_cache(maxsize=32)
def help_mentions(hcat_bin: str, pattern: str) -> bool:
    """True when ``hashcat --help`` stdout matches the regex *pattern*.

    This is the one capability probe for flags and menu entries that exist
    only on some builds (``--brain-server-dump-dir``, ``--stdin-timeout-flush``,
    the ``4 | PCFG`` attack mode). *pattern* is searched with ``re.MULTILINE``,
    so ``^`` and ``$`` anchor per help line. Cached per ``(hcat_bin, pattern)``
    because the answer cannot change for a given binary within a session; call
    ``reset_help_cache()`` to drop it.

    Any failure to ask (missing binary, timeout, an invalid pattern) returns
    False: an unknown build is assumed not to
    have the capability.
    """
    try:
        proc = subprocess.run(  # nosec B603 - hcat_bin is the configured hashcat
            [hcat_bin, "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return bool(re.search(pattern, proc.stdout or "", re.MULTILINE))
    except (OSError, subprocess.SubprocessError, re.error):
        return False


@lru_cache(maxsize=32)
def stdout_probe(
    hcat_bin: str,
    args: tuple[str, ...],
    expected: str,
    rule: str | None = None,
) -> bool:
    """True when ``hashcat --stdout <args>`` prints exactly *expected*.

    For capabilities ``--help`` does not mention, such as rules in mask
    attacks. *rule*, when given, is written to a temporary rule file and
    passed with ``-r``. The session, restore file, log and potfile are all
    disabled, so the probe leaves nothing behind. Any failure to ask is False.
    Cached per argument tuple; ``reset_help_cache()`` clears it.
    """
    try:
        with tempfile.TemporaryDirectory(prefix="hate_crack_probe_") as tmp:
            cmd = [
                hcat_bin,
                "--stdout",
                "--potfile-disable",
                "--restore-disable",
                "--logfile-disable",
                "--session",
                "hate_crack_probe",
            ]
            if rule is not None:
                rule_path = os.path.join(tmp, "probe.rule")
                with open(rule_path, "w", encoding="utf-8") as fh:
                    fh.write(f"{rule}\n")
                cmd += ["-r", rule_path]
            cmd += list(args)
            proc = subprocess.run(  # nosec B603 - hcat_bin is the configured hashcat
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        return proc.returncode == 0 and (proc.stdout or "").strip() == expected
    except (OSError, subprocess.SubprocessError, ValueError):
        return False


def reset_help_cache() -> None:
    """Drop the memoized ``--help`` and ``--stdout`` probes (used by tests)."""
    help_mentions.cache_clear()
    stdout_probe.cache_clear()


def share_search_dirs(
    subdir: str, hcat_bin: str = "", hcat_path: str = ""
) -> list[str]:
    """Candidate directories for a hashcat data folder (``tokensets``,
    ``tables``), highest priority first.

    Existence is not checked. Duplicates (by realpath) are dropped.
    """
    candidates: list[str] = []
    if hcat_path:
        candidates.append(os.path.join(hcat_path, subdir))
    if hcat_bin:
        resolved = shutil.which(hcat_bin) or hcat_bin
        if os.path.exists(resolved):
            bindir = os.path.dirname(os.path.realpath(resolved))
            prefix = os.path.dirname(bindir)
            # A source checkout keeps the folder beside the binary; `make
            # install` puts it in DOCUMENT_FOLDER, <prefix>/share/doc/hashcat.
            candidates += [
                os.path.join(bindir, subdir),
                os.path.join(prefix, "share", "hashcat", subdir),
                os.path.join(prefix, "share", "doc", "hashcat", subdir),
            ]
    data_home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    candidates += [
        os.path.join(data_home, "hashcat", subdir),
        f"/usr/local/share/hashcat/{subdir}",
        f"/usr/local/share/doc/hashcat/{subdir}",
        f"/usr/share/hashcat/{subdir}",
        f"/usr/share/doc/hashcat/{subdir}",
    ]
    seen: set[str] = set()
    out: list[str] = []
    for directory in candidates:
        real = os.path.realpath(directory)
        if real in seen:
            continue
        seen.add(real)
        out.append(directory)
    return out


def hashcat_major_version(hcat_bin: str = "hashcat") -> Optional[int]:
    """Return hashcat's major version, or ``None`` if it cannot be determined.

    ``hashcat --version`` prints something like ``v7.1.2-472-g33a1886ba``. The
    result is memoized per binary because this is consulted on every path
    resolution and a subprocess spawn per hashcat invocation is not free.
    """
    if hcat_bin in _version_cache:
        return _version_cache[hcat_bin]

    major: Optional[int] = None
    try:
        proc = subprocess.run(
            [hcat_bin, "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            text = proc.stdout.decode("utf-8", "replace")
            match = re.search(r"v?(\d+)\.\d+", text)
            if match:
                major = int(match.group(1))
    except (OSError, subprocess.SubprocessError, ValueError):
        major = None

    _version_cache[hcat_bin] = major
    return major


def hashcat_version(hcat_bin: str = "hashcat") -> str:
    """``hashcat --version`` as printed (``v8.0.0-255-g01bcc9677``), or ``""``.

    The coverage store records this with every run so coverage from a build
    that predates a parser fix can be recognised later. Memoized per binary,
    like :func:`hashcat_major_version`. ``""`` means the build could not be
    asked: a missing binary, a timeout or a non-zero exit.
    """
    if hcat_bin in _version_string_cache:
        return _version_string_cache[hcat_bin]

    version = ""
    try:
        proc = subprocess.run(  # nosec B603 - hcat_bin is the configured hashcat
            [hcat_bin, "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            lines = proc.stdout.decode("utf-8", "replace").strip().splitlines()
            version = lines[0].strip() if lines else ""
    except (OSError, subprocess.SubprocessError):
        version = ""

    _version_string_cache[hcat_bin] = version
    return version


def probe_options(hcat_bin: str, tokens: Sequence[str]) -> tuple[bool, str]:
    """Does this hashcat accept ``tokens`` on its command line?

    Runs ``hashcat <tokens> --version``. hashcat parses every option, and its
    value, before it acts on ``--version`` (7.x and 8.x alike), so exit 0 means
    the options are accepted and a refusal carries hashcat's own reason on
    stderr. Unlike :func:`help_mentions` this also covers options hashcat
    accepts but leaves out of ``--help`` (``--workload-profile``) and catches a
    malformed value. Returns ``(accepted, reason)``; not cached, because it
    runs once at startup.

    Options such as ``--stdout`` or ``--show`` are refused with "cannot be
    combined with --version". hashcat runs its mutual-exclusion checks before
    it acts on ``--version``, so that refusal proves the option was parsed and
    is reported as accepted.
    """
    try:
        proc = subprocess.run(  # nosec B603 - hcat_bin is the configured hashcat
            [hcat_bin, *tokens, "--version"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc) or type(exc).__name__
    if proc.returncode == 0:
        return True, ""
    for stream in (proc.stderr, proc.stdout):
        for line in (stream or "").splitlines():
            if line.strip():
                if "cannot be combined with --version" in line:
                    return True, ""
                return False, line.strip()
    return False, f"exit {proc.returncode}"


def legacy_data_dir() -> str:
    """The pre-7 directory: ``~/.hashcat``."""
    return os.path.expanduser("~/.hashcat")


def _xdg_dir(env_var: str, fallback: str) -> str:
    """Mirror hashcat's own XDG handling, including the parts that look wrong.

    hashcat branches on ``getenv(...) != NULL`` and interpolates the value
    verbatim, so a *relative* ``XDG_DATA_HOME`` really does send it to a
    cwd-relative directory, and an empty one really does send it to
    ``/hashcat``. Rejecting those as invalid would be defensible in isolation
    but would point hate_crack at a directory hashcat is not using, which is
    the whole class of bug this module exists to close. Verified against
    hashcat v7.1.2, not inferred: ``XDG_DATA_HOME=relative/path`` creates
    ``./relative/path/hashcat`` and leaves ``~/.local/share`` untouched.

    The result is made absolute so hate_crack holds a stable path even though
    hashcat resolves its copy per run.
    """
    base = os.environ.get(env_var)
    if base is None:
        return os.path.expanduser(fallback)
    return os.path.abspath(f"{base}/hashcat")


def modern_data_dir() -> str:
    """The hashcat 7 per-user data directory (potfile, sessions)."""
    return _xdg_dir("XDG_DATA_HOME", "~/.local/share/hashcat")


def modern_cache_dir() -> str:
    """The hashcat 7 kernel-cache directory."""
    return _xdg_dir("XDG_CACHE_HOME", "~/.cache/hashcat")


def shared_data_dir(hcat_bin: str = "hashcat") -> str:
    """Resolve the directory the installed hashcat keeps per-user state in by default.

    Version is the authority. When hashcat cannot be run at all (not installed
    yet, not on PATH in a worktree) fall back to whichever directory already
    exists, preferring the modern one, so a machine that has already moved on
    is not dragged back to the legacy layout.
    """
    major = hashcat_major_version(hcat_bin)
    if major is not None:
        return modern_data_dir() if major >= _XDG_MAJOR else legacy_data_dir()

    modern = modern_data_dir()
    if os.path.isdir(modern):
        return modern
    if os.path.isdir(legacy_data_dir()):
        return legacy_data_dir()
    return modern


def hashcat_data_dir(hcat_bin: str = "hashcat") -> str:
    """Where this run's hashcat keeps its potfile and sessions.

    The active ``--profile-dir`` when one is set (hashcat then keeps
    ``hashcat.potfile`` and ``sessions/`` there), otherwise the shared
    per-user directory.
    """
    if _profile_dir:
        return _profile_dir
    return shared_data_dir(hcat_bin)


def default_potfile_path(hcat_bin: str = "hashcat") -> str:
    """The potfile path the installed hashcat would use on its own."""
    return os.path.join(hashcat_data_dir(hcat_bin), _POTFILE_NAME)


def resolve_potfile_setting(
    raw: object,
    *,
    base_dir: str,
    hcat_bin: str = "hashcat",
) -> str:
    """Turn a raw ``hcatPotfilePath`` config value into an absolute path.

    ``""`` stays empty (the "pass no ``--potfile-path``" sentinel) and ``AUTO``
    resolves to hashcat's own location. Anything else is expanded and, if
    relative, anchored to ``base_dir`` -- matching the pre-existing behavior.
    """
    value = (str(raw) if raw is not None else "").strip()
    if value == "":
        return ""
    if value.lower() == AUTO:
        return default_potfile_path(hcat_bin)
    expanded = os.path.expanduser(value)
    if not os.path.isabs(expanded):
        expanded = os.path.join(base_dir, expanded)
    return expanded


class LegacyHome(NamedTuple):
    """What, if anything, is stranded in the pre-7 ``~/.hashcat``."""

    path: str
    potfile_bytes: int
    session_count: int
    other_entries: int

    @property
    def has_content(self) -> bool:
        return (
            self.potfile_bytes > 0 or self.session_count > 0 or self.other_entries > 0
        )


def inspect_legacy_home(hcat_bin: str = "hashcat") -> Optional[LegacyHome]:
    """Summarize ``~/.hashcat``, or return ``None`` if there is nothing there.

    A ``~/.hashcat`` that is a *symlink* onto the current data directory counts
    as nothing: hand-migrating with ``ln -s`` is a reasonable thing to have
    done, and following the link would report the live, in-use potfile and
    sessions as stranded and tell the operator to delete them.
    """
    path = legacy_data_dir()
    if not os.path.isdir(path):
        return None
    if os.path.realpath(path) == os.path.realpath(shared_data_dir(hcat_bin)):
        return None

    potfile_bytes = 0
    session_count = 0
    other_entries = 0
    try:
        entries = sorted(os.listdir(path))
    except OSError:
        return LegacyHome(path, 0, 0, 0)

    for name in entries:
        full = os.path.join(path, name)
        if name == _POTFILE_NAME:
            try:
                potfile_bytes = os.path.getsize(full)
            except OSError:
                potfile_bytes = 0
        elif name == "sessions" and os.path.isdir(full):
            try:
                session_count = len(os.listdir(full))
            except OSError:
                session_count = 0
        else:
            other_entries += 1

    return LegacyHome(path, potfile_bytes, session_count, other_entries)


def legacy_home_warning(hcat_bin: str = "hashcat") -> Optional[str]:
    """Return the operator-facing notice about a stranded ``~/.hashcat``.

    ``None`` when there is nothing to say: no legacy directory, an empty one,
    or a hashcat old enough that the legacy directory is still the real home.
    """
    if shared_data_dir(hcat_bin) == legacy_data_dir():
        return None
    legacy = inspect_legacy_home(hcat_bin)
    if legacy is None or not legacy.has_content:
        return None

    held = []
    if legacy.potfile_bytes > 0:
        held.append(f"{legacy.potfile_bytes / 1_048_576:.1f} MiB potfile")
    if legacy.session_count > 0:
        held.append(f"{legacy.session_count} session(s)")
    if legacy.other_entries > 0:
        held.append(f"{legacy.other_entries} other file(s)")

    return (
        f"[!] Found legacy {legacy.path} (the hashcat <= 6 layout), holding "
        + ", ".join(held)
        + ".\n"
        f"    hashcat now keeps per-user data in {modern_data_dir()}\n"
        f"    and its kernel cache in {modern_cache_dir()}.\n"
        "    Nothing there is being used. Copy it across with:\n"
        "        hate_crack.py --migrate-hashcat-home\n"
        "    then delete the old directory yourself."
    )


class MigrationResult(NamedTuple):
    copied: list[str]
    skipped: list[str]
    source: str
    destination: str


def migrate_legacy_home(
    *, dry_run: bool = False, hcat_bin: str = "hashcat"
) -> MigrationResult:
    """Copy ``~/.hashcat`` contents into hashcat's current data directory.

    Never overwrites and never deletes. A name that already exists at the
    destination is copied alongside it with a ``.from-legacy`` suffix rather
    than merged, because merging two potfiles is a judgement call that belongs
    to the operator, not to a startup helper.

    Always the shared directory, never a ``--profile-dir``: copying
    ``~/.hashcat`` into one engagement's profile is not a migration.
    """
    source = legacy_data_dir()
    destination = shared_data_dir(hcat_bin)
    copied: list[str] = []
    skipped: list[str] = []

    if not os.path.isdir(source):
        return MigrationResult(copied, skipped, source, destination)
    # realpath, not abspath: a hand-migrated `ln -s ~/.local/share/hashcat
    # ~/.hashcat` compares unequal under abspath, and the loop would then walk
    # the destination's own entries and duplicate every one of them onto
    # itself as `<name>.from-legacy`.
    if os.path.realpath(source) == os.path.realpath(destination):
        return MigrationResult(copied, skipped, source, destination)

    try:
        entries = sorted(os.listdir(source))
    except OSError as exc:
        raise OSError(f"Cannot read {source}: {exc}") from exc

    if not dry_run:
        os.makedirs(destination, exist_ok=True)

    for name in entries:
        src = os.path.join(source, name)
        dst = os.path.join(destination, name)
        if os.path.exists(dst):
            dst = dst + ".from-legacy"
            if os.path.exists(dst):
                skipped.append(name)
                continue
        if dry_run:
            copied.append(name)
            continue
        # Stage under a `.partial` name and rename on success. A potfile can be
        # hundreds of MB, so a copy that dies on ENOSPC part-way through would
        # otherwise leave a truncated file sitting at the destination -- and if
        # the destination did not previously exist, that truncated file becomes
        # hashcat's live potfile while this reports only "skipped".
        staged = dst + ".partial"
        try:
            _remove(staged)
            if os.path.isdir(src) and not os.path.islink(src):
                shutil.copytree(src, staged, dirs_exist_ok=False)
            else:
                shutil.copy2(src, staged)
            os.replace(staged, dst)
            copied.append(name)
        except (OSError, shutil.Error):
            _remove(staged)
            skipped.append(name)

    return MigrationResult(copied, skipped, source, destination)


def _remove(path: str) -> None:
    """Best-effort delete of a staging path (never a user's own file)."""
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.lexists(path):
            os.unlink(path)
    except OSError:
        pass
