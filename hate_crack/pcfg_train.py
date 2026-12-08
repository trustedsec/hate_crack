"""Train a PCFG grammar on the passwords cracked for one hash file.

hashcat's attack mode 4 reads pcfg_cracker ``trainer.py`` output directly, so a
grammar trained on an engagement's cracked passwords can be merged with the
stock ``default-passwords`` ruleset. Everything here is pure except
:func:`run_trainer`, the one subprocess boundary (it also owns the grammar
directory's atomic install).

PCFG learns from frequency, so the training file carries one line per unique
crack as ``<count> <plaintext>`` (``trainer.py --prefixcount``), where the count
is how many times that hash appears in the original input: one per account for
pwdump, one per duplicate line for a plain list. Plaintexts are copied byte for
byte, ``$HEX[...]`` wrapper included; the trainer decodes those itself.
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass

__all__ = [
    "TRAIN_TIMEOUT_SECONDS",
    "TrainPaths",
    "TrainerError",
    "TrainingSet",
    "build_training_set",
    "count_cracked",
    "is_stale",
    "resolve_setting",
    "run_trainer",
]


@dataclass(frozen=True)
class TrainPaths:
    """Where one hash file's grammar, training file and trainer log live."""

    grammar: str
    training: str
    log: str

    @classmethod
    def for_hashfile(cls, hash_file: str) -> TrainPaths:
        return cls(
            hash_file + ".pcfg", hash_file + ".pcfg.train", hash_file + ".pcfg.log"
        )


@dataclass(frozen=True)
class TrainingSet:
    """What :func:`build_training_set` wrote: unique cracks, summed weights,
    and outfile lines it could not parse."""

    cracked: int
    accounts: int
    malformed: int


def _cracked_pairs(cracked_path: str) -> tuple[dict[bytes, bytes], int]:
    """Unique ``hash key -> plaintext`` from a hashcat outfile, plus a count of
    lines that are not ``key:plaintext``.

    The plaintext is the last colon field: hash components (NetNTLM, Kerberos)
    embed colons, and hashcat hex-wraps a plaintext that contains one.
    """
    pairs: dict[bytes, bytes] = {}
    malformed = 0
    try:
        fh = open(cracked_path, "rb")
    except FileNotFoundError:
        return pairs, 0
    with fh:
        for raw in fh:
            line = raw.rstrip(b"\r\n")
            if not line:
                continue
            key, colon, plain = line.rpartition(b":")
            if not colon or not key or not plain:
                malformed += 1
                continue
            pairs.setdefault(key, plain)
    return pairs, malformed


def count_cracked(cracked_path: str) -> int:
    """Unique, well-formed cracks in *cracked_path*; 0 when it is missing."""
    return len(_cracked_pairs(cracked_path)[0])


def _hash_counts(
    weight_source: str, field: int | None, wanted: set[bytes]
) -> Counter[bytes]:
    """How often each hash in *wanted* appears in the original input.

    With *field* set (1-based colon field: 4 for pwdump, 2 for ``user:hash``)
    the values are lowercased, since those fields are always hex NT hashes, so
    *wanted* must already be lowercased. Without it, whole lines are counted
    verbatim. Lines not in *wanted* are never stored, so memory scales with the
    number of cracks rather than the size of the input.
    """
    counts: Counter[bytes] = Counter()
    try:
        fh = open(weight_source, "rb")
    except FileNotFoundError:
        return counts
    with fh:
        for raw in fh:
            line = raw.rstrip(b"\r\n")
            if not line:
                continue
            if field is None:
                if line in wanted:
                    counts[line] += 1
                continue
            parts = line.split(b":")
            if len(parts) >= field:
                value = parts[field - 1].lower()
                if value in wanted:
                    counts[value] += 1
    return counts


def build_training_set(
    cracked_path: str,
    weight_source: str,
    out_path: str,
    field: int | None = None,
) -> TrainingSet:
    """Write a ``--prefixcount`` training file for ``trainer.py``.

    Every unique crack is written once with its weight; a crack whose hash is
    not found in *weight_source* still weighs 1 and is never dropped. The file
    is created ``0600`` because it holds plaintexts.
    """
    pairs, malformed = _cracked_pairs(cracked_path)
    wanted = {key.lower() if field is not None else key for key in pairs}
    counts = _hash_counts(weight_source, field, wanted)
    accounts = 0
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out:
        for key, plain in pairs.items():
            lookup = key.lower() if field is not None else key
            weight = max(1, counts.get(lookup, 0))
            accounts += weight
            out.write(b"%d " % weight + plain + b"\n")
    os.chmod(out_path, 0o600)
    return TrainingSet(cracked=len(pairs), accounts=accounts, malformed=malformed)


def is_stale(cracked_path: str, grammar_dir: str) -> bool:
    """True when there is no grammar yet, or the cracked file changed after it.

    The grammar directory's mtime is taken as its install time. This relies on
    the installer, :func:`run_trainer`, writing a
    fresh directory and renaming it into place, then touching it. A grammar
    edited in place would not be noticed.
    """
    if not os.path.isdir(grammar_dir):
        return True
    try:
        cracked_mtime = os.path.getmtime(cracked_path)
    except OSError:
        return False
    return cracked_mtime > os.path.getmtime(grammar_dir)


def resolve_setting(
    name: str,
    value: object,
    default: int,
    minimum: int,
    maximum: int | None = None,
) -> tuple[int, str | None]:
    """Range-check an integer setting: ``(value, None)`` when valid, else
    ``(default, warning)`` naming the key and its allowed range."""
    # One inline condition, not a precomputed flag, so the type checker can
    # narrow ``value`` to int on the return below.
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= minimum
        and (maximum is None or value <= maximum)
    ):
        return value, None
    bounds = f"{minimum}-{maximum}" if maximum is not None else f"{minimum} or greater"
    return default, f"[!] {name} must be {bounds}; got {value!r}. Using {default}."


# trainer.py runs about 10k passwords a second, so this ceiling is roughly
# 18M unique cracks -- far beyond an engagement -- and exists only so a wedged
# trainer cannot hang the session.
TRAIN_TIMEOUT_SECONDS = 30 * 60
_LOG_TAIL_LINES = 10


class TrainerError(RuntimeError):
    """trainer.py did not produce a grammar; the message says why."""


def _log_tail(log_path: str) -> str:
    try:
        with open(log_path, "rb") as fh:
            lines = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return ""
    tail = [line for line in lines if line.strip()][-_LOG_TAIL_LINES:]
    return ("\n" + "\n".join(tail)) if tail else ""


def _remove_stray(grammar_dir: str) -> None:
    """Delete tmp/old directories a crashed or interrupted run left behind."""
    pattern = glob.escape(grammar_dir)
    for path in glob.glob(pattern + ".tmp-*") + glob.glob(pattern + ".old-*"):
        shutil.rmtree(path, ignore_errors=True)


def _install(tmp_dir: str, grammar_dir: str) -> None:
    """Swap *tmp_dir* into place as *grammar_dir*.

    POSIX rename cannot replace a non-empty directory, so the old grammar is
    renamed aside first. A crash between the two renames leaves no grammar,
    which only means the next run retrains.
    """
    old = None
    if os.path.lexists(grammar_dir):
        old = f"{grammar_dir}.old-{os.getpid()}"
        os.rename(grammar_dir, old)
    try:
        os.rename(tmp_dir, grammar_dir)
    except OSError:
        if old:
            os.rename(old, grammar_dir)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    if old:
        shutil.rmtree(old, ignore_errors=True)
    os.utime(grammar_dir)


def _kill(proc: subprocess.Popen) -> None:
    proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def run_trainer(
    trainer_script: str,
    training_path: str,
    grammar_dir: str,
    log_path: str,
    *,
    timeout: int = TRAIN_TIMEOUT_SECONDS,
) -> None:
    """Train *training_path* into *grammar_dir* with pcfg_cracker's trainer.py.

    - ``--rule`` is an absolute path: trainer.py joins it onto its own
      ``Rules/`` directory, and an absolute path is the only way to keep a
      grammar full of plaintexts out of the tool install.
    - ``--encoding utf-8`` and ``stdin=DEVNULL``: without chardet the trainer
      asks an interactive question and, at EOF, spins forever.
    - ``-W ignore``: its banner raises SyntaxWarnings on current Python.
    - trainer.py exits 0 when it gives up, so success is judged by
      ``Grammar/grammar.txt`` existing, not by the exit status alone.

    Raises :class:`TrainerError` on failure, leaving any existing grammar in
    place. ``KeyboardInterrupt`` kills the trainer, cleans up, and propagates.
    """
    grammar_dir = os.path.abspath(grammar_dir)
    _remove_stray(grammar_dir)
    tmp_dir = f"{grammar_dir}.tmp-{os.getpid()}"
    cmd = [
        sys.executable,
        "-W",
        "ignore",
        trainer_script,
        "--training",
        os.path.abspath(training_path),
        "--rule",
        tmp_dir,
        "--encoding",
        "utf-8",
        "--prefixcount",
    ]
    try:
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    except OSError as exc:
        raise TrainerError(f"cannot open trainer log {log_path}: {exc}") from exc
    with os.fdopen(fd, "wb") as log:
        try:
            # O_CREAT's mode does not apply to a log that already exists.
            os.fchmod(fd, 0o600)
            # umask keeps everything the trainer writes private from the
            # moment it exists; the grammar holds plaintexts.
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                cwd=os.path.dirname(grammar_dir),
                umask=0o077,
            )
        except OSError as exc:
            raise TrainerError(f"cannot start trainer.py: {exc}") from exc
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill(proc)
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise TrainerError(
                f"trainer.py timed out after {timeout}s" + _log_tail(log_path)
            ) from None
        except BaseException:
            _kill(proc)
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise
    if returncode != 0 or not os.path.isfile(
        os.path.join(tmp_dir, "Grammar", "grammar.txt")
    ):
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise TrainerError(
            f"trainer.py exited {returncode} without a grammar" + _log_tail(log_path)
        )
    try:
        os.chmod(tmp_dir, 0o700)
        _install(tmp_dir, grammar_dir)
    except OSError as exc:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise TrainerError(f"cannot install grammar {grammar_dir}: {exc}") from exc
