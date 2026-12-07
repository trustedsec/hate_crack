"""Train a PCFG grammar on the passwords cracked for one hash file.

hashcat's attack mode 4 reads pcfg_cracker ``trainer.py`` output directly, so a
grammar trained on an engagement's cracked passwords can be merged with the
stock ``default-passwords`` ruleset. Everything here is pure except
:func:`run_trainer`, the one subprocess boundary.

PCFG learns from frequency, so the training file carries one line per unique
crack as ``<count> <plaintext>`` (``trainer.py --prefixcount``), where the count
is how many times that hash appears in the original input: one per account for
pwdump, one per duplicate line for a plain list. Plaintexts are copied byte for
byte, ``$HEX[...]`` wrapper included; the trainer decodes those itself.
"""

from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass

__all__ = [
    "TrainPaths",
    "TrainingSet",
    "build_training_set",
    "count_cracked",
    "is_stale",
    "resolve_setting",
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
    the installer, :func:`run_trainer` (added later in this module), writing a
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
