"""Ask hashcat how long a command would run, before running it.

``--progress-only`` makes hashcat benchmark the real attack briefly and exit;
with ``--status-json`` it prints ``estimated_runtime`` (milliseconds) for the
whole attack. Builds before that field existed print the JSON without it,
which reads as "no estimate" here, so callers fall back to their own
arithmetic. No UI and no hate_crack globals: the caller decides what an
estimate means.
"""

from __future__ import annotations

import json
import re
import subprocess  # nosec B404 - hashcat is an expected local binary
from collections.abc import Sequence

from hate_crack import hashcat_paths

PROBE_FLAGS: tuple[str, ...] = ("--progress-only", "--status-json", "--quiet")

# The JSON can arrive glued to a status message on the same line
# ("Initialized backend devices{ ...") when --quiet is not honoured.
_JSON_START = re.compile(r'\{\s*"devices"')
_DECODER = json.JSONDecoder()


def supports_eta(hcat_bin: str) -> bool:
    """True when *hcat_bin* has both ``--progress-only`` and ``--status-json``."""
    return hashcat_paths.help_mentions(
        hcat_bin, r"--progress-only\b"
    ) and hashcat_paths.help_mentions(hcat_bin, r"--status-json\b")


def parse_estimated_runtime(stdout: str) -> float | None:
    """Seconds from the first ``estimated_runtime`` in *stdout*, or None."""
    for line in stdout.splitlines():
        match = _JSON_START.search(line)
        if match is None:
            continue
        try:
            data, _ = _DECODER.raw_decode(line, match.start())
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        value = data.get("estimated_runtime")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        if value < 0:
            continue
        return value / 1000.0
    return None


def estimate_runtime(cmd: Sequence[str], *, timeout: float = 300) -> float | None:
    """hashcat's estimate, in seconds, for running *cmd*; None if unknown.

    *cmd* is the exact command the attack would run. ``--progress-only``
    writes no session files, so reusing the command's ``--session`` name does
    not disturb that session's restore point or log (verified on
    v8.0.0-255). Any failure -- non-zero exit, timeout, missing binary, no
    usable JSON -- is None.
    """
    try:
        proc = subprocess.run(  # nosec B603 - argv list, no shell
            [*cmd, *PROBE_FLAGS],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return parse_estimated_runtime(proc.stdout or "")
