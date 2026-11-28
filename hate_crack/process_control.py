"""Stop child processes in a way that lets them clean up first.

hashcat (since ``5b7c6c6e``, v8.0.0-198) treats SIGTERM as a request to
abort: it writes its restore point, flushes the outfile and potfile, and exits
2. SIGKILL, which hate_crack used to send on ctrl-C, gives it no chance to. On
older builds SIGTERM has its default action and ends hashcat at once -- no
worse than SIGKILL -- so no capability probe is needed.

hashcat installs no SIGINT handler, and the terminal delivers ctrl-C to the
whole foreground process group, so hashcat would die of SIGINT before
hate_crack's own ``KeyboardInterrupt`` handler ran. :func:`child_ignores_sigint`
starts it with SIGINT ignored -- an ignored disposition survives ``exec`` --
so ctrl-C reaches only hate_crack, which then sends the SIGTERM. hashcat stays
in the terminal's process group, so its ``s``/``p``/``b``/``q`` keys keep
working.
"""

import contextlib
import signal
import subprocess  # nosec B404 - only signals processes hate_crack itself started
import threading
from typing import Any, Iterator

# How long hashcat gets to write its restore point before SIGKILL. Measured
# exits after SIGTERM took 0.3-3.2 s on a Metal device.
TERMINATE_GRACE_S = 10.0


@contextlib.contextmanager
def child_ignores_sigint() -> Iterator[None]:
    """Spawn children inside this block with SIGINT ignored.

    ``signal.signal`` works only on the main thread; elsewhere this is a
    no-op and the child keeps the old behaviour. A ctrl-C pressed during the
    spawn itself is lost. For a pipe attack the companion generator, spawned
    outside this block, still dies of that SIGINT, so hashcat reads EOF and
    exits 1 without ``interrupted`` set; generator attacks pass no coverage
    spec, so only an advisory run-log row results.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(
            signal.SIGINT, previous if previous is not None else signal.SIG_DFL
        )


def stop_process(proc: Any, grace: float = TERMINATE_GRACE_S) -> None:
    """SIGTERM ``proc``, then SIGKILL it if it is still running after ``grace`` s.

    A second ctrl-C during the grace period kills it at once instead of
    escaping the caller's interrupt handler. A process that has already gone
    is not an error. Does not reap after SIGKILL, matching the bare ``kill()``
    this replaces.
    """
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=grace)
        return
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        pass
    with contextlib.suppress(OSError):
        proc.kill()
