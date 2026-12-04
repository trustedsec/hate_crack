import contextlib
import glob
import logging
import os
import readline
import sys
import termios
from collections.abc import Callable, Iterator
from typing import Optional

# Tab and semicolon split one path token from the next.
#
# Deliberately NOT including " ": every prompt that installs a completer takes
# one path (or comma-separated paths), never whitespace-separated ones, and
# paths contain spaces ("/Volumes/2TB NVME/Passwords"). With a space as a
# delimiter readline hands the completer only the text after the last space,
# so the rest of such a path never completes.
#
# Deliberately NOT including "\n" either: libedit on macOS mistracks the cursor
# when newline is a completer delimiter and the prompt contains an embedded
# newline (26+ input locations here do), which breaks backspace during
# completion. See https://github.com/python/cpython/issues/117447
COMPLETER_DELIMS = "\t;"


def using_libedit() -> bool:
    """True when Python's readline is backed by libedit rather than GNU readline.

    macOS ships libedit, which needs a different key-binding syntax. ``backend``
    exists on 3.13+; the docstring sniff is the historical fallback.
    """
    backend = getattr(readline, "backend", None)
    if backend is not None:
        return backend == "editline"
    return "libedit" in (readline.__doc__ or "")


def configure_completion(completer, display_matches_hook=None) -> None:
    """Install *completer* and bind Tab to it.

    The two backends need different bind syntax and the wrong one is silently
    ignored, so pick by backend rather than firing both and hoping: an
    unbound Tab inserts a literal tab instead of completing, which looks like
    "tab completion is broken" with nothing logged.
    """
    readline.set_completer_delims(COMPLETER_DELIMS)
    libedit = using_libedit()
    if libedit:
        bind = "bind ^I rl_complete"
    else:
        bind = "tab: complete"
        # GNU readline only -- libedit has no "set" command, and asking it
        # anyway is how the old code ended up swallowing every bind error.
        # Suppresses "Display all 312 possibilities?" -- callers print their
        # own listings.
        readline.parse_and_bind("set completion-query-items -1")
    if display_matches_hook is not None and hasattr(
        readline, "set_completion_display_matches_hook"
    ):
        readline.set_completion_display_matches_hook(display_matches_hook)
    readline.parse_and_bind(bind)
    readline.set_completer(completer)


def make_path_completer(
    base_dir: Optional[str],
    *,
    file_filter: Optional[str] = None,
    recurse: bool = False,
) -> Callable[[str, int], Optional[str]]:
    """Return a readline completer for a filesystem path prompt.

    ``base_dir`` is the completion anchor and is **required** (pass ``None``
    for a cwd-rooted prompt such as an output file). Making it a positional
    argument with no default is deliberate: four inline copies of this logic
    each defaulted an absent anchor to the current directory, so a wordlist or
    rule prompt that forgot its library silently completed nothing useful --
    the bug behind combipow (menu 19), the rule analyzer (menu 25), and the
    table attack (menu 29). One seam, one place the anchor is chosen.

    A typed absolute, ``./``, ``../`` or ``~`` path escapes the anchor and
    completes against the filesystem directly, matching the behaviour the
    copies all shared. ``file_filter`` (e.g. ``".rule"``) limits *files* to
    that suffix while always offering directories, so the rule picker's
    ``*.rule`` filter folds in without a bespoke completer.

    ``recurse`` makes a **bare** typed prefix (no ``/``, ``~``, ``./`` or
    ``../``) also match inside subdirectories, so a name like ``prepend_s``
    completes to ``hybrid/prepend_s.rule``. It is opt-in and used only by the
    rule-file pickers, whose library is small and nests rules in folders like
    ``hybrid/``. The wordlist/table/combipow pickers stay one level deep on
    purpose: a wordlist corpus can be tens of gigabytes across many
    directories, and a recursive glob there would stall the prompt. Empty
    input always lists the top level only -- recursing an empty prefix would
    dump the entire tree.
    """

    def completer(text: str, state: int) -> Optional[str]:
        if not text:
            pattern = os.path.join(base_dir, "*") if base_dir else "./*"
            matches = glob.glob(pattern)
        else:
            expanded = os.path.expanduser(text)
            if expanded.startswith(("/", "./", "../", "~")):
                matches = glob.glob(expanded + "*")
            elif base_dir and recurse:
                # ``**`` matches zero or more directories, so this one glob
                # covers both the top level and any nested match.
                matches = glob.glob(
                    os.path.join(base_dir, "**", expanded + "*"), recursive=True
                )
            elif base_dir:
                matches = glob.glob(os.path.join(base_dir, expanded + "*"))
            else:
                matches = glob.glob("./" + expanded + "*")
                matches = [m[2:] if m.startswith("./") else m for m in matches]
        matches = [m + "/" if os.path.isdir(m) else m for m in matches]
        if file_filter:
            matches = [m for m in matches if m.endswith("/") or m.endswith(file_filter)]
        try:
            return matches[state]
        except IndexError:
            return None

    return completer


@contextlib.contextmanager
def path_completion(
    base_dir: Optional[str],
    *,
    file_filter: Optional[str] = None,
    recurse: bool = False,
    display_hook=None,
) -> Iterator[None]:
    """Install the canonical path completer for the duration of the block.

    Binds Tab to a :func:`make_path_completer` for ``base_dir`` and always
    clears the completer on the way out, so a stale file-path completer never
    leaks into the next (numeric or y/n) prompt -- even when the body raises.

    ``recurse`` is forwarded to :func:`make_path_completer`; see there for why
    only the rule-file pickers opt in.
    """
    configure_completion(
        make_path_completer(base_dir, file_filter=file_filter, recurse=recurse),
        display_matches_hook=display_hook,
    )
    try:
        yield
    finally:
        readline.set_completer(None)


def read_line(prompt: str = "") -> str:
    """``input(prompt)``, except the line editor only ever sees the last line.

    libedit measures a prompt containing a newline as one long line, so it
    places the editable text after the *whole* prompt's width: a long
    multi-line prompt is soft-wrapped mid-line, and every redraw -- typing,
    backspace, a Tab completion -- lands at the wrong column. Writing the
    leading lines ourselves keeps the screen byte-identical while handing
    readline a prompt it can measure. Resolves ``input`` at call time so
    tests that patch ``builtins.input`` still land.
    """
    head, newline, tail = prompt.rpartition("\n")
    if newline:
        sys.stdout.write(head + newline)
        sys.stdout.flush()
    return input(tail)


def prompt_int(
    prompt: str,
    default: Optional[int] = None,
    minimum: Optional[int] = None,
) -> Optional[int]:
    """Ask for an integer, re-asking until one arrives. ``None`` means cancel.

    Exists because ``int(input(...))`` scattered through the attack handlers
    turns a single mistyped character into a ValueError traceback that exits
    hate_crack -- in OMEN's case not even at the prompt, but several prompts
    later, discarding the model and rule selections the user had just made.

    *default* is returned for empty input; without one, empty re-asks. ``q``
    and EOF cancel, so a caller can abort its attack the same way every other
    picker here does.
    """
    while True:
        try:
            raw = read_line(prompt).strip()
        except EOFError:
            return None
        if raw.lower() == "q":
            return None
        if not raw:
            if default is not None:
                return default
            print("\t[!] Enter a number.")
            continue
        try:
            value = int(raw)
        except ValueError:
            print(f"\t[!] Not a number: {raw}")
            continue
        if minimum is not None and value < minimum:
            print(f"\t[!] Must be {minimum} or greater.")
            continue
        return value


def orig_cwd() -> str:
    """Return the caller's original working directory.

    When invoked via the bash shim (``uv run --directory``), the process CWD
    is the install directory, not where the user ran the command.
    ``HATE_CRACK_ORIG_CWD`` preserves the real CWD so that output files
    (e.g. ``.out``, ``.nt``) are created next to the hashfile the user specified.
    """
    return os.environ.get("HATE_CRACK_ORIG_CWD") or os.getcwd()


def resolve_path(value: Optional[str]) -> Optional[str]:
    """Expand user and return an absolute path, or None.

    When invoked via the bash shim (``uv run --directory``), the working
    directory is changed to the repo root before Python starts.
    ``HATE_CRACK_ORIG_CWD`` preserves the caller's real working directory
    so that relative paths on the command line resolve correctly.
    """
    if not value:
        return None
    value = os.path.expanduser(value)
    if os.path.isabs(value):
        return value
    orig_cwd = os.environ.get("HATE_CRACK_ORIG_CWD")
    if orig_cwd:
        return os.path.normpath(os.path.join(orig_cwd, value))
    return os.path.abspath(value)


def add_common_args(parser) -> None:
    pass  # All config items are now set via config file only


def setup_logging(logger: logging.Logger, hate_path: str, debug_mode: bool) -> None:
    if not debug_mode:
        return
    logger.setLevel(logging.DEBUG)
    # Debug logs go to stderr by default (no log file side effects).
    has_stream = any(
        isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
        for h in logger.handlers
    )
    if not has_stream:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        )
        logger.addHandler(stream_handler)
    # Show HTTP requests made by the requests/urllib3 library.
    debug_handler = logging.StreamHandler(sys.stderr)
    debug_handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    urllib3_logger = logging.getLogger("urllib3")
    urllib3_logger.setLevel(logging.DEBUG)
    urllib3_logger.addHandler(debug_handler)


@contextlib.contextmanager
def choice_history(choices: list[tuple[str, str]] | None) -> Iterator[None]:
    """Make Up/Down walk ``choices`` for one ``input()``, then restore history.

    The plain and rich backends read with ``input()``, where arrows are
    readline history; this is how their list prompts get arrow keys. Keys are
    added in list order, so Up starts at the last one.
    """
    if not choices:
        yield
        return
    saved = [
        readline.get_history_item(i)
        for i in range(1, readline.get_current_history_length() + 1)
    ]
    readline.clear_history()
    for key, _label in choices:
        readline.add_history(key)
    try:
        yield
    finally:
        readline.clear_history()
        for item in saved:
            if item is not None:
                readline.add_history(item)


@contextlib.contextmanager
def preserve_tty(fd: int | None = None) -> Iterator[None]:
    """Restore the terminal mode on exit, whatever the child did to it.

    hashcat switches the tty to non-canonical, no-echo mode for its keypress
    menu and puts it back only on a clean exit. hate_crack now stops hashcat
    with SIGTERM, a clean exit on v8.0.0-198+ that restores the tty itself, so
    this remains the guard for older builds and for the SIGKILL sent after the
    grace period. Snapshotting here and restoring in ``finally`` covers every
    exit path.

    ``TCSAFLUSH`` also discards anything typed while the child owned the tty
    (its ``q``/``s``/``p`` menu keys), which would otherwise land in the next
    prompt. Quietly does nothing when ``fd`` is not a terminal, and a failed
    restore never masks the body's own exception.
    """
    saved = None
    if fd is None:
        try:
            fd = sys.stdin.fileno()
        except (AttributeError, OSError, ValueError):
            fd = None
    if fd is not None:
        try:
            saved = termios.tcgetattr(fd)
        except (termios.error, OSError, ValueError):
            saved = None
    try:
        yield
    finally:
        if saved is not None and fd is not None:
            try:
                termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
            except (termios.error, OSError, ValueError):
                pass
