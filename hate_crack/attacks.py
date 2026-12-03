import glob
import os
import readline
from collections.abc import Callable
from typing import Any

from hate_crack import notify as _notify
from hate_crack import pcfg_native
from hate_crack import mask_rules
from hate_crack import rule_concat
from hate_crack import tokenmask
from hate_crack import association
from hate_crack import table_attack
from hate_crack.pipal_hints import pipal_hint_words
from hate_crack.ui import get_ui
from hate_crack.api import (
    download_all_hashmob_archives,
    download_hashmob_archive,
    download_hashmob_combined_left,
    download_hashmob_masks,
    download_hashmob_rules,
    download_hashmob_wordlists,
    list_hashmob_archives,
    list_hashmob_combined_left,
    weakpass_wordlist_menu,
)
from hate_crack.cli import configure_completion, prompt_int
from hate_crack.formatting import print_multicolumn_list
from hate_crack.hashcat_paths import hashcat_major_version
from hate_crack.llm import clean_research_field
from hate_crack.menu import interactive_menu


def _configure_readline(completer):
    configure_completion(completer)


def _as_path_list(result) -> list[str]:
    """Normalise a ``select_file_with_autocomplete`` result to a list of paths.

    That helper returns a str, "" or a list depending on ``allow_multiple`` and
    whether the input happened to contain a comma; callers that want "all the
    paths the user named" should not have to care which.
    """
    if isinstance(result, list):
        return [p.strip() for p in result if p and p.strip()]
    if isinstance(result, str):
        return [p.strip() for p in result.split(",") if p.strip()]
    return []


def _entry_choices(entries: list[str]) -> list[tuple[str, str]]:
    """``"N) label"`` grid rows as ``(key, label)`` pairs for ``ask(choices=)``."""
    return [(k, v) for k, _, v in (e.partition(") ") for e in entries)]


# The letter options the training pickers print beneath their grids.
_PATH_OR_CANCEL = [("p", "Enter a custom path"), ("q", "Cancel")]


def _select_rules(ctx) -> list[str] | None:
    """Prompt user to select rules. Returns list of rule chain strings, or None if cancelled."""
    rule_choice = None
    selected_rules = []

    rules_dir = ctx.rulesDirectory
    rule_files = ctx.list_rule_files(rules_dir)
    if not rule_files:
        download_rules = (
            get_ui()
            .ask("\nNo rules found. Download rules from Hashmob now? (Y/n): ")
            .strip()
            .lower()
        )
        if download_rules in ("", "y", "yes"):
            download_hashmob_rules(print_fn=print, rules_dir=rules_dir)
            rule_files = ctx.list_rule_files(rules_dir)

    if not rule_files:
        get_ui().say("No rules available. Proceeding without rules.")
        return [""]

    get_ui().say("\nWhich rule(s) would you like to run?")
    rule_entries = ["0) To run without any rules"]
    rule_entries.extend([f"{i}) {file}" for i, file in enumerate(rule_files, start=1)])
    rule_entries.append("98) YOLO...run all of the rules")
    rule_entries.append("99) Back to Main Menu")
    max_rule_len = max((len(e) for e in rule_entries), default=26)
    rule_choices = _entry_choices(rule_entries)
    print_multicolumn_list(
        "Available Rules",
        rule_entries,
        min_col_width=max_rule_len,
        max_col_width=max_rule_len,
    )

    example_line = ""
    if len(rule_files) >= 2:
        example_line = (
            f"For example 1+1 will run {rule_files[0]} chained twice, 1,2 would run "
            f"{rule_files[0]} and then {rule_files[1]} sequentially, and 1&2 runs "
            "both as one list (rule counts add instead of multiply).\n"
        )
    elif len(rule_files) == 1:
        example_line = f"For example 1+1 will run {rule_files[0]} chained twice.\n"

    while rule_choice is None:
        raw_choice = get_ui().ask(
            "Enter Comma separated list of rules you would like to run. To run rules chained use the + symbol, or & to join them into one list.\n"
            f"{example_line}"
            "Choose wisely: ",
            choices=rule_choices,
        )
        if raw_choice.strip() == "99":
            return None
        if raw_choice != "":
            tokens = raw_choice.split(",")
            expanded = []
            for tok in tokens:
                tok = tok.strip()
                if "+" not in tok and "-" in tok:
                    parts = tok.split("-", 1)
                    try:
                        start, end = int(parts[0]), int(parts[1])
                        if start <= end:
                            expanded.extend(str(i) for i in range(start, end + 1))
                            continue
                    except ValueError:
                        pass
                expanded.append(tok)
            rule_choice = expanded

    if "99" in rule_choice:
        return None
    if "98" in rule_choice:
        for rule in rule_files:
            selected_rules.append(f"-r {os.path.join(rules_dir, rule)}")
    elif "0" in rule_choice:
        selected_rules = [""]
    else:
        concat_fallback_warned = False
        for choice in rule_choice:
            if "&" in choice:
                if "+" in choice:
                    get_ui().warn(
                        f"[!] Skipping {choice}: it uses both + and &; use one."
                    )
                    continue
                paths = []
                ignored = []
                for rule in choice.split("&"):
                    if not rule.strip():
                        continue
                    try:
                        index = int(rule)
                    except ValueError:
                        index = 0
                    if 1 <= index <= len(rule_files):
                        paths.append(os.path.join(rules_dir, rule_files[index - 1]))
                    else:
                        ignored.append(rule)
                if ignored:
                    pieces = ", ".join(repr(piece) for piece in ignored)
                    get_ui().warn(
                        f"[!] Ignoring {pieces} in {choice}: not a listed rule number."
                    )
                if not paths:
                    continue
                supported = rule_concat.supports_rules_concat(ctx.hcatBin)
                if not supported and len(paths) > 1 and not concat_fallback_warned:
                    get_ui().warn(
                        "[!] This hashcat has no --rules-concat; running the "
                        "&-joined rule files one after another instead."
                    )
                    concat_fallback_warned = True
                selected_rules.extend(rule_concat.chains_for(paths, supported))
                continue
            if "+" in choice:
                combined_choice = ""
                choices = choice.split("+")
                for rule in choices:
                    try:
                        rule_path = os.path.join(rules_dir, rule_files[int(rule) - 1])
                        combined_choice = f"{combined_choice} -r {rule_path}"
                    except Exception:
                        continue
                selected_rules.append(combined_choice)
            else:
                try:
                    rule_path = os.path.join(rules_dir, rule_files[int(choice) - 1])
                    selected_rules.append(f"-r {rule_path}")
                except (IndexError, ValueError):
                    continue

    return selected_rules


def quick_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Quick Crack")
    wordlist_choice = None
    list_dir = ctx.hcatWordlists
    default_dir = ctx.hcatOptimizedWordlists

    wordlist_entries_meta = ctx.list_wordlist_entries(list_dir)
    # A trailing "/" is the marker, matching how the tab-completers already
    # render a directory. Colour is applied by print_multicolumn_list, which
    # pads on visible width; putting an escape sequence in the string here
    # would break its ljust() and its truncation.
    wordlist_entries = [
        f"{i}) {entry.name}/" if entry.is_dir else f"{i}) {entry.name}"
        for i, entry in enumerate(wordlist_entries_meta, start=1)
    ]
    entry_styles = [
        "\033[36m" if entry.is_dir else None for entry in wordlist_entries_meta
    ]
    max_entry_len = max((len(e) for e in wordlist_entries), default=24)
    wordlist_choices = _entry_choices(wordlist_entries)
    print_multicolumn_list(
        "Wordlists (entries ending in / are directories: hashcat reads every file inside)",
        wordlist_entries,
        min_col_width=max_entry_len,
        max_col_width=max_entry_len,
        styles=entry_styles,
    )

    def path_completer(text, state):
        base = list_dir
        if not text:
            pattern = os.path.join(base, "*")
            matches = glob.glob(pattern)
        else:
            text = os.path.expanduser(text)
            if text.startswith(("/", "./", "../", "~")):
                matches = glob.glob(text + "*")
            else:
                pattern = os.path.join(base, text + "*")
                matches = glob.glob(pattern)
        matches = [m + "/" if os.path.isdir(m) else m for m in matches]
        try:
            return matches[state]
        except IndexError:
            return None

    _configure_readline(path_completer)

    while wordlist_choice is None:
        try:
            raw_choice = get_ui().ask(
                "\nEnter path of wordlist or wordlist directory (tab to autocomplete).\n"
                f"Press Enter for default wordlist directory [{default_dir}]: ",
                choices=wordlist_choices,
            )
            raw_choice = raw_choice.strip()
            if raw_choice == "":
                wordlist_choice = default_dir
            elif raw_choice.isdigit() and 1 <= int(raw_choice) <= len(
                wordlist_entries_meta
            ):
                chosen = os.path.join(
                    list_dir, wordlist_entries_meta[int(raw_choice) - 1].name
                )
                if os.path.exists(chosen):
                    wordlist_choice = chosen
                    get_ui().say(str(wordlist_choice))
            elif os.path.exists(raw_choice):
                wordlist_choice = raw_choice
            else:
                wordlist_choice = None
                get_ui().say("Please enter a valid wordlist or wordlist directory.")
        except ValueError:
            get_ui().say("Please enter a valid number.")
    readline.set_completer(None)

    selected_rules = _select_rules(ctx)
    if selected_rules is None:
        return

    # A directory selection becomes the wordlists inside it here, once, so the
    # up-front prompt and every chain's run agree on what is being attacked.
    # hashcat reads exactly these files when handed the directory itself, so
    # the candidates are unchanged -- but a directory has no fingerprint, and
    # coverage keyed on one that cannot be computed records nothing. See
    # hate_crack.main._expand_wordlist_dirs.
    wordlists = ctx._expand_wordlist_dirs(wordlist_choice)

    # Primed once, up front, against the combined coverage across every
    # selected rule file -- so the "skip already-covered ground?" prompt (if
    # any) reflects the whole batch and fires before any hashcat invocation,
    # not just the first chain's own numbers. See
    # hate_crack.main._prime_coverage_decision / _apply_coverage.
    coverage_decision = ctx._prime_coverage_decision(
        ctx.hcatHashFile, selected_rules, wordlists, "Quick Crack"
    )
    for chain in selected_rules:
        ctx.hcatQuickDictionary(
            ctx.hcatHashType,
            ctx.hcatHashFile,
            chain,
            wordlists,
            attack_name="Quick Crack",
            coverage_decision=coverage_decision,
        )


def loopback_attack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Loopback")
    empty_wordlist = os.path.join(ctx.hcatWordlists, "empty.txt")
    os.makedirs(ctx.hcatWordlists, exist_ok=True)
    if not os.path.exists(empty_wordlist):
        with open(empty_wordlist, "w"):
            pass

    get_ui().say(f"\nUsing loopback attack with wordlist: {empty_wordlist}")

    selected_rules = _select_rules(ctx)
    if selected_rules is None:
        return

    # Primed once, up front, against the combined coverage across every
    # selected rule file -- so the "skip already-covered ground?" prompt (if
    # any) reflects the whole batch and fires before any hashcat invocation,
    # not just the first chain's own numbers. See
    # hate_crack.main._prime_coverage_decision / _apply_coverage.
    coverage_decision = ctx._prime_coverage_decision(
        ctx.hcatHashFile,
        selected_rules,
        empty_wordlist,
        "Loopback",
        loopback=True,
    )
    for chain in selected_rules:
        ctx.hcatQuickDictionary(
            ctx.hcatHashType,
            ctx.hcatHashFile,
            chain,
            empty_wordlist,
            loopback=True,
            attack_name="Loopback",
            coverage_decision=coverage_decision,
        )


def _extensive_pipal_hints(ctx: Any) -> None:
    """Optional Extensive stage: PCFG Hints seeded from Pipal's basewords.

    Runs only where it can work unattended -- hashcat's native PCFG engine and a
    configured Pipal -- and is skipped silently otherwise, so it never changes
    what Extensive does on an install without them.
    """
    if ctx.pcfg_engine() != "native" or not os.path.isfile(ctx.pipalPath or ""):
        return
    words = pipal_hint_words(ctx)
    if words:
        ctx.hcatPCFGHints(ctx.hcatHashType, ctx.hcatHashFile, hintwords=words)


def extensive_crack(ctx: Any) -> None:
    # Orchestrator attack: chains ~14 primitives. We suppress each primitive's
    # own notifications and fire exactly one "Extensive Crack complete" at the
    # end with the aggregate delta. This both prevents notification spam and
    # gives the user an actually-useful summary.
    _notify.prompt_notify_for_attack("Extensive Crack")
    out_path = ctx.hcatHashFile + ".out"
    cracked_before = ctx.lineCount(out_path) if os.path.exists(out_path) else 0
    with _notify.suppressed_notifications():
        ctx.hcatBruteForce(ctx.hcatHashType, ctx.hcatHashFile, "1", "7")
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatBruteCount)
        ctx.hcatDictionary(ctx.hcatHashType, ctx.hcatHashFile)
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatDictionaryCount)
        hcatTargetTime = 4 * 60 * 60
        ctx.hcatTopMask(ctx.hcatHashType, ctx.hcatHashFile, hcatTargetTime)
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatMaskCount)
        ctx.hcatFingerprint(
            ctx.hcatHashType,
            ctx.hcatHashFile,
            max_expander_len=21,
            run_hybrid_on_expanded=False,
        )
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatFingerprintCount)
        ctx.hcatSmartMask(ctx.hcatHashType, ctx.hcatHashFile)
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatSmartMaskCount)
        ctx.hcatCombination(ctx.hcatHashType, ctx.hcatHashFile)
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatCombinationCount)
        ctx.hcatHybrid(ctx.hcatHashType, ctx.hcatHashFile)
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatHybridCount)
        _extensive_pipal_hints(ctx)
        ctx.hcatGoodMeasure(ctx.hcatHashType, ctx.hcatHashFile)
        ctx.hcatRecycle(ctx.hcatHashType, ctx.hcatHashFile, ctx.hcatExtraCount)
    cracked_after = ctx.lineCount(out_path) if os.path.exists(out_path) else 0
    _notify.notify_job_done("Extensive Crack", cracked_after, ctx.hcatHashFile)
    # Note: ``cracked_before`` is tracked for potential future per-orchestrator
    # delta reporting, but today the notify message uses the absolute count
    # because that matches what single-attack notifications already report.
    _ = cracked_before


def brute_force_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Brute Force")
    hcatMinLen = int(
        get_ui().ask("\nEnter the minimum password length to brute force (1): ") or 1
    )
    hcatMaxLen = int(
        get_ui().ask("\nEnter the maximum password length to brute force (7): ") or 7
    )
    ctx.hcatBruteForce(ctx.hcatHashType, ctx.hcatHashFile, hcatMinLen, hcatMaxLen)


def top_mask_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Top Mask")
    hcatTargetTime = int(
        get_ui().ask("\nEnter a target time for completion in hours (4): ") or 4
    )
    hcatTargetTime = hcatTargetTime * 60 * 60
    ctx.hcatTopMask(ctx.hcatHashType, ctx.hcatHashFile, hcatTargetTime)


def _prompt_fingerprint_wordlist(ctx) -> str:
    """Prompt for an optional wordlist to combine fingerprint fragments
    against. Returns a path, or "" to skip.

    Offers the configured hcatFingerprintWordlist default (if any) before
    falling back to manual tab-completed entry, matching how
    combinator_crack/hybrid_crack offer their config defaults.
    """
    configured = ctx.hcatFingerprintWordlist[0] if ctx.hcatFingerprintWordlist else None
    if configured:
        use_default = (
            get_ui()
            .ask(
                "\nCombine expanded fragments against configured wordlist "
                f"'{configured}'? (Y/n): "
            )
            .strip()
            .lower()
        )
        if use_default != "n":
            return configured

    _configure_readline(_wordlist_path_completer(ctx))
    try:
        return (
            get_ui()
            .ask(
                "\nEnter a wordlist to combine expanded fragments against "
                "(tab to autocomplete, blank to skip): "
            )
            .strip()
        )
    finally:
        readline.set_completer(None)


def fingerprint_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Fingerprint")
    while True:
        raw = (
            get_ui()
            .ask("\nEnter max expander length to escalate to (7-36) (21): ")
            .strip()
        )
        if raw == "":
            max_expander_len = 21
            break
        try:
            max_expander_len = int(raw)
        except ValueError:
            get_ui().say("Please enter an integer between 7 and 36.")
            continue
        if 7 <= max_expander_len <= 36:
            break
        get_ui().say("Please enter an integer between 7 and 36.")

    wordlist_raw = _prompt_fingerprint_wordlist(ctx)

    while True:
        limit_raw = (
            get_ui()
            .ask(
                "\nSkip a combination step if it would exceed this many candidates "
                "(default 50,000,000,000, 0 for no limit): "
            )
            .strip()
        )
        if limit_raw == "":
            keyspace_limit = None  # hcatFingerprint applies its own default
            break
        try:
            keyspace_limit = int(limit_raw)
        except ValueError:
            get_ui().say("Please enter a non-negative integer.")
            continue
        if keyspace_limit < 0:
            get_ui().say("Please enter a non-negative integer.")
            continue
        if keyspace_limit == 0:
            get_ui().warn(
                "[!] No limit: an oversized combination could run for a very long time."
            )
        break

    ctx.hcatFingerprint(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        max_expander_len=max_expander_len,
        run_hybrid_on_expanded=True,
        dictionary_wordlist=wordlist_raw,
        keyspace_limit=keyspace_limit,
    )


def smart_mask_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Smart Mask")
    while True:
        limit_raw = (
            get_ui()
            .ask(
                "\nSkip a template if it would exceed this many candidates "
                "(default 50,000,000,000, 0 for no limit): "
            )
            .strip()
        )
        if limit_raw == "":
            keyspace_limit = None  # hcatSmartMask applies its own default
            break
        try:
            keyspace_limit = int(limit_raw)
        except ValueError:
            get_ui().say("Please enter a non-negative integer.")
            continue
        if keyspace_limit < 0:
            get_ui().say("Please enter a non-negative integer.")
            continue
        if keyspace_limit == 0:
            get_ui().warn(
                "[!] No limit: an oversized template could run for a very long time."
            )
        break

    ctx.hcatSmartMask(ctx.hcatHashType, ctx.hcatHashFile, keyspace_limit=keyspace_limit)


def combinator_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Combinator")
    get_ui().say("\n" + "=" * 60)
    get_ui().say("COMBINATOR ATTACK")
    get_ui().say("=" * 60)
    get_ui().say(
        "Combines 2-8 wordlists. 2 uses hashcat native mode; 3+ use external binaries."
    )
    get_ui().say("=" * 60)

    use_default = (
        get_ui()
        .ask("\nUse default combinator wordlists from config? (Y/n): ")
        .strip()
        .lower()
    )

    if use_default != "n":
        base = ctx.hcatCombinationWordlist
        wordlists = base if isinstance(base, list) else [base]
        wordlists = [
            ctx._resolve_wordlist_path(wl, ctx.hcatWordlists) for wl in wordlists
        ]
        if len(wordlists) < 2:
            get_ui().warn("\n[!] Config does not have at least 2 wordlists.")
            get_ui().say(
                "Set hcatCombinationWordlist to a list of 2+ paths in config.json."
            )
            get_ui().say("Aborting combinator attack.")
            return
        separator = ""
    else:
        get_ui().say("\nEnter 2-8 wordlists. Enter a blank line when done.")
        wordlists = _prompt_wordlist_paths(ctx, max_count=8)
        if len(wordlists) < 2:
            get_ui().warn("\n[!] Combinator attack requires at least 2 wordlists.")
            get_ui().say("Aborting combinator attack.")
            return
        separator = (
            get_ui()
            .ask("\nEnter separator between words (leave blank for none): ")
            .strip()
        )

    if len(wordlists) == 2 and not separator:
        ctx.hcatCombination(ctx.hcatHashType, ctx.hcatHashFile, wordlists)
    elif len(wordlists) == 3 and not separator:
        ctx.hcatCombinator3(ctx.hcatHashType, ctx.hcatHashFile, wordlists)
    else:
        ctx.hcatCombinatorX(
            ctx.hcatHashType, ctx.hcatHashFile, wordlists, separator or None
        )


def hybrid_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Hybrid")
    get_ui().say("\n" + "=" * 60)
    get_ui().say("HYBRID ATTACK")
    get_ui().say("=" * 60)
    get_ui().say("This attack combines wordlists with masks to generate candidates.")
    get_ui().say("Examples:")
    get_ui().say("  - Mode 6: wordlist + mask (e.g., 'password' + '123')")
    get_ui().say("  - Mode 7: mask + wordlist (e.g., '123' + 'password')")
    get_ui().say("=" * 60)

    use_default = (
        get_ui()
        .ask("\nUse default hybrid wordlist from config? (Y/n): ")
        .strip()
        .lower()
    )

    if use_default not in ("n", "no"):
        get_ui().say("\nUsing default wordlist(s) from config:")
        if isinstance(ctx.hcatHybridlist, list):
            for wl in ctx.hcatHybridlist:
                get_ui().say(f"  - {wl}")
            wordlists = ctx.hcatHybridlist
        else:
            get_ui().say(f"  - {ctx.hcatHybridlist}")
            wordlists = [ctx.hcatHybridlist]
    else:
        get_ui().say("\nSelect wordlist(s) for hybrid attack.")
        get_ui().say("You can enter:")
        get_ui().say("  - A single file path")
        get_ui().say("  - A directory, whose wordlists are all used")
        get_ui().say("  - Multiple paths separated by commas")
        get_ui().say("  - Press TAB to autocomplete file paths")

        selection = ctx.select_file_with_autocomplete(
            "Enter wordlist file(s) or directory (comma-separated for multiple)",
            allow_multiple=True,
            base_dir=ctx.hcatWordlists,
        )

        if not selection:
            get_ui().say("No wordlist selected. Aborting hybrid attack.")
            return

        if isinstance(selection, str):
            wordlists = [selection]
        else:
            wordlists = selection

        valid_wordlists = []
        for wl in wordlists:
            resolved = ctx._resolve_wordlist_path(wl, ctx.hcatWordlists)
            if any(ch in resolved for ch in "*?[]"):
                # hcatHybrid expands the pattern and reports what it matched;
                # rejecting it here would make a glob usable from config.json
                # but not from this prompt.
                valid_wordlists.append(resolved)
                get_ui().success(f"✓ Pattern: {resolved}")
            elif os.path.isdir(resolved):
                # Same reasoning as the glob above: hcatHybrid expands the
                # directory into the wordlists inside it.
                valid_wordlists.append(resolved)
                get_ui().success(f"✓ Directory: {resolved}")
            elif os.path.isfile(resolved):
                valid_wordlists.append(resolved)
                get_ui().success(f"✓ Found: {resolved}")
            else:
                get_ui().error(f"✗ Not found: {resolved}")

        if not valid_wordlists:
            get_ui().say("\nNo valid wordlists found. Aborting hybrid attack.")
            return

        wordlists = valid_wordlists
    wordlists = [ctx._resolve_wordlist_path(wl, ctx.hcatWordlists) for wl in wordlists]

    get_ui().say(f"\nStarting hybrid attack with {len(wordlists)} wordlist(s)...")
    get_ui().say(f"Hash type: {ctx.hcatHashType}")
    get_ui().say(f"Hash file: {ctx.hcatHashFile}")

    rule_file = _prompt_mask_rule_file(ctx)
    if rule_file:
        ctx.hcatHybrid(
            ctx.hcatHashType, ctx.hcatHashFile, wordlists, rule_file=rule_file
        )
    else:
        ctx.hcatHybrid(ctx.hcatHashType, ctx.hcatHashFile, wordlists)


def pathwell_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Pathwell Brute Force")
    ctx.hcatPathwellBruteForce(ctx.hcatHashType, ctx.hcatHashFile)


def corporate_masks_crack(ctx: Any) -> None:
    """Run Corporate Masks attack with user-selected length range.

    Corporate Masks are statistical 8-14 character hashcat masks derived from
    analysis of 3.2M NTLM hashes cracked on real engagements. Longer lengths
    cost exponentially more keyspace.
    """
    get_ui().say("\n" + "=" * 60)
    get_ui().say("CORPORATE MASKS ATTACK")
    get_ui().say("=" * 60)
    get_ui().say("Statistical masks (8-14 chars) derived from 3.2M NTLM hashes")
    get_ui().say("cracked on real engagements. Longer lengths cost dramatically")
    get_ui().say("more keyspace.")
    get_ui().say("=" * 60)

    ceiling = ctx.CORPORATE_MASK_MAX_LEN

    def _prompt_length(label: str, floor: int, default: int) -> int:
        """Prompt for a mask length in *floor*..*ceiling*, until it's valid."""
        while True:
            raw = get_ui().ask(
                f"\nEnter {label} length ({floor}-{ceiling}) ({default}): "
            )
            raw = raw.strip()
            if raw == "":
                return default
            try:
                value = int(raw)
            except ValueError:
                get_ui().say(f"Please enter an integer between {floor} and {ceiling}.")
                continue
            if floor <= value <= ceiling:
                return value
            get_ui().say(f"Please enter an integer between {floor} and {ceiling}.")

    min_len = _prompt_length(
        "minimum", ctx.CORPORATE_MASK_MIN_LEN, ctx.CORPORATE_MASK_MIN_LEN
    )
    # The maximum's floor is the minimum just chosen, and the offered default
    # rises with it. Offering a default that the same prompt would then reject
    # is worse than offering a narrower range.
    max_len = _prompt_length(
        "maximum", min_len, max(min_len, ctx.CORPORATE_MASK_DEFAULT_MAX_LEN)
    )

    rule_file = _prompt_mask_rule_file(ctx)
    _notify.prompt_notify_for_attack("Corporate Masks")
    if rule_file:
        ctx.hcatCorporateMasks(
            ctx.hcatHashType, ctx.hcatHashFile, min_len, max_len, rule_file=rule_file
        )
    else:
        ctx.hcatCorporateMasks(ctx.hcatHashType, ctx.hcatHashFile, min_len, max_len)


def prince_attack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("PRINCE")
    ctx.hcatPrince(ctx.hcatHashType, ctx.hcatHashFile)


def _prompt_pcfg_constraints(ctx: Any) -> dict[str, Any] | None:
    """Ask for optional PCFG shape constraints; return only the filled keys.

    ``mask`` and ``contains`` are alternatives (hashcat refuses both), and a
    mask fixes the length, so neither contains nor pwmin/pwmax is asked once a
    mask is given. Returns None, after showing
    an error, when pwmin/pwmax is not a positive integer.
    """
    ui = get_ui()
    out: dict[str, Any] = {}
    mask = ui.ask("Mask to constrain guesses (e.g. ?u?l?l?l?d?d, blank to skip): ")
    mask = mask.strip()
    if mask:
        # A mask fixes the length, and hashcat refuses a pwmin/pwmax that
        # contradicts it, so neither the contains nor the length prompts follow.
        out["mask"] = mask
        return out
    raw = ui.ask("Substrings guesses must contain (comma separated, blank to skip): ")
    contains = [part.strip() for part in raw.split(",") if part.strip()]
    if contains:
        out["contains"] = contains
    for key, label in (("pwmin", "Minimum"), ("pwmax", "Maximum")):
        raw = ui.ask(f"{label} password length (blank to skip): ").strip()
        if not raw:
            continue
        try:
            value = int(raw)
        except ValueError:
            value = 0
        if value <= 0:
            ui.error(f"[!] {label} password length must be a positive integer.")
            return None
        out[key] = value
    return out


def pcfg_attack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("PCFG")
    if ctx.pcfg_engine() == "native":
        constraints = _prompt_pcfg_constraints(ctx)
        if constraints is None:
            return
        extra: dict[str, Any] = {}
        layouts = [
            n for n in pcfg_native.list_rulesets() if n.startswith("keyboard-walks-")
        ]
        if layouts:
            ui = get_ui()
            for i, name in enumerate(layouts, start=1):
                ui.say(f"\t({i}) {name}")
            answer = ui.ask(
                "Add a keyboard-walk ruleset? (blank to skip): ",
                choices=[(str(i), n) for i, n in enumerate(layouts, start=1)],
            ).strip()
            if answer:
                try:
                    idx = int(answer)
                    if not 1 <= idx <= len(layouts):
                        raise ValueError(answer)
                except ValueError:
                    ui.error(f"[!] Invalid keyboard-walk selection: {answer}")
                    return
                extra["rulesets"] = [
                    ctx.pcfgNativeRuleset or "default-passwords",
                    layouts[idx - 1],
                ]
                extra["weights"] = [9, 1]
        ctx.hcatPCFGNative(ctx.hcatHashType, ctx.hcatHashFile, **constraints, **extra)
    else:
        ctx.hcatPCFG(ctx.hcatHashType, ctx.hcatHashFile)


def pcfg_hints_attack(ctx: Any) -> None:
    ui = get_ui()
    if ctx.pcfg_engine() != "native":
        ui.error(
            "[!] PCFG Hints needs hashcat's built-in PCFG (-a 4), which this "
            "hashcat build does not provide."
        )
        return
    _notify.prompt_notify_for_attack("PCFG Hints")
    answer = ui.ask(
        "Hint words (comma separated), path to a file, or 'pipal' to use "
        "the top basewords Pipal finds in the cracked passwords: "
    ).strip()
    if not answer:
        return
    hintfile = None
    hintwords = None
    candidate = os.path.expanduser(answer)
    if answer.lower() == "pipal":
        hintwords = pipal_hint_words(ctx)
        if not hintwords:
            ui.error(
                "[!] Pipal produced no basewords (is PIPAL_PATH set, and has "
                "anything been cracked yet?)."
            )
            return
        ui.say("[*] Using Pipal basewords as hints: " + ", ".join(hintwords))
    elif os.path.isfile(candidate):
        hintfile = candidate
    else:
        hintwords = [w.strip() for w in answer.split(",") if w.strip()]
        if not hintwords:
            return
    constraints = _prompt_pcfg_constraints(ctx)
    if constraints is None:
        return
    ctx.hcatPCFGHints(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        hintwords=hintwords,
        hintfile=hintfile,
        **constraints,
    )


def prince_ling_attack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("PRINCE-LING")
    ctx.hcatPrinceLing(ctx.hcatHashType, ctx.hcatHashFile)


def spoonman_attack(ctx: Any) -> None:
    """Derive basewords + rules from a password corpus, then crack with them.

    Contributed as issue #169 by @Spoonman1091.
    """
    get_ui().say("\n" + "=" * 60)
    get_ui().say("SPOONMAN ATTACK")
    get_ui().say("=" * 60)
    get_ui().say("Derives a baseword list and hashcat rules from a corpus of known")
    get_ui().say("passwords, such as a previous engagement's cracked output.")
    get_ui().say("Against passwords it has not seen, the rule side saturates fast:")
    get_ui().say("the full rule set reaches only about three times what the top 50%")
    get_ui().say("does, for roughly 35x the rules. Most of what it misses is a")
    get_ui().say("missing baseword, not a missing rule — so the baseword source")
    get_ui().say("below is usually the setting that matters.")
    get_ui().say("=" * 60)

    def _prompt_for_corpus_path() -> str:
        return ctx.select_file_with_autocomplete(
            "\n[*] Enter path to password corpus", base_dir=ctx.hcatWordlists
        ).strip()

    # Cracked-password mode is only offered when this session actually has
    # plaintexts to derive from, matching ollama_attack's has_cracked check.
    # An operator with no cracked output yet must see exactly today's
    # behaviour: no menu, straight to the path prompt.
    out_path = f"{ctx.hcatHashFile}.out"
    has_cracked = os.path.isfile(out_path) and os.path.getsize(out_path) > 0

    if has_cracked:
        corpus = _offer_cracked_or(
            out_path,
            "\nSpoonman Attack — corpus source",
            "Password corpus file",
            _prompt_for_corpus_path,
        )
    else:
        corpus = _prompt_for_corpus_path()

    if not corpus:
        get_ui().warn("[!] No corpus specified.")
        return
    if not os.path.isfile(corpus):
        get_ui().warn(f"[!] Corpus not found: {corpus}")
        return

    items = [
        ("1", "Top 50% coverage (smallest, most productive rules)"),
        ("2", "Top 75% coverage"),
        ("3", "Top 95% coverage"),
        ("4", "Top 99% coverage"),
        ("5", "Full rule set (largest; can be millions of rules)"),
        ("99", "Back to Main Menu"),
    ]
    choice = interactive_menu(items, title="\nRule set size:")
    if choice is None or choice == "99":
        return
    coverage = {"1": 50, "2": 75, "3": 95, "4": 99, "5": None}.get(choice)

    basewords = _pick_spoonman_basewords(ctx)
    if basewords is None:
        return
    extra_wordlists, baseword_cap = basewords

    _notify.prompt_notify_for_attack("Spoonman")
    ctx.hcatSpoonman(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        corpus,
        coverage=coverage,
        extra_wordlists=extra_wordlists,
        baseword_cap=baseword_cap,
    )


def _pick_spoonman_basewords(
    ctx: Any,
) -> tuple[list[str] | None, int | None] | None:
    """Pick the baseword side of the Spoonman cross product.

    Returns ``(extra_wordlists, baseword_cap)``, or ``None`` to abandon the
    attack — the same ``None``/``99`` convention the corpus-source and
    rule-set menus above use.

    This menu exists because the attack is baseword-limited: measured against
    unseen passwords, 47-57% of misses were a missing baseword and only 18-21%
    a missing rule. Adding wordlists widens the side that is actually short,
    which is why option 2 is the recommended one.
    """
    items = [
        ("1", "Derived basewords only"),
        ("2", "Derived basewords + configured wordlists (recommended)"),
        ("3", "Derived basewords, capped to the most frequent N"),
        ("99", "Back to Main Menu"),
    ]
    while True:
        choice = interactive_menu(
            items,
            title="\nSpoonman Attack — baseword source",
            prompt="\n\tSelect baseword source: ",
        )
        if choice is None or choice == "99":
            return None
        if choice == "1":
            return None, None
        if choice == "2":
            # list_wordlist_entries, not list_wordlist_files: these go into the
            # dictionary position of a straight (-a 0) command, where hashcat
            # accepts a directory and walks it. A wordlist collection unpacked
            # into subdirectories is the normal shape, and filtering those out
            # would silently narrow the one dimension this menu exists to
            # widen -- an operator with wordlists/rockyou/ and
            # wordlists/weakpass/ would pick the recommended option and get
            # almost nothing.
            extra = [
                os.path.join(ctx.hcatWordlists, entry.name)
                for entry in ctx.list_wordlist_entries(ctx.hcatWordlists)
            ]
            if not extra:
                get_ui().warn(
                    f"\t[!] No wordlists found in {ctx.hcatWordlists}; "
                    "using the derived basewords only."
                )
            return extra, None
        if choice == "3":
            # Honest framing: this is a keyspace budget, not an accuracy
            # setting. Measured on a held-out half of a 360,000-password
            # corpus, the top-50% rules against a 5,000-baseword cap reached
            # 0.4% of unseen passwords for 0.011e9 candidates, against 1.6%
            # for 0.338e9 candidates uncapped.
            get_ui().say("\n\t[*] Capping the baseword list trades reach for keyspace:")
            get_ui().say("\t    in testing a 5,000-baseword cap reached roughly a")
            get_ui().say("\t    quarter of the uncapped reach for about a thirtieth of")
            get_ui().say("\t    the candidates. Use it to fit a run in the time you")
            get_ui().say("\t    have, not to make it more accurate.")
            cap = _prompt_positive_int(
                "\n\tMost frequent basewords to keep (blank or 0 = no cap): ",
                None,
            )
            if cap is None:
                get_ui().say(
                    "\t[*] No cap applied; using the full derived baseword list."
                )
            return None, cap
        get_ui().warn("\t[!] Invalid selection.")


def _prompt_positive_int(prompt: str, default: int | None) -> int | None:
    """Prompt for a positive integer. Blank keeps *default*, 0 means unlimited."""
    while True:
        raw = get_ui().ask(prompt).strip()
        if not raw:
            return default
        try:
            value = int(raw)
        except ValueError:
            get_ui().warn("[!] Enter a number.")
            continue
        if value < 0:
            get_ui().warn("[!] Enter zero or a positive number.")
            continue
        return value or None


def _select_debug_logs(ctx) -> list[str] | None:
    """Pick the hashcat --debug-mode 5 logs to mine. None if cancelled."""
    logs = ctx.rosetta_debug_logs()
    items = []
    for idx, path in enumerate(logs[:20], 1):
        # Size rather than a line count: these logs routinely reach hundreds of
        # megabytes, and stat'ing 20 of them must stay instant. A log can also
        # be rotated away between the listing and the stat, which is not worth
        # aborting the menu over.
        try:
            label = (
                f"{os.path.basename(path)} ({os.path.getsize(path) / 1048576:.1f} MB)"
            )
        except OSError:
            label = f"{os.path.basename(path)} (unreadable)"
        items.append((str(idx), label))
    if logs:
        items.append(("a", "All logs listed above"))
    items.append(("p", "Enter a debug log path manually"))
    items.append(("99", "Back to Main Menu"))

    title = f"\nDebug logs in {ctx.hcatDebugLogPath}:"
    if not logs:
        title = f"\nNo debug logs found in {ctx.hcatDebugLogPath}."
    choice = interactive_menu(items, title=title)
    if choice is None or choice == "99":
        return None
    if choice == "a":
        return logs[:20]
    if choice == "p":
        path = ctx.select_file_with_autocomplete(
            "\n[*] Enter path to hashcat debug log", base_dir=ctx.hcatDebugLogPath
        ).strip()
        if not path:
            get_ui().warn("[!] No debug log specified.")
            return None
        if not os.path.isfile(path):
            get_ui().warn(f"[!] Debug log not found: {path}")
            return None
        return [path]
    if choice.isdigit() and 1 <= int(choice) <= len(logs[:20]):
        return [logs[int(choice) - 1]]
    get_ui().warn("[!] Invalid selection.")
    return None


def rosetta_attack(ctx: Any) -> None:
    """Mine debug-mode logs for winning rules/basewords, or run an LLM mask attack."""
    get_ui().say("\n" + "=" * 60)
    get_ui().say("ROSETTA ATTACK")
    get_ui().say("=" * 60)

    items = [
        ("1", "Application frequency (rules applied most often)"),
        ("2", "Baseword spread (rules that worked across the most basewords)"),
        ("3", "Candidate variety (rules producing the most unique candidates)"),
        ("4", "LLM Mask Attack (natural language -> hcmask)"),
        ("99", "Back to Main Menu"),
    ]
    choice = interactive_menu(items, title="\nSelect Rosetta mode:")
    if choice is None or choice == "99":
        return

    if choice == "4":
        description = (
            get_ui()
            .ask(
                "\n[*] Describe the passwords you expect (patterns, length, "
                "symbols, etc.): "
            )
            .strip()
        )
        if not description:
            get_ui().warn("[!] Description cannot be empty.")
            return
        rule_file = _prompt_mask_rule_file(ctx)
        _notify.prompt_notify_for_attack("Rosetta Mask")
        if rule_file:
            ctx.hcatRosettaMask(
                ctx.hcatHashType, ctx.hcatHashFile, description, rule_file=rule_file
            )
        else:
            ctx.hcatRosettaMask(ctx.hcatHashType, ctx.hcatHashFile, description)
        return

    get_ui().say("Mines hashcat --debug-mode 5 logs, which hate_crack writes for every")
    get_ui().say("rule-based attack, for the basewords and rules that actually cracked")
    get_ui().say("something. Those are then run as a full cross product: each winning")
    get_ui().say("rule gets tried against every winning baseword, not just the one it")
    get_ui().say("was originally paired with.")
    get_ui().say("=" * 60)

    metric = {"1": "frequency", "2": "basewords", "3": "candidates"}.get(choice)
    if metric is None:
        get_ui().warn("[!] Invalid selection.")
        return

    debug_files = _select_debug_logs(ctx)
    if not debug_files:
        return

    top_rules = _prompt_positive_int(
        "\n[*] Number of top rules to keep [default all, 0 for all]: ", None
    )
    top_basewords = _prompt_positive_int(
        "[*] Number of top basewords to keep [default all, 0 for all]: ", None
    )

    _notify.prompt_notify_for_attack("Rosetta")
    ctx.hcatRosetta(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        debug_files,
        metric=metric,
        top_rules=top_rules,
        top_basewords=top_basewords,
    )


def yolo_combination(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("YOLO Combination")
    ctx.hcatYoloCombination(ctx.hcatHashType, ctx.hcatHashFile)


def thorough_combinator(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Thorough Combinator")
    ctx.hcatThoroughCombinator(ctx.hcatHashType, ctx.hcatHashFile)


def middle_combinator(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Middle Combinator")
    ctx.hcatMiddleCombinator(ctx.hcatHashType, ctx.hcatHashFile)


def _wordlist_path_completer(ctx):
    """Tab-completer for a wordlist path prompt, rooted at ctx.hcatWordlists
    unless the user has typed an absolute/relative/home-anchored path."""

    def path_completer(text, state):
        base = ctx.hcatWordlists
        if not text:
            pattern = os.path.join(base, "*")
            matches = glob.glob(pattern)
        else:
            expanded = os.path.expanduser(text)
            if expanded.startswith(("/", "./", "../", "~")):
                matches = glob.glob(expanded + "*")
            else:
                pattern = os.path.join(base, expanded + "*")
                matches = glob.glob(pattern)
        matches = [m + "/" if os.path.isdir(m) else m for m in matches]
        try:
            return matches[state]
        except IndexError:
            return None

    return path_completer


def _prompt_wordlist_paths(ctx, max_count: int) -> list[str]:
    """Prompt for wordlist paths one at a time with tab-autocomplete.

    Stops when a blank line is entered or max_count paths have been collected.
    Returns a list of resolved, valid file paths.
    """

    _configure_readline(_wordlist_path_completer(ctx))

    collected: list[str] = []
    count = 1
    while len(collected) < max_count:
        raw = (
            get_ui()
            .ask(f"\nWordlist #{count} (tab to autocomplete, blank to finish): ")
            .strip()
        )
        if not raw:
            break
        resolved = ctx._resolve_wordlist_path(raw, ctx.hcatWordlists)
        if os.path.isfile(resolved):
            collected.append(resolved)
            get_ui().say(f"Added: {resolved}")
            count += 1
        else:
            get_ui().say(f"Not found: {resolved}")
    readline.set_completer(None)
    return collected


def bandrel_method(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Bandrel")
    ctx.hcatBandrel(ctx.hcatHashType, ctx.hcatHashFile)


def _research_target_suggestions(ctx: Any, company: str) -> dict[str, str]:
    """Ask the local model for industry/location/parent-company suggestions for *company*.

    Returns a dict of cleaned suggestion strings (values may be ''). Research is
    a convenience only, so any failure is swallowed here as well as in
    ``hcatOllamaResearchTarget``: the operator still gets blank prompts and the
    attack proceeds.
    """
    if not company:
        return {}

    try:
        raw = ctx.hcatOllamaResearchTarget(company)
    except Exception as e:
        get_ui().say(
            f"Note: target research unavailable ({e}) — enter the details manually."
        )
        return {}

    suggestions = {}
    if isinstance(raw, dict):
        for key in ("industry", "location", "parent_company"):
            value = clean_research_field(raw.get(key, ""))
            if value:
                suggestions[key] = value

    if suggestions:
        get_ui().warn(
            "\n[!] The values in parentheses below are the local model's GUESSES, "
            "not verified OSINT."
        )
        get_ui().say("    Press Enter to accept, or type your own value to override.")
    return suggestions


def _prompt_with_default(label: str, default: Any) -> str:
    """Prompt for *label*, showing *default* in parentheses when there is one."""
    suggestion = clean_research_field(default)
    if suggestion:
        return get_ui().ask(f"{label} ({suggestion}): ").strip() or suggestion
    return get_ui().ask(f"{label}: ").strip()


def _offer_cracked_or(
    cracked_path: str,
    title: str,
    fallback_label: str,
    fallback: Callable[[], str | None],
) -> str | None:
    """Offer *cracked_path* as a source, falling back to *fallback* on request.

    Shared by the LLM pattern picker and Spoonman: both present "cracked
    passwords from this session" as option 1 and a mode-specific fallback as
    option 2, because plaintexts already recovered from this target reveal
    its real conventions — a generic corpus only reveals the internet's.
    Only called when the caller has already confirmed cracked output exists;
    it does not itself decide availability.
    """
    items = [
        ("1", "Cracked passwords (current session)"),
        ("2", fallback_label),
        ("99", "Cancel"),
    ]
    while True:
        choice = interactive_menu(items, title=title, prompt="\n\tSelect source: ")
        if choice is None or choice == "99":
            return None
        if choice == "1":
            return cracked_path
        if choice == "2":
            return fallback()
        get_ui().warn("\t[!] Invalid selection.")


def _pick_pattern_source(ctx: Any, cracked_path: str | None):
    """Pick the corpus the LLM infers patterns from. Returns a path or None.

    Cracked passwords are offered first and only when *cracked_path* is set,
    because plaintexts already recovered from this target reveal its real
    conventions — a generic wordlist only reveals the internet's.
    """
    if cracked_path:
        return _offer_cracked_or(
            cracked_path,
            "\nLLM Pattern Rules — pattern source",
            "Sample wordlist",
            lambda: _pick_training_wordlist(ctx, title="LLM Pattern Source Wordlists"),
        )

    return _pick_training_wordlist(ctx, title="LLM Pattern Source Wordlists")


def ollama_attack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("LLM")
    # Cracked-password mode is only offered when this session actually has
    # plaintexts to learn from, matching _markov_pick_training_source.
    out_path = f"{ctx.hcatHashFile}.out"
    has_cracked = os.path.isfile(out_path) and os.path.getsize(out_path) > 0

    items: list[tuple[str, str]] = [
        ("1", "Target info (company / industry / location)"),
        ("2", "Wordlist (generate basewords from a sample wordlist)"),
    ]
    if has_cracked:
        items.append(("3", "Cracked passwords (current session)"))
    # Deliberately "4" whether or not "3" was offered: renumbering it per
    # session would move the option under an operator between runs.
    items.append(("4", "Pattern rules (LLM generates basewords and hashcat rules)"))
    items.append(("99", "Cancel"))

    while True:
        choice = interactive_menu(
            items, title="\nLLM Attack", prompt="\n\tSelect generation mode: "
        )
        if choice is None or choice == "99":
            return
        if choice == "1":
            company = get_ui().ask("Company name: ").strip()
            suggestions = _research_target_suggestions(ctx, company)
            industry = _prompt_with_default("Industry", suggestions.get("industry"))
            location = _prompt_with_default("Location", suggestions.get("location"))
            parent_company = _prompt_with_default(
                "Parent company / acquired by", suggestions.get("parent_company")
            )
            ctx.hcatOllama(
                ctx.hcatHashType,
                ctx.hcatHashFile,
                "target",
                {
                    "company": company,
                    "industry": industry,
                    "location": location,
                    "parent_company": parent_company,
                },
            )
            return
        elif choice == "2":
            path = _pick_training_wordlist(ctx, title="LLM Sample Wordlists")
            if not path:
                return
            ctx.hcatOllama(ctx.hcatHashType, ctx.hcatHashFile, "wordlist", path)
            return
        elif choice == "3" and has_cracked:
            ctx.hcatOllama(ctx.hcatHashType, ctx.hcatHashFile, "cracked", out_path)
            return
        elif choice == "4":
            source = _pick_pattern_source(ctx, out_path if has_cracked else None)
            if not source:
                return
            # No rule prompt: the model writes the rule file too, which is the
            # point of the mode — see hcatOllamaPatterns.
            ctx.hcatOllamaPatterns(ctx.hcatHashType, ctx.hcatHashFile, source)
            return
        else:
            # Without this the menu just silently redraws and the user cannot
            # tell a rejected key from a repainted prompt.
            get_ui().warn("\t[!] Invalid selection.")


def _pick_training_wordlist(ctx: Any, title: str = "Training Wordlists"):
    """Show wordlist picker. Returns path or None (user cancelled with 'q')."""
    entries_meta = ctx.list_wordlist_entries(ctx.hcatWordlists)
    choices = list(_PATH_OR_CANCEL)
    # Print the grid once, outside the retry loop: a wordlists directory can
    # hold dozens of entries, and repainting the whole thing after every typo
    # buries the error message.
    if entries_meta:
        entries = [
            f"{i}) {entry.name}/" if entry.is_dir else f"{i}) {entry.name}"
            for i, entry in enumerate(entries_meta, start=1)
        ]
        entry_styles = ["\033[36m" if entry.is_dir else None for entry in entries_meta]
        max_len = max((len(e) for e in entries), default=24)
        print_multicolumn_list(
            title,
            entries,
            min_col_width=max_len,
            max_col_width=max_len,
            styles=entry_styles,
        )
        choices = _entry_choices(entries) + choices
    get_ui().say("\tp. Enter a custom path")
    get_ui().say("\tq. Cancel")
    # The numbered entries are not the only valid answer -- a path typed here
    # should tab-complete like every other wordlist prompt does.
    _configure_readline(_wordlist_path_completer(ctx))
    try:
        return _pick_training_wordlist_loop(ctx, entries_meta, choices)
    finally:
        readline.set_completer(None)


def _pick_training_wordlist_loop(
    ctx: Any, entries_meta, choices: list[tuple[str, str]] | None = None
):
    while True:
        sel = get_ui().ask("\n\tSelect wordlist: ", choices=choices).strip()
        if sel.lower() == "q":
            return None
        if sel.lower() == "p":
            # base_dir matters: without it the completer globs the process CWD,
            # which the launcher sets to the install directory, not the
            # wordlists directory the user is picking from.
            path = ctx.select_file_with_autocomplete(
                "\tPath to wordlist (tab to autocomplete)",
                base_dir=ctx.hcatWordlists,
            )
            # "" (bare Enter) means cancelled here, same as None.
            path = path.strip() if isinstance(path, str) else ""
            return path or None
        try:
            idx = int(sel)
            if 1 <= idx <= len(entries_meta):
                entry = entries_meta[idx - 1]
                if entry.is_dir:
                    # Training takes one corpus file. Refusing here beats
                    # failing inside hcatOmenTrain/hcatMarkovTrain, where the
                    # error names a path and not the mistake.
                    get_ui().warn(
                        f"\t[!] {entry.name}/ is a directory. "
                        "Pick a single file, or use 'p' for a path."
                    )
                    continue
                return os.path.join(ctx.hcatWordlists, entry.name)
        except (ValueError, IndexError):
            pass
        # A tab-completed path is only useful if it is also accepted, so take
        # any existing file here rather than forcing the user back through 'p'.
        candidate = os.path.expanduser(sel) if sel else ""
        if candidate and os.path.isfile(candidate):
            return candidate
        if candidate and os.path.isdir(candidate):
            get_ui().warn(
                f"\t[!] {sel} is a directory. Training takes a single corpus file."
            )
            continue
        get_ui().warn("\t[!] Invalid selection.")


def omen_attack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("OMEN")
    get_ui().say("\n\tOMEN Attack (Ordered Markov ENumerator)")
    omen_dir = os.path.join(ctx.hate_path, "omen")
    create_bin = os.path.join(omen_dir, ctx.hcatOmenCreateBin)
    enum_bin = os.path.join(omen_dir, ctx.hcatOmenEnumBin)
    if not os.path.isfile(create_bin) or not os.path.isfile(enum_bin):
        get_ui().say("\n\tOMEN binaries not found. Build them with:")
        get_ui().say(f"\t  cd {omen_dir} && make")
        return

    model_dir = ctx._omen_model_dir()
    model_valid = ctx._omen_model_is_valid(model_dir)
    need_training = True

    if model_valid:
        info = ctx._omen_model_info(model_dir)
        trained_with = info.get("training_file", "unknown") if info else "unknown"
        get_ui().say(f"\n\tOMEN model found (trained with: {trained_with})")
        model_items = [
            ("1", "Use existing model"),
            ("2", "Train new model (overwrites existing)"),
            ("99", "Cancel"),
        ]
        while True:
            choice = interactive_menu(
                model_items,
                title="\nOMEN Attack (Ordered Markov ENumerator)",
                prompt="\n\tChoice: ",
            )
            if choice is None or choice == "99":
                return
            if choice == "1":
                need_training = False
                break
            elif choice == "2":
                break
            # Without this the menu just repaints and a rejected key is
            # indistinguishable from one the terminal never delivered.
            get_ui().warn("\t[!] Invalid selection.")
    else:
        get_ui().say("\n\tNo valid OMEN model found. Training is required.")

    if need_training:
        training_file = _pick_training_wordlist(ctx)
        if not training_file:
            return
        if not ctx.hcatOmenTrain(training_file):
            get_ui().warn("\n\t[!] Training failed. Aborting OMEN attack.")
            return

    # Validated here rather than at the point of use: the rules picker runs
    # next, and a ValueError after it would discard that selection too.
    max_candidates = prompt_int(
        f"\n\tMax candidates to generate ({ctx.omenMaxCandidates}): ",
        default=ctx.omenMaxCandidates,
        minimum=1,
    )
    if max_candidates is None:
        return

    selected_rules = _select_rules(ctx)
    if selected_rules is None:
        return

    for chain in selected_rules:
        ctx.hcatOmen(ctx.hcatHashType, ctx.hcatHashFile, max_candidates, chain)


def _markov_pick_training_source(ctx: Any):
    """Prompt user to select markov training source. Returns file path or None (user cancelled with 'q')."""
    out_path = f"{ctx.hcatHashFile}.out"
    has_cracked = os.path.isfile(out_path) and os.path.getsize(out_path) > 0

    entries_meta = ctx.list_wordlist_entries(ctx.hcatWordlists)
    # Print the grid once, outside the retry loop — see _pick_training_wordlist.
    entries = []
    entry_styles = []
    if has_cracked:
        entries.append("0) Cracked passwords (current session)")
        entry_styles.append(None)
    entries.extend(
        f"{i}) {entry.name}/" if entry.is_dir else f"{i}) {entry.name}"
        for i, entry in enumerate(entries_meta, start=1)
    )
    entry_styles.extend("\033[36m" if entry.is_dir else None for entry in entries_meta)
    if entries:
        max_len = max((len(e) for e in entries), default=24)
        print_multicolumn_list(
            "Markov Training Source",
            entries,
            min_col_width=max_len,
            max_col_width=max_len,
            styles=entry_styles,
        )
    get_ui().say("\tp. Enter a custom path")
    get_ui().say("\tq. Cancel")
    choices = _entry_choices(entries) + _PATH_OR_CANCEL
    while True:
        sel = get_ui().ask("\n\tSelect training source: ", choices=choices).strip()
        if sel.lower() == "q":
            return None
        if sel == "0" and has_cracked:
            return out_path
        if sel.lower() == "p":
            path = ctx.select_file_with_autocomplete(
                "\tPath to training file (tab to autocomplete)"
            )
            return path.strip() if path else None
        try:
            idx = int(sel)
            if 1 <= idx <= len(entries_meta):
                entry = entries_meta[idx - 1]
                if entry.is_dir:
                    # Training takes one corpus file. Refusing here beats
                    # failing inside hcatOmenTrain/hcatMarkovTrain, where the
                    # error names a path and not the mistake.
                    get_ui().warn(
                        f"\t[!] {entry.name}/ is a directory. "
                        "Pick a single file, or use 'p' for a path."
                    )
                    continue
                return os.path.join(ctx.hcatWordlists, entry.name)
        except (ValueError, IndexError):
            pass
        get_ui().warn("\t[!] Invalid selection.")


# hashcat <= 6 has -1 through -4; hashcat 7 added -5 through -8.
_CLASSIC_CHARSET_SLOTS = ("1", "2", "3", "4")
_EXTENDED_CHARSET_SLOTS = ("5", "6", "7", "8")
_EXTENDED_CHARSET_MAJOR = 7


_custom_charset_slots = tokenmask.custom_charset_slots


def _hashcat_major(ctx: Any) -> int | None:
    """Best-effort major version of the hashcat this run will invoke."""
    hcat_bin = getattr(ctx, "hcatBin", None)
    if not isinstance(hcat_bin, str) or not hcat_bin:
        return None
    return hashcat_major_version(hcat_bin)


def _extended_charsets_available(ctx: Any) -> bool:
    """Whether ?5-?8 can be used. Unknown versions are assumed too old."""
    major = _hashcat_major(ctx)
    return major is not None and major >= _EXTENDED_CHARSET_MAJOR


def _warn_if_extended_unsupported(ctx: Any, slots: list[int]) -> None:
    """Say so when a mask uses ?5-?8 on a hashcat known to predate them.

    Only a *known* older version warns: if the version could not be read, the
    mask goes through and hashcat reports the problem itself, which beats
    refusing a mask that would have worked.
    """
    if not any(slot > len(_CLASSIC_CHARSET_SLOTS) for slot in slots):
        return
    major = _hashcat_major(ctx)
    if major is None or major >= _EXTENDED_CHARSET_MAJOR:
        return
    get_ui().warn(
        f"\t[!] ?5-?8 need hashcat 7 or newer; this is hashcat {major}. "
        "The mask will be rejected."
    )


def _prompt_increment() -> tuple[bool, str, str]:
    """Ask whether to run the mask incrementally, and for optional bounds.

    Returns ``(increment, min, max)`` with the bounds as strings so that a
    blank answer stays blank all the way down to the command builder — an
    omitted bound is hashcat's own default, not a number to invent here.
    """
    if get_ui().ask("\nIncrement mask length? (y/N): ").strip().lower() not in (
        "y",
        "yes",
    ):
        return False, "", ""

    get_ui().say("\tLeave both blank to increment over the full keyspace of the mask.")
    low = _prompt_length("\tIncrement min [blank for full keyspace]: ")
    while True:
        high = _prompt_length("\tIncrement max [blank for full keyspace]: ")
        if low and high and int(high) < int(low):
            get_ui().warn(f"\t[!] Increment max must be at least {low}.")
            continue
        return True, low, high


def _prompt_length(prompt: str) -> str:
    """Read an optional positive integer, re-asking until the answer is one."""
    while True:
        answer = get_ui().ask(prompt).strip()
        if not answer:
            return ""
        if answer.isdigit() and int(answer) > 0:
            return answer
        get_ui().warn("\t[!] Enter a positive whole number, or leave blank.")


def adhoc_mask_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Ad-hoc Mask")
    get_ui().say("\n\tAd-hoc Mask Attack")
    get_ui().say("\t1. Type a mask")
    get_ui().say("\t2. Use a mask file (.hcmask)")
    choice = get_ui().ask("\tSelect [1]: ").strip() or "1"

    if choice == "2":
        masks_dir = os.path.join(ctx.hate_path, "masks")
        mask = ctx.select_file_with_autocomplete(
            "\tPath to mask file (tab to autocomplete)",
            base_dir=masks_dir,
        )
        mask = mask.strip() if mask else ""
        if not mask:
            return
        if not os.path.isfile(mask):
            get_ui().warn(f"\t[!] Mask file not found: {mask}")
            return
        increment, inc_min, inc_max = _prompt_increment()
        ctx.hcatAdHocMask(
            ctx.hcatHashType,
            ctx.hcatHashFile,
            mask,
            "",
            increment=increment,
            increment_min=inc_min,
            increment_max=inc_max,
        )
        return

    custom_range = "?1-?8" if _extended_charsets_available(ctx) else "?1-?4"
    get_ui().say(
        "\nEnter a hashcat mask. Tokens: ?l=lower ?u=upper ?d=digit ?s=special "
        f"?a=all ?b=binary {custom_range}=custom"
    )
    mask = get_ui().ask("Mask (e.g. ?u?l?l?l?d?d): ").strip()
    if not mask:
        return

    slots = _custom_charset_slots(mask)
    _warn_if_extended_unsupported(ctx, slots)

    charset_flags = []
    for i in slots:
        cs = get_ui().ask(f"Custom charset -{i} [leave blank to skip]: ").strip()
        if cs:
            charset_flags.extend([f"-{i}", cs])
        else:
            # A blank answer skips this slot only: a mask may use ?1 and ?3
            # without defining ?2 (issue #205). Since the slot was only asked
            # about because the mask uses it, say what skipping costs.
            get_ui().warn(
                f"\t[!] ?{i} is used in the mask but left undefined - "
                "hashcat will reject the mask."
            )

    increment, inc_min, inc_max = _prompt_increment()

    ctx.hcatAdHocMask(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        mask,
        " ".join(charset_flags),
        increment=increment,
        increment_min=inc_min,
        increment_max=inc_max,
    )


def token_mask_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Token Mask")
    get_ui().say("\n\tToken Mask Attack")
    if not tokenmask.supports_tokenmask(ctx.hcatBin):
        get_ui().warn(
            "\t[!] This hashcat build has no attack mode 13 (Token Mask). "
            "It needs a hashcat built from master after 2026-11-26."
        )
        return
    get_ui().say(
        "\tEach ?1-?8 position draws a whole token: a line of a tokenset file, "
        "or an inline charset."
    )
    get_ui().say(
        "\tThe built-ins ?l ?u ?d ?s ?a ?b are still single bytes. One mask "
        "per run; mask files are not supported."
    )
    mask = get_ui().ask("\tMask (e.g. ?1?1?d?d): ").strip()
    if not mask:
        return

    slots = _custom_charset_slots(mask)
    if not slots:
        get_ui().warn(
            "\t[!] This mask uses no ?1-?8 slot, so it is an ordinary byte mask. "
            "Use Ad-hoc Mask (menu 14) instead."
        )
        return

    tokensets = tokenmask.list_tokensets(
        tokenmask.tokenset_search_dirs(ctx.hcatBin, getattr(ctx, "hcatPath", ""))
    )
    choices = [(str(n), name) for n, (name, _path) in enumerate(tokensets, 1)]
    names_by_path = {path: name for name, path in tokensets}
    charsets: dict[int, str] = {}
    for slot in slots:
        if slot in charsets:
            continue
        while True:
            if tokensets:
                get_ui().say("\n\tAvailable tokensets:")
                for n, name in choices:
                    get_ui().say(f"\t[{n}] {name}")
            else:
                get_ui().say("\n\tNo shipped tokensets were found.")
            answer = (
                get_ui()
                .ask(
                    f"\tCharset for ?{slot} (number, file path, or inline like ?l?d): ",
                    choices=choices,
                )
                .strip()
            )
            if answer.isdigit() and tokensets:
                index = int(answer)
                if not 1 <= index <= len(tokensets):
                    get_ui().warn(
                        f"\t[!] Pick a number from 1 to {len(tokensets)}, "
                        "or type a path or charset."
                    )
                    continue
                value = tokensets[index - 1][1]
            else:
                try:
                    value = tokenmask.resolve_charset(answer, tokensets)
                except ValueError:
                    get_ui().warn("\t[!] A charset is required.")
                    continue
                if tokenmask.looks_like_missing_tokenset(answer, value):
                    get_ui().warn(
                        f"\t[!] No tokenset named '{value}' was found; using it "
                        "as an inline charset of its literal bytes."
                    )
            break

        if names_by_path.get(value) in tokenmask.LATIN_ACCENT_SETS:
            widen = get_ui().ask(
                f"\tThat set holds only accented letters. Add a-z and A-Z to ?{slot}? (Y/n): "
            )
            if widen.strip().lower() not in ("n", "no"):
                try:
                    charsets = tokenmask.widen_with_ascii(charsets, slot, value, slots)
                    continue
                except ValueError as exc:
                    get_ui().warn(f"\t[!] {exc}; keeping the file as-is.")
        charsets[slot] = value

    get_ui().say("\n\tIncrement bounds count token positions, not bytes.")
    increment, inc_min, inc_max = _prompt_increment()

    ctx.hcatTokenMask(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        mask,
        charsets,
        increment=increment,
        increment_min=inc_min,
        increment_max=inc_max,
    )


def association_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Association")
    get_ui().say("\n\tAssociation Attack")
    if not association.supports_association(ctx.hcatBin):
        get_ui().warn(
            "\t[!] This hashcat build has no account-aware association attack "
            "(-a 9 without a wordlist). It needs a hashcat built from master "
            "after 2026-09-12."
        )
        return
    hash_type = str(ctx.hcatHashType)
    if association.association_kind(hash_type) is None:
        get_ui().warn(f"\t[!] {association.refusal_reason(hash_type)}")
        return
    get_ui().say(
        "\tEach hash is tried only with candidates built from its own account "
        "name, so a large hash list is many small attacks."
    )
    get_ui().say(
        "\tPhases: words (the name's words as they stand), rules (the words "
        "through a rule list), pcfg (a grammar around them; it never ends)."
    )
    answer = get_ui().ask("\tPhases [words,rules]: ").strip()
    phases = (
        tuple(p.strip() for p in answer.split(",") if p.strip())
        or association.DEFAULT_PHASES
    )
    rule_file = None
    rule_max = None
    if "rules" in phases:
        raw = _rule_select_file(
            ctx,
            "\tRule file for the rules phase (blank for hashcat's "
            "rules/rockyou-30000.rule): ",
        )
        if raw:
            expanded = os.path.expanduser(raw)
            path = (
                expanded
                if os.path.isabs(expanded)
                else os.path.join(ctx.rulesDirectory, expanded)
            )
            if not os.path.isfile(path):
                get_ui().warn(f"\t[!] Rule file not found: {raw}")
                return
            rule_file = path
        raw_max = get_ui().ask("\tHow many rules of it to use [1000]: ").strip()
        if raw_max:
            if not raw_max.isdigit() or int(raw_max) == 0:
                get_ui().warn("\t[!] The rule count must be a whole number above 0.")
                return
            rule_max = int(raw_max)
    ctx.hcatAssociation(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        phases=phases,
        rule_file=rule_file,
        rule_max=rule_max,
    )


def table_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Table")
    get_ui().say("\n\tTable Attack")
    if not table_attack.supports_table(ctx.hcatBin):
        get_ui().warn(
            "\t[!] This hashcat build has no attack mode 5 (Table). It needs a "
            "hashcat built from master after 2026-09-10."
        )
        return
    get_ui().say(
        "\tEach character (or token) of each word is replaced from the tables, "
        "choosing independently at every position: leetspeak, case, emoji, or "
        "a keyboard layout."
    )
    get_ui().say(
        "\t[*] template=1 and maxperm=N are set from the command line: "
        "hate_crack table ... --template --maxperm N"
    )
    _configure_readline(_wordlist_path_completer(ctx))
    try:
        raw = get_ui().ask("\tWordlist (tab to autocomplete): ").strip()
    finally:
        readline.set_completer(None)
    if not raw:
        get_ui().warn("\t[!] A wordlist is required.")
        return
    wordlist = ctx._resolve_wordlist_path(raw, ctx.hcatWordlists)
    if not wordlist or not os.path.isfile(wordlist):
        get_ui().warn(f"\t[!] Wordlist not found: {raw}")
        return

    tables = table_attack.list_tables(
        table_attack.table_search_dirs(ctx.hcatBin, getattr(ctx, "hcatPath", ""))
    )
    choices = [(str(n), name) for n, (name, _path) in enumerate(tables, 1)]
    if tables:
        get_ui().say("\n\tAvailable tables:")
        for n, name in choices:
            get_ui().say(f"\t[{n}] {name}")
    else:
        get_ui().say("\n\tNo shipped tables were found; type a table file path.")
    answer = get_ui().ask(
        "\tTables (numbers, names or paths, comma-separated): ", choices=choices
    )
    picked: list[str] = []
    layout = False
    for item in (part.strip() for part in answer.split(",")):
        if not item:
            continue
        if item.isdigit() and 1 <= int(item) <= len(tables):
            name, path = tables[int(item) - 1]
        else:
            path = table_attack.resolve_table(item, tables)
            name = item
            if path is None:
                get_ui().warn(f"\t[!] No table named or found at '{item}'.")
                return
        layout = layout or table_attack.is_layout(name) or table_attack.is_layout(path)
        picked.append(path)
    if not picked:
        get_ui().warn("\t[!] At least one table is needed.")
        return

    identity = True
    if layout:
        off = get_ui().ask(
            "\tA layout table converts whole words. Run with identity=0 "
            "(convert every matching character)? (Y/n): "
        )
        identity = off.strip().lower() in ("n", "no")
    raw_cap = (
        get_ui()
        .ask("\tKeep at most N replacements per source, cap=N (blank for no limit): ")
        .strip()
    )
    cap = None
    if raw_cap:
        if not raw_cap.isdigit():
            get_ui().warn("\t[!] cap must be a whole number.")
            return
        cap = int(raw_cap)
    single = False
    if identity:
        one = get_ui().ask(
            "\tOne substitution per candidate instead of every combination, "
            "single=1? (y/N): "
        )
        single = one.strip().lower() in ("y", "yes")
    ctx.hcatTable(
        ctx.hcatHashType,
        ctx.hcatHashFile,
        wordlist,
        picked,
        cap=cap,
        single=single,
        identity=identity,
    )


def markov_brute_force(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Markov Brute Force")
    get_ui().say("\n\tMarkov Brute Force Attack")
    hcstat2_path = f"{ctx.hcatHashFile}.hcstat2"
    need_training = True

    if os.path.isfile(hcstat2_path):
        get_ui().say(f"\n\tMarkov table found: {hcstat2_path}")
        get_ui().say("\t1. Use existing table")
        get_ui().say("\t2. Generate new table (overwrites existing)")
        get_ui().say("\t3. Cancel")
        choice = get_ui().ask("\n\tChoice: ").strip()
        if choice == "1":
            need_training = False
        elif choice == "3":
            return
        elif choice != "2":
            return
    else:
        get_ui().say("\n\tNo markov table found. Generation is required.")

    if need_training:
        source = _markov_pick_training_source(ctx)
        if not source:
            return
        if not ctx.hcatMarkovTrain(source, ctx.hcatHashFile):
            get_ui().warn("\n\t[!] Markov table generation failed. Aborting.")
            return

    hcatMinLen = int(
        get_ui().ask("\nEnter the minimum password length to brute force (1): ") or 1
    )
    hcatMaxLen = int(
        get_ui().ask("\nEnter the maximum password length to brute force (7): ") or 7
    )
    ctx.hcatMarkovBruteForce(ctx.hcatHashType, ctx.hcatHashFile, hcatMinLen, hcatMaxLen)


def combipow_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Combipow")
    wordlist = None
    while wordlist is None:
        path = ctx.select_file_with_autocomplete(
            "Enter path to wordlist (max 63 lines recommended, tab to autocomplete)",
            base_dir=ctx.hcatWordlists,
        )
        path = path.strip() if path else ""
        if not path:
            continue
        if not os.path.isfile(path):
            get_ui().warn(f"[!] File not found: {path}")
            continue
        with ctx._open_wordlist(path) as fh:
            line_count = sum(1 for _ in fh)
        if line_count > 63:
            get_ui().warn(
                f"[!] Wordlist has {line_count} lines (max 63). combipow generates 2^n-1 combinations."
            )
            return
        if line_count > 20:
            get_ui().say(
                f"[*] Warning: {line_count} lines will generate a large number of combinations."
            )
        wordlist = path
    use_space_sep = (
        get_ui().ask("\nAdd spaces between words? (Y/n): ").strip().lower() != "n"
    )
    ctx.hcatCombipow(ctx.hcatHashType, ctx.hcatHashFile, wordlist, use_space_sep)


def generate_rules_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Random Rules")
    get_ui().say("\n" + "=" * 60)
    get_ui().say("RANDOM RULES ATTACK")
    get_ui().say("=" * 60)
    get_ui().say(
        "Generates random hashcat mutation rules and applies them to a wordlist."
    )
    get_ui().say(
        "Use when known rulesets are exhausted - a chaos mode for rule-space exploration."
    )
    get_ui().say("=" * 60)

    raw_count = get_ui().ask("\nNumber of random rules to generate (65536): ").strip()
    try:
        rule_count = int(raw_count) if raw_count else 65536
        if rule_count < 1:
            get_ui().warn("[!] Rule count must be at least 1.")
            return
    except ValueError:
        get_ui().warn("[!] Invalid rule count.")
        return

    entries_meta = ctx.list_wordlist_entries(ctx.hcatWordlists)
    wordlist_entries = [
        f"{i}) {entry.name}/" if entry.is_dir else f"{i}) {entry.name}"
        for i, entry in enumerate(entries_meta, start=1)
    ]
    entry_styles = ["\033[36m" if entry.is_dir else None for entry in entries_meta]
    max_entry_len = max((len(e) for e in wordlist_entries), default=24)
    wordlist_choices = _entry_choices(wordlist_entries)
    print_multicolumn_list(
        "Wordlists",
        wordlist_entries,
        min_col_width=max_entry_len,
        max_col_width=max_entry_len,
        styles=entry_styles,
    )

    def path_completer(text, state):
        base = ctx.hcatWordlists
        if not text:
            pattern = os.path.join(base, "*")
            matches = glob.glob(pattern)
        else:
            text = os.path.expanduser(text)
            if text.startswith(("/", "./", "../", "~")):
                matches = glob.glob(text + "*")
            else:
                pattern = os.path.join(base, text + "*")
                matches = glob.glob(pattern)
        matches = [m + "/" if os.path.isdir(m) else m for m in matches]
        try:
            return matches[state]
        except IndexError:
            return None

    _configure_readline(path_completer)

    wordlist_choice = None
    while wordlist_choice is None:
        try:
            raw_choice = get_ui().ask(
                "\nEnter path of wordlist (tab to autocomplete).\n"
                f"Press Enter for default wordlist directory [{ctx.hcatWordlists}]: ",
                choices=wordlist_choices,
            )
            raw_choice = raw_choice.strip()
            if raw_choice == "":
                wordlist_choice = ctx.hcatWordlists
            elif raw_choice.isdigit() and 1 <= int(raw_choice) <= len(entries_meta):
                chosen = os.path.join(
                    ctx.hcatWordlists, entries_meta[int(raw_choice) - 1].name
                )
                if os.path.isdir(chosen) or os.path.isfile(chosen):
                    wordlist_choice = chosen
                    get_ui().say(str(wordlist_choice))
                else:
                    get_ui().warn(f"[!] {chosen} no longer exists.")
            elif os.path.exists(raw_choice):
                wordlist_choice = raw_choice
            else:
                get_ui().warn("[!] Wordlist not found. Please enter a valid path.")
                readline.set_completer(None)
                return
        except ValueError:
            get_ui().say("Please enter a valid number.")
    readline.set_completer(None)

    ctx.hcatGenerateRules(
        ctx.hcatHashType, ctx.hcatHashFile, rule_count, wordlist_choice
    )


def restore_potfile_output(ctx: Any) -> None:
    get_ui().say("\n" + "=" * 60)
    get_ui().say("REGENERATE .out FROM POT FILE")
    get_ui().say("=" * 60)
    get_ui().say("Rebuilds <hashfile>.out from the hashcat POT file, replacing its")
    get_ui().say("current contents. Useful when the output file has been truncated or")
    get_ui().say("lost but the POT file still holds the cracked hashes.")
    get_ui().say("=" * 60 + "\n")

    ctx.restore_from_potfile()


def ngram_attack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("N-gram")
    get_ui().say("\n" + "=" * 60)
    get_ui().say("NGRAM ATTACK")
    get_ui().say("=" * 60)
    get_ui().say("Generates n-gram candidates from a corpus file via ngramX.bin.")
    get_ui().say("Gzip-compressed corpus files are auto-detected and decompressed.")
    get_ui().say("=" * 60)

    corpus = ctx.select_file_with_autocomplete(
        "Select corpus file (tab to autocomplete)",
        base_dir=ctx.hcatWordlists,
    )
    if not corpus:
        get_ui().say("No corpus selected. Aborting ngram attack.")
        return

    group_size_raw = get_ui().ask("\nEnter n-gram group size (3): ").strip()
    try:
        group_size = int(group_size_raw) if group_size_raw else 3
    except ValueError:
        get_ui().warn("[!] Invalid group size. Using default of 3.")
        group_size = 3

    ctx.hcatNgramX(ctx.hcatHashType, ctx.hcatHashFile, corpus, group_size)


def permute_crack(ctx: Any) -> None:
    _notify.prompt_notify_for_attack("Permute")
    get_ui().say("\n" + "=" * 60)
    get_ui().say("PERMUTATION ATTACK")
    get_ui().say("=" * 60)
    get_ui().say(
        "Generates ALL character permutations of each word in a targeted wordlist."
    )
    get_ui().say(
        "WARNING: Scales as N! per word. Only practical for words up to ~8 characters."
    )
    get_ui().say(
        "Best for: short targeted wordlists (names, abbreviations, known fragments)."
    )
    get_ui().say("=" * 60)

    def path_completer(text, state):
        base = ctx.hcatWordlists
        if not text:
            pattern = os.path.join(base, "*")
            matches = glob.glob(pattern)
        else:
            text = os.path.expanduser(text)
            if text.startswith(("/", "./", "../", "~")):
                matches = glob.glob(text + "*")
            else:
                pattern = os.path.join(base, text + "*")
                matches = glob.glob(pattern)
        matches = [m + "/" if os.path.isdir(m) else m for m in matches]
        try:
            return matches[state]
        except IndexError:
            return None

    _configure_readline(path_completer)

    wordlist_path = None
    while wordlist_path is None:
        raw = (
            get_ui()
            .ask("\nEnter path to a wordlist FILE (tab to autocomplete): ")
            .strip()
        )
        if not raw:
            continue
        if not os.path.exists(raw):
            get_ui().warn(f"[!] Path not found: {raw}")
            continue
        if os.path.isdir(raw):
            get_ui().warn(
                "[!] A directory was provided. Please enter a single wordlist file."
            )
            continue
        wordlist_path = raw
    readline.set_completer(None)

    ctx.hcatPermute(ctx.hcatHashType, ctx.hcatHashFile, wordlist_path)


def combinator_submenu(ctx: Any) -> None:
    items = [
        ("1", "Combinator Attack (2-8 wordlists)"),
        ("2", "YOLO Combinator Attack"),
        ("3", "Middle Combinator Attack"),
        ("4", "Thorough Combinator Attack"),
        ("99", "Back to Main Menu"),
    ]
    while True:
        choice = interactive_menu(items, title="\nCombinator Attacks:")
        if choice is None or choice == "99":
            break
        elif choice == "1":
            combinator_crack(ctx)
        elif choice == "2":
            yolo_combination(ctx)
        elif choice == "3":
            middle_combinator(ctx)
        elif choice == "4":
            thorough_combinator(ctx)


def _rule_select_file(ctx: Any, prompt: str = "Rule file: ") -> str:
    """Prompt for a rule file path with tab-autocomplete."""
    import glob as _glob

    def rule_completer(text: str, state: int) -> str | None:
        base = ctx.rulesDirectory
        if not text:
            pattern = os.path.join(base, "*")
        else:
            text = os.path.expanduser(text)
            if text.startswith(("/", "./", "../", "~")):
                pattern = text + "*"
            else:
                pattern = os.path.join(base, text + "*")
        # Glob once per branch, on the same resolved pattern, then filter and
        # mark from that single candidate list -- deriving directory markers
        # from a separately hardcoded join broke the free-path branches
        # (./..., ../...), since os.path.join only discards `base` when the
        # second argument is absolute.
        candidates = _glob.glob(pattern)
        matches = [
            entry + "/" if os.path.isdir(entry) else entry
            for entry in candidates
            # Directories are always offered -- you have to be able to walk
            # into one. Files are limited to *.rule, matching the empty-input
            # case, so typing a character does not surface notes or backups
            # the empty prompt hides. Filtering post-glob (rather than baking
            # ".rule" into the glob pattern) keeps incremental completion
            # working once the typed text reaches the extension itself, e.g.
            # "best64.r" still matches "best64.rule".
            if os.path.isdir(entry) or entry.endswith(".rule")
        ]
        matches = sorted(set(matches))
        try:
            return matches[state]
        except IndexError:
            return None

    _configure_readline(rule_completer)
    try:
        return get_ui().ask(prompt).strip()
    finally:
        readline.set_completer(None)


def _prompt_mask_rule_file(ctx: Any) -> str | None:
    """Ask for an optional rule file to apply to every mask candidate.

    Asked only when this hashcat applies rules outside ``-a 0``, so older
    builds see exactly today's prompts. A bare name resolves against the
    rules directory.
    """
    if not mask_rules.supports_mask_rules(ctx.hcatBin):
        return None
    raw = _rule_select_file(
        ctx, "\nRule file to apply to every candidate (blank for none): "
    )
    if not raw:
        return None
    expanded = os.path.expanduser(raw)
    if os.path.isabs(expanded):
        path = expanded
    else:
        # A bare name lives in the rules directory; the completer also offers
        # ./ and ../ paths, which mean the current directory.
        path = os.path.join(ctx.rulesDirectory, expanded)
        if not os.path.isfile(path):
            path = expanded
    if not os.path.isfile(path):
        get_ui().warn(f"[!] Rule file not found: {raw}; running without rules.")
        return None
    return path


def rule_cleanup_handler(ctx: Any) -> None:
    """Clean a rule file using cleanup-rules.bin."""
    get_ui().say("\nClean rule file - removes invalid and duplicate rules.")
    get_ui().say(
        "Reads an input rule file and writes cleaned rules to an output file.\n"
    )
    infile = _rule_select_file(ctx, "Input rule file (tab to autocomplete): ")
    if not infile or not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outfile = ctx.select_file_with_autocomplete(
        "Output file path (tab to autocomplete)"
    )
    outfile = outfile.strip() if outfile else ""
    if not outfile:
        get_ui().warn("[!] Output path required.")
        return
    get_ui().say(f"\nCleaning {infile} -> {outfile}")
    if ctx.rules_cleanup(infile, outfile):
        get_ui().say("[+] Done.")
    else:
        get_ui().warn("[!] Cleanup failed.")


def rule_optimize_handler(ctx: Any) -> None:
    """Optimize a rule file using rules_optimize.bin."""
    get_ui().say("\nOptimize rule file - consolidates redundant operations.")
    infile = _rule_select_file(ctx, "Input rule file: ")
    if not infile or not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outfile = ctx.select_file_with_autocomplete(
        "Output file path (tab to autocomplete)"
    )
    outfile = outfile.strip() if outfile else ""
    if not outfile:
        get_ui().warn("[!] Output path required.")
        return
    get_ui().say(f"\nOptimizing {infile} -> {outfile}")
    if ctx.rules_optimize(infile, outfile):
        get_ui().say("[+] Done.")
    else:
        get_ui().warn("[!] Optimize failed.")


def rule_cleanup_and_optimize_handler(ctx: Any) -> None:
    """Clean then optimize a rule file."""
    import tempfile

    get_ui().say("\nClean and optimize rule file (both operations in sequence).")
    infile = _rule_select_file(ctx, "Input rule file: ")
    if not infile or not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outfile = ctx.select_file_with_autocomplete(
        "Output file path (tab to autocomplete)"
    )
    outfile = outfile.strip() if outfile else ""
    if not outfile:
        get_ui().warn("[!] Output path required.")
        return
    with tempfile.NamedTemporaryFile(suffix=".rule", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        get_ui().say(f"\nStep 1/2: Cleaning {infile}...")
        if not ctx.rules_cleanup(infile, tmp_path):
            get_ui().warn("[!] Cleanup failed.")
            return
        get_ui().say(f"Step 2/2: Optimizing -> {outfile}...")
        if ctx.rules_optimize(tmp_path, outfile):
            get_ui().say("[+] Done.")
        else:
            get_ui().warn("[!] Optimize failed.")
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


def rule_tools_submenu(ctx: Any) -> None:
    from hate_crack.menu import interactive_menu

    items = [
        ("1", "Clean rule file (remove invalid/duplicate rules)"),
        ("2", "Optimize rule file (consolidate redundant operations)"),
        ("3", "Clean and optimize rule file (both)"),
        ("4", "Download rules from Hashmob.net"),
        ("5", "Analyze Hashcat rules (opcode statistics)"),
        ("99", "Back to Main Menu"),
    ]
    while True:
        choice = interactive_menu(items, title="\nRule File Tools:")
        if choice is None or choice == "99":
            break
        elif choice == "1":
            rule_cleanup_handler(ctx)
        elif choice == "2":
            rule_optimize_handler(ctx)
        elif choice == "3":
            rule_cleanup_and_optimize_handler(ctx)
        elif choice == "4":
            download_hashmob_rules(print_fn=print, rules_dir=ctx.rulesDirectory)
        elif choice == "5":
            ctx.analyze_rules()


def mask_tools_submenu(ctx: Any) -> None:
    from hate_crack.menu import interactive_menu

    items = [
        ("1", "Download masks from Hashmob.net"),
        ("99", "Back to Main Menu"),
    ]
    while True:
        choice = interactive_menu(items, title="\nMask Tools:")
        if choice is None or choice == "99":
            break
        elif choice == "1":
            download_hashmob_masks(print_fn=print, masks_dir=None)


def wordlist_filter_length(ctx: Any) -> None:
    """Prompt for paths and lengths, then filter wordlist by word length."""
    infile = ctx.select_file_with_autocomplete(
        "\n[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
    ).strip()
    if not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outfile = ctx.select_file_with_autocomplete(
        "[*] Enter path to output wordlist"
    ).strip()
    if not outfile:
        get_ui().warn("[!] Output path cannot be empty.")
        return
    min_len = prompt_int("Minimum length: ", default=0, minimum=0)
    if min_len is None:
        return
    max_len = prompt_int("Maximum length: ", default=0, minimum=0)
    if max_len is None:
        return
    if ctx.wordlist_filter_len(infile, outfile, min_len, max_len):
        get_ui().say(f"\n[*] Filtered wordlist written to: {outfile}")
    else:
        get_ui().warn("[!] Filter failed.")


def wordlist_filter_charclass_include(ctx: Any) -> None:
    """Prompt for paths and mask, then keep only words matching required char classes."""
    infile = ctx.select_file_with_autocomplete(
        "\n[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
    ).strip()
    if not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outfile = ctx.select_file_with_autocomplete(
        "[*] Enter path to output wordlist"
    ).strip()
    if not outfile:
        get_ui().warn("[!] Output path cannot be empty.")
        return
    get_ui().say(
        "[*] Char class mask: 1=lowercase, 2=uppercase, 4=digit, 8=symbol (additive, e.g. 3=lower+upper)"
    )
    mask = prompt_int("Mask value: ", default=0, minimum=0)
    if mask is None:
        return
    if ctx.wordlist_filter_req_include(infile, outfile, mask):
        get_ui().say(f"\n[*] Filtered wordlist written to: {outfile}")
    else:
        get_ui().warn("[!] Filter failed.")


def wordlist_filter_charclass_exclude(ctx: Any) -> None:
    """Prompt for paths and mask, then remove words containing excluded char classes."""
    infile = ctx.select_file_with_autocomplete(
        "\n[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
    ).strip()
    if not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outfile = ctx.select_file_with_autocomplete(
        "[*] Enter path to output wordlist"
    ).strip()
    if not outfile:
        get_ui().warn("[!] Output path cannot be empty.")
        return
    get_ui().say(
        "[*] Char class mask: 1=lowercase, 2=uppercase, 4=digit, 8=symbol (additive)"
    )
    mask = prompt_int("Mask value: ", default=0, minimum=0)
    if mask is None:
        return
    if ctx.wordlist_filter_req_exclude(infile, outfile, mask):
        get_ui().say(f"\n[*] Filtered wordlist written to: {outfile}")
    else:
        get_ui().warn("[!] Filter failed.")


def wordlist_cut_substring(ctx: Any) -> None:
    """Prompt for paths, offset, and optional length, then extract substring from each word."""
    infile = ctx.select_file_with_autocomplete(
        "\n[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
    ).strip()
    if not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outfile = ctx.select_file_with_autocomplete(
        "[*] Enter path to output wordlist"
    ).strip()
    if not outfile:
        get_ui().warn("[!] Output path cannot be empty.")
        return
    offset = prompt_int("Byte offset to start from: ", default=0, minimum=0)
    if offset is None:
        return
    # Not prompt_int: blank here means "rest of the line", which is None
    # rather than a number, and prompt_int reserves None for cancel.
    length = None
    while True:
        raw_length = get_ui().ask("Length (leave blank for rest of line): ").strip()
        if not raw_length:
            break
        if raw_length.lower() == "q":
            return
        if raw_length.isdigit():
            length = int(raw_length)
            break
        get_ui().warn(f"\t[!] Not a number: {raw_length}")
    if ctx.wordlist_cutb(infile, outfile, offset, length):
        get_ui().say(f"\n[*] Output written to: {outfile}")
    else:
        get_ui().warn("[!] Cut failed.")


def wordlist_split_by_length(ctx: Any) -> None:
    """Prompt for input wordlist and output directory, then split by word length."""
    infile = ctx.select_file_with_autocomplete(
        "\n[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
    ).strip()
    if not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outdir = ctx.select_file_with_autocomplete(
        "[*] Enter output directory path"
    ).strip()
    if not outdir:
        get_ui().warn("[!] Output directory cannot be empty.")
        return
    os.makedirs(outdir, exist_ok=True)
    if ctx.wordlist_splitlen(infile, outdir):
        get_ui().say(f"\n[*] Split wordlists written to: {outdir}")
    else:
        get_ui().warn("[!] Split failed.")


def wordlist_subtract_words(ctx: Any) -> None:
    """Prompt for mode then remove matching lines from a wordlist."""
    get_ui().say("\n[*] Subtract mode:")
    get_ui().say("    1. Single remove file (rli2 - faster for one file)")
    get_ui().say("    2. Multiple remove files (rli)")
    mode = get_ui().ask("Choose mode (1/2): ").strip()

    if mode == "1":
        infile = ctx.select_file_with_autocomplete(
            "[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
        ).strip()
        if not os.path.isfile(infile):
            get_ui().warn(f"[!] File not found: {infile}")
            return
        remove_file = ctx.select_file_with_autocomplete(
            "[*] Enter path to wordlist to subtract", base_dir=ctx.hcatWordlists
        ).strip()
        if not os.path.isfile(remove_file):
            get_ui().warn(f"[!] File not found: {remove_file}")
            return
        outfile = ctx.select_file_with_autocomplete(
            "[*] Enter path to output wordlist"
        ).strip()
        if not outfile:
            get_ui().warn("[!] Output path cannot be empty.")
            return
        if ctx.wordlist_subtract_single(infile, remove_file, outfile):
            get_ui().say(f"\n[*] Result written to: {outfile}")
        else:
            get_ui().warn("[!] Subtraction failed.")
    elif mode == "2":
        infile = ctx.select_file_with_autocomplete(
            "[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
        ).strip()
        if not os.path.isfile(infile):
            get_ui().warn(f"[!] File not found: {infile}")
            return
        outfile = ctx.select_file_with_autocomplete(
            "[*] Enter path to output wordlist"
        ).strip()
        if not outfile:
            get_ui().warn("[!] Output path cannot be empty.")
            return
        # allow_multiple returns a list once the input contains a comma, which
        # is exactly the case this prompt is for -- so normalise instead of
        # assuming a string.
        raw = ctx.select_file_with_autocomplete(
            "[*] Enter remove file paths",
            allow_multiple=True,
            base_dir=ctx.hcatWordlists,
        )
        remove_files = _as_path_list(raw)
        if not remove_files:
            get_ui().warn("[!] No remove files provided.")
            return
        if ctx.wordlist_subtract(infile, outfile, *remove_files):
            get_ui().say(f"\n[*] Deduplicated wordlist written to: {outfile}")
        else:
            get_ui().warn("[!] Subtraction failed.")
    else:
        get_ui().warn("[!] Invalid mode.")


def wordlist_shard(ctx: Any) -> None:
    """Prompt for input/output base path and shard count, then write all N part files."""
    infile = ctx.select_file_with_autocomplete(
        "\n[*] Enter path to input wordlist", base_dir=ctx.hcatWordlists
    ).strip()
    if not os.path.isfile(infile):
        get_ui().warn(f"[!] File not found: {infile}")
        return
    outbase = ctx.select_file_with_autocomplete(
        "[*] Enter output base path (part numbers are appended, e.g. wl.001)"
    ).strip()
    if not outbase:
        get_ui().warn("[!] Output path cannot be empty.")
        return
    mod = prompt_int("Shard count (e.g. 4 to split into 4 parts): ", default=0)
    if mod is None:
        return
    if mod < 2:
        get_ui().warn("[!] Shard count must be at least 2.")
        return
    width = max(3, len(str(mod)))
    written = []
    for offset in range(mod):
        outfile = f"{outbase}.{offset + 1:0{width}d}"
        if ctx.wordlist_gate(infile, outfile, mod, offset):
            written.append(outfile)
        else:
            get_ui().warn(f"[!] Shard failed at part {offset + 1}: {outfile}")
            return
    get_ui().say(f"\n[*] Wrote {len(written)} shard(s):")
    for path in written:
        get_ui().say(f"    {path}")


def wordlist_optimize(ctx: Any) -> None:
    """Prompt for input wordlists and output directory, then optimize."""
    raw = ctx.select_file_with_autocomplete(
        "\n[*] Enter input wordlist paths (comma-separated files or directories)",
        base_dir=ctx.hcatWordlists,
    ).strip()
    raw_entries = [p.strip() for p in raw.split(",") if p.strip()]
    if not raw_entries:
        get_ui().warn("[!] No input wordlists provided.")
        return
    inputs: list[str] = []
    not_found: list[str] = []
    for entry in raw_entries:
        if os.path.isfile(entry):
            inputs.append(entry)
        elif os.path.isdir(entry):
            files = [os.path.join(entry, f) for f in ctx.list_wordlist_files(entry)]
            if not files:
                get_ui().warn(f"[!] No wordlist files found in: {entry}")
                return
            inputs.extend(files)
        else:
            not_found.append(entry)
    if not_found:
        get_ui().warn("[!] Not found (not a file or directory):")
        for p in not_found:
            get_ui().say(f"    {p}")
        return
    outdir = ctx.select_file_with_autocomplete(
        "[*] Enter output directory path"
    ).strip()
    if not outdir:
        get_ui().warn("[!] Output directory cannot be empty.")
        return
    if ctx.wordlist_optimize(inputs, outdir):
        get_ui().say(f"\n[*] Optimized wordlists written to: {outdir}")
    else:
        get_ui().warn("[!] Optimization failed.")


def hashmob_archives_handler(ctx: Any) -> None:
    """List Hashmob's yearly full-found archive corpora, prompt for a
    selection, and download it. ``download_hashmob_archive`` itself prints
    the size and asks for confirmation before starting."""
    entries = list_hashmob_archives()
    if not entries:
        return
    sel = (
        get_ui()
        .ask(
            "\nEnter the number of the archive to download, 'a' for all, or 'q' to cancel: "
        )
        .strip()
    )
    if not sel or sel.lower() == "q":
        return
    if sel.lower() in ("a", "all"):
        download_all_hashmob_archives(entries)
        return
    try:
        idx = int(sel)
    except ValueError:
        get_ui().warn("[!] Invalid selection.")
        return
    if not (1 <= idx <= len(entries)):
        get_ui().warn("[!] Invalid selection.")
        return
    download_hashmob_archive(entries[idx - 1])


def hashmob_combined_left_handler(ctx: Any) -> None:
    """List Hashmob's per-mode combined-left hash lists, prompt for a mode,
    and download it."""
    files = list_hashmob_combined_left()
    if not files:
        return
    sel = (
        get_ui().ask("\nEnter the hashcat mode to download, or 'q' to cancel: ").strip()
    )
    if not sel or sel.lower() == "q":
        return
    try:
        mode = int(sel)
    except ValueError:
        get_ui().warn("[!] Invalid mode.")
        return
    download_hashmob_combined_left(mode)


def hashmob_downloads_submenu(ctx: Any) -> None:
    """Display the Hashmob Downloads submenu (archives / combined-left)."""
    items = [
        ("1", "Archives (yearly full-found corpora)"),
        ("2", "Combined left lists (per-mode uncracked hashes)"),
        ("99", "Back"),
    ]
    while True:
        choice = interactive_menu(items, title="\nHashmob Downloads:")
        if choice is None or choice == "99":
            break
        elif choice == "1":
            hashmob_archives_handler(ctx)
        elif choice == "2":
            hashmob_combined_left_handler(ctx)


def wordlist_tools_submenu(ctx: Any) -> None:
    """Display the Wordlist Tools submenu and dispatch to the selected handler."""
    items = [
        ("1", "Filter by Length"),
        ("2", "Require Character Classes"),
        ("3", "Exclude Character Classes"),
        ("4", "Extract Substring"),
        ("5", "Split by Length"),
        ("6", "Subtract Wordlist"),
        ("7", "Shard Wordlist"),
        ("8", "Optimize Wordlists"),
        ("9", "Download wordlists from Hashmob.net"),
        ("10", "Download wordlists from Weakpass"),
        ("11", "Hashmob Downloads (archives / combined-left)"),
        ("99", "Back to Main Menu"),
    ]
    while True:
        choice = interactive_menu(items, title="\nWordlist Tools:")
        if choice is None or choice == "99":
            break
        elif choice == "1":
            wordlist_filter_length(ctx)
        elif choice == "2":
            wordlist_filter_charclass_include(ctx)
        elif choice == "3":
            wordlist_filter_charclass_exclude(ctx)
        elif choice == "4":
            wordlist_cut_substring(ctx)
        elif choice == "5":
            wordlist_split_by_length(ctx)
        elif choice == "6":
            wordlist_subtract_words(ctx)
        elif choice == "7":
            wordlist_shard(ctx)
        elif choice == "8":
            wordlist_optimize(ctx)
        elif choice == "9":
            download_hashmob_wordlists(print_fn=print)
        elif choice == "10":
            weakpass_wordlist_menu()
        elif choice == "11":
            hashmob_downloads_submenu(ctx)
