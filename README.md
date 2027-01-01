```
  ___ ___         __             _________                       __
 /   |   \_____ _/  |_  ____     \_   ___ \____________    ____ |  | __
/    ~    \__  \\   __\/ __ \    /    \  \/\_  __ \__  \ _/ ___\|  |/ /
\    Y    // __ \|  | \  ___/    \     \____|  | \// __ \\  \___|    <
 \___|_  /(____  /__|  \___  >____\______  /|__|  (____  /\___  >__|_ \
       \/      \/          \/_____/      \/            \/     \/     \/
```

## Installation

Installing from source is the only supported path. hate_crack is **not**
distributed on PyPI: `pip install hate-crack` resolves to a `0.0.0` placeholder
that fails on purpose and points back here. The name is held only so nobody else
can publish a lookalike under it — see
[`packaging/pypi-placeholder/`](packaging/pypi-placeholder/).

### 1. Install hashcat

Hashcat must be installed and available in your PATH:

Ubuntu/Kali:
```bash
sudo apt-get install -y hashcat
```

macOS (Homebrew):
```bash
brew install hashcat
```

Or download a pre-built binary from https://hashcat.net/hashcat/ and set `hcatPath` in `config.json` to its location.

### 2. Download hate_crack

Clone with submodules (required for hashcat-utils, princeprocessor, pcfg_cracker, Corporate_Masks, and optionally omen):

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
```

If you cloned without submodules, initialize them:

```bash
git submodule update --init --recursive
```

Then customize configuration if needed. hate_crack uses two config files, each owning a distinct set of settings:

- **`config.json`** — wordlist paths, masks, rules, tuning, potfile, hashcat path, candidate limits, notification toggles, CLI preference defaults (35 settings).
- **`.env`** — third-party integration settings only: Hashview and Hashmob credentials, Pushover credentials, Ollama, and pipal (14 settings). Not tracked by git, created at mode `0600`.

The line falls there for one reason: `.env` is the file that can hold secrets. Credentials for, and configuration of, third-party services go in the untracked, `0600` file; everything hate_crack does locally stays in `config.json`, which is safe to share, diff and check into your own notes. That is also why the Pushover *credentials* are in `.env` while the Pushover on/off *toggles* are in `config.json` — the toggles are local preferences, not secrets.

Each key has exactly one home. A key placed in the other file is ignored, and hate_crack prints a warning naming the file it belongs in. Any key can still be overridden for a single run by exporting its environment variable. Most users can skip this step as default paths work out-of-the-box.

`config.json` is permanent and first-class — it is not deprecated and there is no removal timeline for it. Only the integration settings moved.

**Upgrading from a single `config.json`?** hate_crack migrates it for you on first run: the integration settings are copied into a new `0600` `.env`, then removed from `config.json` so the two files do not both claim them. It prints which keys moved (never their values), and saves your original as `config.json.pre-split.bak` before touching it. Everything else in `config.json` is left exactly as it was, key order included.

**First run:** hate_crack creates both files for you, so there is nothing to do. To set up `.env` by hand instead, copy the tracked template:

```bash
cp .env.example .env
chmod 600 .env
```

`.env.example` is committed and ships with every credential key empty. `.env` itself must **never** be committed — it is gitignored, along with its usual backup spellings, and hate_crack always creates it at mode `0600` (owner read/write only). `.env.example` is generated from the schema; regenerate it after changing `hate_crack/config_schema.py` with `uv run python -m hate_crack.config_writer`.

### 3. Install dependencies and hate_crack

The easiest way is to run `make` (or `make install`), which auto-detects your OS and installs:
- External dependencies (p7zip, transmission-daemon / transmission-remote)
- Builds submodules (hashcat-utils, princeprocessor, pcfg_cracker, and optionally omen) and checks out the data-only Corporate_Masks mask set
- Python dependencies via uv and a CLI shim at `~/.local/bin/hate_crack`

```bash
make
```

This is idempotent - it skips tools already installed. To force a clean reinstall:

```bash
make reinstall
```

**Or install dependencies manually:**

### External Dependencies
These are required for certain download/extraction flows:

- `7z`/`7za` (p7zip) — used to extract `.7z` archives.
- `transmission-daemon` / `transmission-remote` — used to download Weakpass torrents.

Manual install commands:

Ubuntu/Kali:
```bash
sudo apt-get update
sudo apt-get install -y p7zip-full transmission-daemon
```

macOS (Homebrew):
```bash
brew install p7zip transmission-cli  # provides transmission-daemon and transmission-remote
```

Then install the Python dependencies and CLI shim:
```bash
uv sync
mkdir -p ~/.local/bin
printf '#!/usr/bin/env bash\nset -euo pipefail\nexec uv run --directory %s python -m hate_crack "$@"\n' "$(pwd)" > ~/.local/bin/hate_crack
chmod +x ~/.local/bin/hate_crack
```

-------------------------------------------------------------------
## Project Structure
Core logic is now split into modules under `hate_crack/`:

- `hate_crack/cli.py`: argparse helpers and config overrides.
- `hate_crack/api.py`: Hashview, Weakpass, and Hashmob integrations (downloads/menus/helpers).
- `hate_crack/attacks.py`: menu attack handlers.
- `hate_crack/corpus_stats.py`: whole-corpus password statistics used to describe a corpus to the LLM.
- `hate_crack/plaintext.py`: recovers the password from a corpus line (hash-prefix stripping, `$HEX[...]` decoding); shared by the LLM modes, corpus_stats, and rulegen.
- `hate_crack/llm.py`: structured (JSON) LLM candidate generation via Atomic Agents.
- `hate_crack/menu.py`: shared menu renderer, including optional arrow-key navigation.
- `hate_crack/noninteractive.py`: dispatcher for the scripted attack subcommands.
- `hate_crack/notify/`: notification package (Pushover backend, per-crack tailer).
- `hate_crack/username_detect.py`: detects `username:hash` input files to decide on hashcat's `--username`.
- `hate_crack/formatting.py`, `hate_crack/progress.py`: output formatting and progress display helpers.
- `hate_crack/main.py`: main CLI implementation.

The top-level `hate_crack.py` remains the main entry point and orchestrates these modules.

-------------------------------------------------------------------
## References and Thanks

This project depends on and is inspired by a number of external projects and services. Thanks to:

- Hashview (http://github.com/hashview/)
- Weakpass (https://weakpass.com)
- Hashmob (https://hashmob.net)

-------------------------------------------------------------------
## Usage

After installing with `make`, run hate_crack from anywhere:

```bash
hate_crack
# or with arguments:
hate_crack <hash_file> <hash_type> [options]
```

Alternatively, run via `uv`:

```bash
uv run hate_crack.py <hash_file> <hash_type>
```

### Run as a tool (recommended)

Install using `make` from the repository root - this builds submodules and bundles assets:

```bash
cd /path/to/hate_crack
make
hate_crack
```

The `make install` command creates a bash shim at `~/.local/bin/hate_crack` that runs from the repo directory, so config and assets are always found regardless of your current working directory.

Config is also searched in:
- The repo root and package directory
- `~/.hate_crack`

**Note:** The `hcatPath` in `config.json` is for the hashcat binary location only (optional if hashcat is in PATH). Hate_crack assets (hashcat-utils, princeprocessor, pcfg_cracker, Corporate_Masks, omen) are loaded from the repository directory and bundled automatically by `make install`.

### Run as a script
The script uses a `uv` shebang. Make it executable and run:

```bash
chmod +x hate_crack.py
./hate_crack.py
```

You can also use Python directly:

```bash
python hate_crack.py
```

### Full-screen TUI

`hate_crack tui <hash_file> <hash_type>` (or `hate_crack-tui`, the same thing) opens a Textual attack runner. It needs the `tui` extra (`hate_crack[tui]`); without it the command exits 1 with an install hint. Startup (config, preprocessing prompts, potfile check, update check) runs in the normal terminal first, then the app opens.

- **Attack picker**: every scripted subcommand, with a coverage summary for the hash file.
- **Form**: generated from the subcommand's arguments. Enter in a field or the Run button submits, and validation errors show inline.
- **Run dashboard**: hashcat's output with its live prompt line, a progress bar, recovered/total (plus hashcat's next-hour and ceiling projections when reported), the pass count and covered-skip count, and a banner when the run ends (Finished, Nothing to run: every pass was already covered, or Failed (exit N)).

Dashboard keys: `s` Status, `p` Pause, `r` Resume/Rewind, `a` Advance, `b` Bypass, `c` Checkpoint, `f` Finish and `q` Quit attack are forwarded to hashcat's own keypress menu. `ctrl+c` interrupts the run like ctrl-C in the menu (hashcat saves its restore point), `esc` goes back (refused while a run is active), and `ctrl+q` quits the app, stopping an active run first.

Not covered yet (use the regular menu): Markov brute force, Generate Rules (Random Rules), Rosetta, the LLM attack, Extensive Pure_Hate, the tools menus (80-83), the Hashview and Hashmob screens, and the settings editor.

### Non-interactive / scripted usage

For automation you can launch a single attack directly, bypassing the menu. The attack name is the first argument, followed by the hash file and hashcat hash type. Preprocessing prompts (computer-account filtering, LM-first brute force, duplicate-account dedup) auto-accept their defaults in this mode. The process exits `0` on success and non-zero on error (missing hash file, non-numeric hash type, missing wordlist, or an unknown rule filename).

```bash
# Quick crack: one wordlist + optional rule(s) from the rules directory
hate_crack quick hashes.txt 1000 --wordlist rockyou.txt --rules best64.rule

# Chain two rules in a single run
hate_crack quick hashes.txt 1000 --wordlist rockyou.txt --rules best64.rule+d3ad0ne.rule

# Run two rules as two separate passes
hate_crack quick hashes.txt 1000 --wordlist rockyou.txt --rules best64.rule d3ad0ne.rule

# Join two rule files into one list (rule counts add; hashcat --rules-concat)
hate_crack quick hashes.txt 1000 --wordlist rockyou.txt --rules 'best64.rule&d3ad0ne.rule'

# Canned dictionary methodology (uses your configured wordlists)
hate_crack dict hashes.txt 1000

# Brute force lengths 1-8
hate_crack brute hashes.txt 1000 --min 1 --max 8

# Length 10 or more needs --force-long (it would take years on any hardware)
hate_crack brute hashes.txt 1000 --min 1 --max 10 --force-long

# Top-mask attack targeting ~4 hours
hate_crack topmask hashes.txt 1000 --target-time 4
```

Most of the menu's attacks are available the same way. These need nothing
beyond the hash file and hash type:

```bash
hate_crack fingerprint hashes.txt 1000
hate_crack pathwell    hashes.txt 1000
hate_crack prince      hashes.txt 1000
hate_crack pcfg        hashes.txt 1000
hate_crack pcfg        hashes.txt 1000 --ruleset default-passwords --costmax 48
hate_crack pcfg        hashes.txt 1000 --mask '?u?l?l?l?l?d?d?d'
hate_crack pcfg        hashes.txt 1000 --contains alpha --contains beta --pwmin 8 --pwmax 14
hate_crack pcfghints   hashes.txt 1000 --hintwords alpha,beta
hate_crack princeling  hashes.txt 1000
hate_crack smartmask   hashes.txt 1000
hate_crack corporate   hashes.txt 1000
hate_crack combinator  hashes.txt 1000     # configured wordlists
hate_crack hybrid      hashes.txt 1000     # configured wordlists
```

Each also accepts the settings its menu entry prompts for:

```bash
# Fingerprint, tuned: escalate to 24-character fragments, cap the keyspace, and skip any step hashcat estimates over 15 minutes
hate_crack fingerprint hashes.txt 1000 --max-expander-len 24 \
    --run-hybrid-on-expanded --keyspace-limit 50000000000 --max-runtime 900

# Skip the fragment/wordlist combination step entirely
hate_crack fingerprint hashes.txt 1000 --no-dictionary-wordlist

# Override the configured wordlists (combinator needs at least two).
# Two wordlists use combinator, three use combinator3, more -- or any
# --separator -- use combinatorX, matching what the menu does.
hate_crack combinator hashes.txt 1000 --wordlist first.txt second.txt
hate_crack combinator hashes.txt 1000 --wordlist a.txt b.txt c.txt
hate_crack combinator hashes.txt 1000 --wordlist a.txt b.txt --separator -
hate_crack hybrid     hashes.txt 1000 --wordlist rockyou.txt
# One rule file over every hybrid or corporate candidate (hashcat master after 2026-09-20)
hate_crack hybrid     hashes.txt 1000 --wordlist rockyou.txt --rule best66.rule
hate_crack corporate  hashes.txt 1000 --min 8 --max 10 --rule best66.rule

# Corporate masks, lengths 8-12 only
hate_crack corporate hashes.txt 1000 --min 8 --max 12

# Smart mask, skipping templates over 10 billion candidates
hate_crack smartmask hashes.txt 1000 --keyspace-limit 10000000000
```

The rest take the one input their menu entry asks for:

```bash
# Bandrel methodology (comma-separate multiple companies)
hate_crack bandrel hashes.txt 1000 --company "Acme,Acme Corp"

# Permutation attack over a short targeted wordlist
hate_crack permute hashes.txt 1000 --wordlist names.txt

# Ad-hoc mask -- a literal mask or a .hcmask file, optionally incrementing
hate_crack adhocmask hashes.txt 1000 --mask '?u?l?l?l?d?d'
hate_crack adhocmask hashes.txt 1000 --mask masks/corporate.hcmask
hate_crack adhocmask hashes.txt 1000 --mask '?a?a?a?a?a?a?a?a' \
    --increment-min 4 --increment-max 8
hate_crack adhocmask hashes.txt 1000 --mask '?a?a?a?a' --increment

# Token mask: ?1 is a tokenset (a name, a file, or an inline charset).
# Names need hashcat's tokensets installed; a name that is not found warns and
# is then used as an inline charset of its literal bytes.
hate_crack tokenmask hashes.txt 1000 --mask '?1?1?1?d' -1 cyrillic
hate_crack tokenmask hashes.txt 1000 --mask '?1?1?1?d' -1 german --ascii 1

# Association: each hash tried only with words from its own account name.
# Salted modes only (NetNTLM 5500/5600, Kerberos, WPA 22000); NTLM is refused.
hate_crack association hashes.txt 5600
hate_crack association hashes.txt 13100 --phases words,rules --rule best66.rule --rule-max 500

# Table attack: leetspeak/case/emoji tables, or a keyboard layout conversion
hate_crack table hashes.txt 1000 --wordlist rockyou.txt --table leetspeak-common --table toggle --cap 8
hate_crack table hashes.txt 1000 --wordlist russian.txt --table layouts/ru --no-identity

# N-gram candidates from a corpus
hate_crack ngram hashes.txt 1000 --corpus corpus.txt --group-size 3

# Combipow passphrases (wordlist capped at 63 lines: it generates 2^n-1)
hate_crack combipow hashes.txt 1000 --wordlist words.txt
hate_crack combipow hashes.txt 1000 --wordlist words.txt --no-spaces

# Spoonman: basewords and rules derived from a corpus of known passwords
hate_crack spoonman hashes.txt 1000 --corpus previous-engagement.txt
hate_crack spoonman hashes.txt 1000 --corpus previous.txt --rule-coverage 95
# --rule-coverage accepts 50, 75, 95 or 99 -- the only capped rule files
# derived. Omit it for the full rule set.

# OMEN -- requires a model trained beforehand from the interactive menu
hate_crack omen hashes.txt 1000 --max-candidates 1000000

# Loopback: re-run rules against the plaintexts already cracked
hate_crack loopback hashes.txt 1000 --rules best64.rule
```

`fingerprint` is the one command whose bare form is not identical to its menu
entry: menu option 5 always runs the hybrid passes over expanded fragments,
while the subcommand defaults to `hcatFingerprint`'s own default of off. Pass
`--run-hybrid-on-expanded` to match the menu.

Five menu entries are still interactive-only, because they need input a single
flag cannot carry: Markov brute force, Random Rules, the Rosetta attack, the
LLM attack, and the Extensive Pure_Hate methodology (an orchestrator over the
others rather than a single attack).

#### Exit codes

| Code | Meaning |
|---|---|
| `0` | The attack ran |
| `1` | Bad input — missing hash file or wordlist, non-numeric hash type, unknown rule filename, out-of-range argument |
| `2` | Unknown subcommand — this build of hate_crack does not have it |
| `3` | Only with `--exit-code-on-skip`: coverage had already seen every pass, so nothing was launched |

Exit `2` and exit `3` are what let a scripted driver tell "this version cannot
run that attack" and "it was redundant" apart from "it ran and found nothing".
`--exit-code-on-skip` is opt-in so that enabling coverage does not start
failing harnesses that predate it.

### Kerberos hash modes

hashcat 8 added and renamed several Kerberos modes. hate_crack passes any mode number straight to hashcat, so these work as the hash type of any attack, provided the hashcat build has them (`hashcat -m <mode> --hash-info` says whether it does). 13150 and 18250 were renamed to 35300 and 35400 in hashcat v8.0.0; the old numbers no longer exist, so a script using them gets an unknown-hash-mode error.

| Mode | What it is |
|---|---|
| 13100, 19600, 19700 | TGS-REP (Kerberoasting), etype 23, 17, 18 |
| 18200, 32100, 32200 | AS-REP (AS-REP roasting), etype 23, 17, 18 |
| 7500, 19800, 19900 | AS-REQ Pre-Auth, etype 23, 17, 18 |
| 35300, 35400, 39400 | TGS-REP, AS-REP and Pre-Auth, etype 23, with an NT hash as the candidate instead of a password |
| 38500, 38600, 39000 | TGS-REP, AS-REP and Pre-Auth, etype 3 (DES) |
| 39100, 39200, 39300 | TGS-REP, AS-REP and Pre-Auth, etype 1 (DES) |

39000-39400 need hashcat master after 2026-11-03.

The Hashview "all common types" listing sweeps every mode above.

hashcat also ships `tools/krb5db2hashcat.py`, which turns the Kerberos keys in a domain database dump into hashcat lines for modes 28800 (etype 17), 28900 (etype 18) and 38400 (etype 1/2/3). It reads mimikatz `lsadump::dcsync` / `lsadump::lsa /inject` output, impacket `secretsdump.py` and `gosecretsdump` key lines (pass `--realm`, since those carry no salt), and DSInternals `Get-ADDBAccount` / `Get-ADReplAccount` output. Run it from a hashcat source checkout or install, then feed its output to hate_crack as a normal hash file.

### Credential-store extractors

hashcat master has added modes for password managers, backup tools and saved-credential stores, each with an extractor in hashcat's `tools/` directory. hate_crack passes any mode number straight to hashcat, so no hate_crack change is needed: run the extractor from a hashcat source checkout, then feed its output to hate_crack as a normal hash file with that mode. Listed by how much they tend to be worth on an engagement.

| Extractor | Mode | Input | Notes |
|---|---|---|---|
| `mremoteng2hashcat.py` | 47700 | mRemoteNG `confCons.xml` | Holds saved RDP and SSH credentials on admin workstations. The KDF is cheap. A file without a custom master password cracks with mRemoteNG's built-in default. For Latin-1 passwords, add `--encoding-to iso-8859-1`. |
| `filezilla2hashcat.py` | 48300 | FileZilla `sitemanager.xml`, `recentservers.xml` or `filezilla.xml` | Recovers the client master password, which unlocks the saved FTP and SFTP credentials. |
| `bitwardenserver2hashcat.py` | 23410, 23411 | Self-hosted Bitwarden or Vaultwarden server database | Master password verifiers. |
| `bitwarden2hashcat.py --pin` | 23420-23423 | Bitwarden client data | The PIN-length hint makes a `?d` brute-force mask. |
| `openssl2hashcat.py --pbkdf2` | 2310 | File from `openssl enc` (AES-CBC) written with `-pbkdf2` or `-iter` | The file does not record the iteration count or digest; pass them, or `--pbkdf2` alone for the 10000-iteration SHA-256 default. Add `--saltlen` for a non-8-byte salt. Give `-p` or `-a`, since padding alone lets about 1 wrong password in 255 through. |
| `samourai2hashcat.py` | 2310 | Samourai Wallet or Ashigaru backup (`samourai.txt`, `ashigaru.txt`) | Mode 2310 covers version 2 backups; for a version 1 backup (the Blockchain.info wallet format) the extractor emits a mode 15200 line instead. The password is the wallet's BIP39 passphrase or the backup password. |
| `wd2hashcat.py` | 47200 | WD My Passport or My Book drive with a JMicron JMS538S, Initio INIC-1607E or PLX OXUF943SE bridge | |
| `odf2hashcat.py` | 18410 | ODF document saved by LibreOffice 24.8+ with whole-package encryption | Starts on CUDA and HIP GPUs at the default cost only from v8.1.0-77. |
| `veracrypt2hashcat.py --pim` | 29400 | VeraCrypt 1.26.29+ Argon2id volume | Needs one hash line per PIM. Keyfiles are not supported. |
| `restic2hashcat.py` | 47300 | restic repository key file from `keys/` | A key file whose scrypt r or p differs from the self-test hash needs `--self-test-disable` in `hcatTuning`. |
| `borg2hashcat.py` | 47400 | BorgBackup 1.x key file | Borg 2 keys are not supported. |
| `keyring2hashcat.py` | 36420 | GNOME Keyring file in `~/.local/share/keyrings` | The password is usually the Linux login password. |
| `rclone2hashcat.py` | 47500 | Encrypted `rclone.conf` | Non-ASCII passwords crack only from NFKC-normalized wordlists. |
| `cryptomator2hashcat.py` | 47600 | Cryptomator `masterkey.cryptomator` or the vault folder | A vault with a non-default r needs `--self-test-disable` in `hcatTuning`. |
| `age2hashcat.py` | 47800 | age file encrypted with a passphrase | Uses 256 MiB per candidate at the default logN. Every hash in one run needs the same scrypt work factor. |
| `aegis2hashcat.py` | 47900 | Aegis authenticator backup | Holds TOTP seeds. |
| `2fas2hashcat.py` | 48000 | 2FAS authenticator backup | Holds TOTP seeds. |
| `kopia2hashcat.py` | 48100 | Kopia repository format blob (`kopia.repository`) | scrypt at 64 MiB per candidate. Every hash in a run must share N. PBKDF2-keyed repositories are not supported. |
| `matrixssss2hashcat.py` | 48200 | Matrix Secret Storage key description (JSON) | Cracks the recovery passphrase, 500,000 PBKDF2 iterations. |

Every row needs a hashcat master build, not a release: the extractors and modes were added after v8.1.0 (v8.1.0-25 to v8.1.0-86), and so were the `--pin`, `--pbkdf2` and `--pim` options of the three older scripts. `hashcat -m <mode> --hash-info` says whether a build has a mode.

-------------------------------------------------------------------
## Troubleshooting

### Error: "would clobber existing tag" when updating

An older clone can refuse to update, printing a long list of lines like:

```
 ! [rejected]        v2.5.0     -> v2.5.0  (would clobber existing tag)
```

This affects clones created before July 2026. Published history was rewritten
then to remove some files that should never have been committed, which gave
every commit a new ID; an older clone's tags therefore point at objects this
repository no longer contains, and git refuses to move a tag it already has.
Nothing is wrong with your checkout and no cracking data is at risk.

Recover with a one-time reset. This discards local commits and edits in the
checkout, so if you have customized anything tracked by git (as opposed to
`config.json`, which is not tracked), commit it to a branch first:

```bash
cd /path/to/hate_crack
git fetch --tags --force origin
git checkout -B main origin/main
make install
```

`--force` here only updates tags; it cannot touch your commits. Afterwards the
built-in updater works normally. Versions before 2.18 could not perform this
recovery themselves, which is why it has to be done by hand once.

### Error: Build directory does not exist

If you see an error like:
```
Error: Build directory /opt/hashcat/hashcat-utils does not exist.
Expected to find expander at /opt/hashcat/hashcat-utils/bin/expander.
```

This means the hate_crack assets were not bundled into the installed package.

**Understanding the paths:**
- `hcatPath` in config.json → points to **hashcat binary location** (optional, can be in PATH)
- `hashcat-utils/` and `princeprocessor/` → bundled into the package by `make install`

**Solution:**
Reinstall using the Makefile, which builds submodules and installs the tool:
```bash
cd /path/to/hate_crack  # the repository checkout
make install
```

**Default configuration (config.json.example):**

Most users can use defaults without customization:
- `hcatWordlists`: `./wordlists` (relative to repo root or HOME/.hate_crack)
- `hcatOptimizedWordlists`: `./optimized_wordlists` (directory used by Quick Crack; falls back to `hcatWordlists` if not found)
- `rules_directory`: `./hashcat/rules` (includes submodule rules)
- `hcatTuning`: `` (empty string - no default tuning flags). At startup hate_crack asks the installed hashcat whether it accepts the options in `hcatTuning`. If it refuses them, hate_crack narrows the refusal down per `--long` option and drops the refused ones with a `[!]` warning (for example `--spin-damp`, which hashcat removed), so one stale option cannot make every attack fail. If only a short option such as `-w 3` is at fault, it warns without dropping anything, and if hashcat cannot be run the tuning is left untouched.

**Example config.json customizations:**
```json
{
  "hcatPath": "/usr/local/bin",          # Location of hashcat binary (optional, auto-detected from PATH)
  "hcatBin": "hashcat",                  # Hashcat binary name
  "hcatWordlists": "./wordlists",        # Dictionary wordlist directory (relative or absolute)
  "rules_directory": "./hashcat/rules",  # Rules directory (relative or absolute)
  "hcatTuning": "",                      # Additional hashcat flags (empty by default)
  ...
}
```

**Configuration loading:**
- Precedence for each key: `os.environ` > that key's own home file (`.env` or `config.json`) > built-in default
- Missing keys fall back to the built-in defaults; `config.json.example` documents every `config.json` key
- Both files are searched, independently of each other, in this order: **repo root**, then the **installed package directory**, then **`~/.hate_crack`**. First match wins; it is normal for the two files to come from different directories.
- On first run, both are created — `config.json` from `config.json.example`, `.env` from the built-in defaults. If an older `config.json` still holds integration keys, they are copied into the new `.env` and hate_crack tells you which ones to delete from `config.json`; it never edits that file itself.
- On every run, hate_crack prints the two files it actually loaded:

  ```
  [*] config.json: /home/you/.hate_crack/config.json
  [*] .env:        /home/you/.hate_crack/.env
  ```

  Read those two lines before debugging a setting that "isn't taking effect". They exist because of two traps in the search order:

  - **A checkout outranks your home directory.** The repo root is searched first, so a `.env` or `config.json` sitting in *any* checkout you run the tool from wins over the one in `~/.hate_crack` — and running the tool from a checkout is exactly what creates those files there in the first place. If this ever shadows a real `~/.hate_crack` config, hate_crack now says so with a third `[!]` line naming both paths — treat that line as "the file below is being ignored," not as a second, equally-valid config.
  - **The current working directory is never searched.** A `.env` in the directory you happen to be standing in is ignored, deliberately: engagement directories are full of files nobody intended as configuration. Put it in the repo root or `~/.hate_crack`.

### Error: merge with ref 'refs/heads/master' but no such ref was fetched

If you see:
```
Your configuration specifies to merge with the ref 'refs/heads/master'
from the remote, but no such ref was fetched.
```

The default branch was renamed from `master` to `main`. Fix with:
```bash
git remote set-head origin -a
git branch -m master main
git branch --set-upstream-to=origin/main main
git pull
```

-------------------------------------------------------------------
### Makefile Targets

**Default (full installation)** - builds submodules, installs dependencies, and installs the tool:

```bash
make
# or explicitly:
make install
```

This is idempotent - it skips tools already installed.

**Force clean reinstall:**

```bash
make reinstall
```

**Quick update** - rebuilds submodules and reinstalls tool (after pulling changes):

```bash
make update
```

**Uninstall** - removes OS dependencies and tool:

```bash
make uninstall
```

**Build hashcat-utils only:**

```bash
make hashcat-utils
```

**Run tests** - automatically handles HATE_CRACK_SKIP_INIT when needed:

```bash
make test
```

**Coverage report:**

```bash
make coverage
```

**Clean build/test artifacts:**

```bash
make clean
```

-------------------------------------------------------------------
## Development

### Setting Up the Development Environment

Install the project with optional dev dependencies (includes linters and testing tools):

```bash
make dev-install
```

### Running Linters and Type Checks

Before pushing changes, run these checks locally. Use `make lint` for everything, or run individual checks:

**Ruff (linting and formatting):**
```bash
make ruff
# or manually:
uv run ruff check hate_crack tests tools packaging hate_crack.py
```

Auto-fix issues:
```bash
uv run ruff format hate_crack tests tools packaging hate_crack.py
uv run ruff check --fix hate_crack tests tools packaging hate_crack.py
```

**ty (type checking):**
```bash
make ty
# or manually:
uv run ty check hate_crack
```

**Run all checks together:**
```bash
make lint
```

### Running Tests

Tests auto-detect when submodules are not built and set `HATE_CRACK_SKIP_INIT=1` automatically.

```bash
make test
```

Or run pytest directly:

```bash
uv run pytest -v
```

With coverage:

```bash
make coverage
```

Or with pytest:

```bash
uv run pytest --cov=hate_crack
```

### Git Hooks (prek)

Git hooks are managed by [prek](https://github.com/j178/prek) (v0.3.3+). Install hooks with:

```bash
prek install --hook-type pre-push --hook-type pre-commit
```

This installs the hooks defined in `prek.toml` using the pre-commit local-repo
TOML schema:
- **pre-push** (local hooks): ruff, ruff-format, ty, pytest, pytest-lima, bandit
- **pre-commit** (from `pre-commit/pre-commit-hooks`): trailing-whitespace,
  end-of-file-fixer, check-yaml, check-merge-conflict, check-added-large-files,
  detect-private-key

The pre-commit auto-fixers rewrite files in place, so re-stage and commit again
after they run.

Note: prek 0.3.3 expects `repos = [...]` at the top level. The old `[hooks.<stage>] commands = [...]` format is not supported.

### Arrow-Key Menu Navigation

Menus use classic numbered `print()` + `input()` selection by default, which
accepts full multi-digit keys.

To enable arrow-key navigation via `simple-term-menu`, set
`HATE_CRACK_ARROW_MENU=1`. In that mode you can either move with the arrow
keys or type the option number (including multi-digit ones such as `99`) and
press Enter. Typing anything else filters the list. Arrow-key mode also
requires a TTY, so it stays off when output is piped.

The pickers that print a list and then take typed input (wordlists, rules, the
Weakpass list, Hashview wordlist and rule IDs) accept Up/Down on every backend,
without `HATE_CRACK_ARROW_MENU`. Up fills in the last listed key, Up again the
one before it, Down goes back; you can still type a number, a path or a list
such as `1,3` instead. A `,`, `+` or `-` typed straight after an arrow-filled
key extends it. Under the `plain` and `rich` backends this works by loading the
listed keys into readline history for that one prompt, so your own history is
put back afterwards and is not reachable from inside a list prompt.

### Dev Dependencies

The optional `[dev]` group includes:
- **ty** - Static type checker
- **ruff** - Fast Python linter and formatter
- **pytest** - Testing framework
- **pytest-cov** - Coverage reporting

-------------------------------------------------------------------
Common options:
- `--download-hashview`: Download hashes from Hashview before cracking.
- `--hashview`: Interactive Hashview menu for managing hashes, wordlists, and jobs.
- `--hashview --help`: Show Hashview command-line options.
- `--weakpass`: Download wordlists from Weakpass.
- `--rank`: Only show Weakpass wordlists with a specific tier (0=all, -1=S/A/B tiers). Ranks: 7=S, 6=A, 5=B, 4=C, 3=D, 2=E, 1=F.
- `--hashmob`: Download wordlists from Hashmob.net.
- `--hashmob-masks`: Download masks from Hashmob.net.
- `--download-torrent <FILENAME>`: Download a specific Weakpass torrent file.
- `--download-all-torrents`: Download all available Weakpass torrents from cache.
- `--wordlists-dir <PATH>` / `--optimized-wordlists-dir <PATH>`: Override wordlist directories.
- `--pipal-path <PATH>`: Override pipal path.
- `--restore-potfile`: Rebuild `<hashfile>.out` from the hashcat POT file at startup, replacing any existing contents, then continue into the normal menu. Without this flag the POT lookup only runs when `.out` does not already exist. Menu option 93 does the same thing on demand, with a confirmation prompt.
- `--maxruntime <SECONDS>`: Override max runtime.
- `--bandrel-basewords <PATH>`: Override bandrel basewords file.
- `--update`: Update to the latest release and reinstall. Switches the checkout to `main` if it is on another branch, since release tags live there.
- `--nightly`: Update to the latest nightly instead, from the `nightly-dev` branch. Nightlies have passed CI but are not part of a cut release. Can also be written `--update --nightly`.
- `--no-optimized-kernel` (or `--no-optimize`): Never pass `-O` to hashcat for the whole run. Overrides `optimizedKernelAttacks` in `config.json` and strips any `-O` you put in `hcatTuning`. Nothing is written back to the config, so it applies to this run only. With a subcommand, put it before the subcommand: `./hate_crack.py --no-optimize quick hashes.txt 1000 --wordlist words.txt`.
- `--debug`: Enable debug logging (writes to stderr).

### Hashview Integration

hate_crack integrates with Hashview for centralized hash management and distributed cracking.

#### Interactive Menu

Access the interactive Hashview menu:
```bash
hate_crack.py --hashview
```

Menu options:
- **(1) Upload Cracked Hashes** - Upload cracked results from current session to Hashview
- **(2) Upload Wordlist** - Upload a wordlist file to Hashview
- **(3) Download Wordlist** - Download a wordlist from Hashview
- **Download Rule** - Download a rule file from Hashview (decompressed to plaintext, ready for `hashcat -r`). Enter `a` (or `all`) at the rule ID prompt to download every listed rule instead of one
- **Download All Rules** - Download every rule file listed by Hashview in one pass; per-rule failures are reported without aborting the rest
- **(4) Download Left Hashes** - Download remaining uncracked hashes (prompts to switch for cracking)
- **(5) Download Found Hashes** - Download already-cracked hashes with cleartext passwords (for reference/analysis)
- **(6) Upload Hashfile and Create Job** - Upload new hashfile and create a cracking job
- **(99) Back to Main Menu** - Return to main menu

**Important: Download Found vs Download Left**
- **Download Left Hashes (4)**: Downloads uncracked hashes that need cracking. Automatically merges with any found hashes if available, and prompts to switch to this hashfile for cracking.
- **Download Found Hashes (5)**: Downloads already-cracked hashes in hash:cleartext format. These are for reference and cannot be cracked further. No switch prompt is shown.

#### Command-Line Interface

Hashview operations can also be performed via command-line:

Upload cracked hashes:
```bash
hate_crack.py --hashview upload-cracked --file <output_file>.out --hash-type 1000
```

Upload a wordlist:
```bash
hate_crack.py --hashview upload-wordlist --file <wordlist>.txt --name "My Wordlist"
```

Download a rule file (saved decompressed, ready for `hashcat -r`):
```bash
hate_crack.py --hashview download-rules --rules-id 4 --output best64.rule
```

Download left hashes (uncracked hashes for cracking):
```bash
hate_crack.py --hashview download-left --customer-id 1 --hashfile-id 123
```

Download found hashes (already-cracked hashes with cleartext):
```bash
hate_crack.py --hashview download-found --customer-id 1 --hashfile-id 123
```

Upload hashfile and create job:
```bash
hate_crack.py --hashview upload-hashfile-job --file hashes.txt --customer-id 1 \
  --hash-type 1000 --job-name "NTLM Crack Job" --hashfile-name "Domain Hashes"
```

#### Configuration

Set Hashview credentials in `.env` (they are integration settings, so they do not live in `config.json`):
```
HASHVIEW_URL=https://hashview.example.com
HASHVIEW_API_KEY=your-api-key-here
HASHVIEW_VERIFY_TLS=true
```

`HASHVIEW_VERIFY_TLS` defaults to `true`: hate_crack verifies the Hashview
server's TLS certificate, and connecting to a Hashview with a self-signed or
internal-CA certificate will fail until that certificate is trusted (add it
to your system trust store, or use a certificate issued by a CA your system
already trusts). If that isn't possible, set `HASHVIEW_VERIFY_TLS=false` --
hate_crack will print a one-line warning naming the host on every process
start when verification is off, since disabling it removes protection
against a spoofed server or an on-path attacker intercepting the connection.

#### LLM Configuration

The LLM Attack (option 12) and the Rosetta Mask Attack (option 23) generate their candidates with a local model. Configure the model, context window, and request timeout in `.env`:

```
LLM_BACKEND=ollama
OLLAMA_MODEL=qwen3:4b-instruct
OLLAMA_NUM_CTX=8192
OLLAMA_TIMEOUT=300
```

**The `OLLAMA_*` keys below apply to every backend, not just Ollama.** They keep that prefix because `OLLAMA_HOST` is the same variable Ollama's own CLI reads, and renaming them would break every existing `.env` for no functional gain — a vLLM or OpenAI-compatible server wants the same host, model, timeout, context, and sampling knobs under the same names. `LLM_BACKEND` only selects how the request is shaped.

- **`OLLAMA_MODEL`** — The Ollama model used for candidate generation (default: `qwen3:4b-instruct`). The LLM attack uses structured (JSON) output, so choose a model with good tool/JSON support.
- **`OLLAMA_NUM_CTX`** — Context window size for the model (default: `8192`). This was `2048` before corpus statistics were introduced, which was too small to hold the prompt it was being given: 500 sampled plaintexts run roughly 2,000–3,500 tokens before the system prompt and response, so Ollama silently truncated part of the sample the sampler had carefully spread across the file.
- **`OLLAMA_TIMEOUT`** — Seconds to wait for a generation response before giving up (default: `300`). Raise this if a large model is still loading into VRAM on the first request, which can otherwise exceed the timeout; hate_crack prints the elapsed timeout and this setting's name when it fires.
- **`OLLAMA_MAX_SAMPLE_LINES`** — The threshold below which the LLM modes also paste the literal plaintexts into the prompt (default: `500`). Values ≤ 0 are treated as 500.

  Corpus-derived modes (**Wordlist**, **Cracked passwords**, **Pattern rules**) always describe the *entire* corpus statistically — baseword shares, masks, casing, lengths, trailing digits and symbols, years — rather than pasting in a slice of it. Aggregation is bounded, so a 120,000-password dump costs about the same prompt space as a 500-line one. When the whole corpus fits under this threshold, the raw plaintexts are included as well, since nothing is gained by hiding a small corpus from the model.

  This replaces the previous behaviour of pasting an evenly-spaced sample of up to `ollamaMaxSampleLines` passwords. A sample of a large dump conveyed no frequency information at all: the model could not distinguish a baseword used by 8% of the organization from one used by a single person, which is precisely the signal that makes a guess worth running.
- **`OLLAMA_NO_CLOUD`** — When `true`, refuse to send anything off this host, for any of the LLM backends (Ollama, vLLM, LM Studio, or a generic OpenAI-compatible server). Two checks are gated by this one setting: Ollama proxies a `-cloud`-tagged model (`gpt-oss:120b-cloud`, `deepseek-v3.1:671b-cloud`) to ollama.com through the same local endpoint a local model uses, so nothing about the request looks different — that's refused by model name. The configured backend URL is also checked: a destination that isn't loopback, private, or link-local (and isn't `localhost` or a `.local`/`.internal`/`.lan`/`.localdomain` name) is refused by destination, and a hostname this check cannot resolve is refused too, fail-closed, rather than let an unverifiable destination through. hate_crack's prompts carry recovered plaintexts, corpus statistics, and the client's name, industry, and location, so either check firing means the request is refused before it is built. Defaults to `false`, so a deliberately-configured cloud model or remote server keeps working; turn it on for engagements where client data must not leave the host.
- **`OLLAMA_AUTO_RESEARCH`** — When `true` (default), **Target info** mode asks the local model to suggest the industry, location, and parent company / acquisition history as soon as you have typed the company name, and offers them as editable prompt defaults. Set to `false` to always get blank prompts (useful with a slow model, since research costs one extra round-trip before the attack starts).
- **`OLLAMA_HOST`** — Where the configured backend is listening. Accepts a bare `host:port` (`theplague.lan:11434`) or a full URL with a scheme (`https://ollama.example.com`); either way the base URL is normalized before use. Defaults to `localhost:11434`, which is Ollama's port — a vLLM, LM Studio or OpenAI-compatible server needs this set to its own (vLLM commonly listens on `:8000`, LM Studio on `:1234`). Don't add `/v1`; hate_crack appends it. Set it in `.env`, or export it as a real environment variable to override that for a single run — it is the same variable name Ollama's own CLI reads.
- **`LLM_BACKEND`** — Which OpenAI-compatible server to talk to: `ollama` (default), `vllm`, `lmstudio`, or `openai` for a generic one. Every backend speaks the same `/v1` chat-completions API, so this selects only the request-shaping details they differ on: `ollama` gets `options.num_ctx`, and `vllm` gets `chat_template_kwargs={"thinking": false}` — without which a vLLM server running a reasoning parser routes the whole structured response into `message.reasoning`, leaves `message.content` empty, and breaks JSON parsing. `lmstudio` asks for structured output as a `json_schema` response format, because LM Studio rejects the `json_object` format the other backends use with HTTP 400, and sends `reasoning_effort: "none"`, the only switch LM Studio honors for keeping a reasoning model's answer out of `reasoning_content`. Set the context length when loading the model in LM Studio; `OLLAMA_NUM_CTX` is not sent to it. `openai` sends none of these, since `num_ctx` has no equivalent there. It does **not** change where the host, model, timeout, context, or sampling settings come from — those are the `OLLAMA_*` keys above for every backend.
- **`LLM_API_KEY`** — The credential sent to the configured backend. Defaults to the literal `ollama`, the placeholder Ollama's own server ignores, so an existing install's requests are unchanged; an empty value falls back to that same placeholder because the OpenAI SDK refuses `api_key=""`. Set it to the real value if the server enforces one — a vLLM server started with `--api-key` returns 401 otherwise.
- Ensure Ollama is running and the model is pulled (`ollama pull qwen3:4b-instruct`) before using the LLM Attack — hate_crack no longer auto-pulls missing models.

The attack offers three generation modes:

1. **Target info** — company / industry / location / parent company; the model derives candidates from those details.

   After you type the company name, hate_crack asks the same local model what it already knows about that organization and pre-fills the **Industry**, **Location**, and **Parent Company** prompts with the answers, shown in parentheses:

   ```
   Company name: Acme Rail Services

   [!] The values in parentheses below are the local model's GUESSES, not verified OSINT.
       Press Enter to accept, or type your own value to override.
   Industry (freight rail maintenance):
   Location (Omaha, Nebraska):
   Parent company / acquired by:
   ```

   Press Enter to accept a suggestion or type over it. These values are the model's recollection, **not OSINT** — treat them as a starting point, not intelligence about the client. The lookup uses only the local Ollama server, so the client name never leaves the host; there are no web or third-party API calls. If the model does not recognize the organization (the common case for small clients), it returns nothing and you get plain blank prompts:

   ```
   Company name: Acme Rail Services
   Industry:
   Location:
   Parent company / acquired by:
   ```

   A research failure — timeout, Ollama not running, empty answer — never blocks the attack; it just falls back to blank prompts. Set `ollamaAutoResearch` to `false` to skip research entirely.
2. **Wordlist** — derive basewords from a sample wordlist.
3. **Cracked passwords** — feed the plaintexts already recovered this session (`<hashfile>.out`) back to the model so it can infer the target organization's own password conventions (basewords, seasons, years, suffixes, leetspeak) and generate *new* candidates in the same style. This option is only listed once at least one hash has been cracked; the whole file is analyzed statistically exactly like Wordlist mode (see `ollamaMaxSampleLines` above).

#### PCFG Configuration

The PCFG Attack (option 20) uses hashcat's built-in attack mode 4 when the hashcat build supports it, and the `pcfg_cracker` submodule otherwise. The PRINCE-LING Attack (option 21) always uses the submodule. Configure them in `config.json`:

```json
{
  "pcfgEngine": "auto",
  "pcfgNativeRuleset": "default-passwords",
  "pcfgNativeLimit": 0,
  "pcfgRuleset": "Default",
  "pcfgMaxCandidates": 50000000,
  "pcfgPrinceLingMaxCandidates": 10000000,
  "pcfgMode": "true_prob_order",
  "pcfgSkipBrute": false,
  "pcfgAllLower": false
}
```

- **`pcfgEngine`** — Which engine menu 20 uses: `auto` (default: native `-a 4` when the hashcat build has it, otherwise the `pcfg_guesser.py` pipe), `native` or `legacy` (always the pipe).
- **`pcfgNativeRuleset`** — Ruleset for the native engine (default: `default-passwords`): a hashcat ruleset name, a ruleset directory, or a `.tar.xz`. Rulesets are looked up in `~/.local/share/hashcat/pcfg/` or the shared hashcat install directory; hashcat ships `default-passwords` and `hints`.
- **`pcfgNativeLimit`** — Native engine only. Passes hashcat's `-l` to every PCFG and PCFG Hints run (default: `0`, no cap; must be `0` or greater, a negative value is refused). It counts hashcat's base words, not candidates: each base word expands to many guesses on the device, so `-l 1000` tried about 181,000 candidates with the `default-passwords` ruleset. Use it to bound a run's length; `pcfgMaxCandidates` is the pipe's equivalent and is ignored by the native engine.
- **`pcfgRuleset`** — Pipe only (and PRINCE-LING). Name of the trained grammar to use (default: `Default`), resolved to `pcfg_cracker/Rules/<name>/`. Train your own with pcfg_cracker's `trainer.py` and set this to the ruleset name.
- **`pcfgMaxCandidates`** — Maximum candidates `pcfg_guesser.py` emits for the PCFG attack (default: `50000000`).
- **`pcfgPrinceLingMaxCandidates`** — Maximum base words `prince_ling.py` writes into the cached PRINCE base wordlist (default: `10000000`).
- **`pcfgMode`** — How `pcfg_guesser.py` orders guesses: `true_prob_order` (default, strict probability order) or `random_walk` (samples from the grammar).
- **`pcfgSkipBrute`** — Skip the guesser's built-in OMEN/Markov tail (default: `false`). Use it when you already run a dedicated Markov attack.
- **`pcfgAllLower`** — Emit lowercase guesses only, with no case mangling (default: `false`).

`pcfgRuleset`, `pcfgMaxCandidates`, `pcfgMode`, `pcfgSkipBrute` and `pcfgAllLower` apply to the `pcfg_guesser.py` pipe only; the native engine ignores them.

### hashcat directories (`hcatCachePath`, `hcatProfileDir`)

hashcat keeps compiled kernels and wordlist seek databases in a cache, at
hashcat's default location (`~/.cache/hashcat/cache`) unless told otherwise. Set `hcatCachePath` in
`config.json` (or `HCAT_CACHE_PATH` in the environment) to share one cache
across a team box, so each kernel is compiled once:

    "hcatCachePath": "/mnt/hccache"

- The directory must already exist. hashcat refuses a missing one (exit 254)
  and hate_crack does not create it, because a shared cache is usually a
  mount; a missing directory is reported at startup and hashcat keeps its
  default cache.
- A leading `~` is expanded. A relative path is resolved against hate_crack's
  own directory.
- It moves the cache only. The potfile and sessions stay where they are.
- On a hashcat without `--cache-path` the setting is ignored with a warning.
- A `--cache-path` written in `hcatTuning` is lifted out and treated as this
  setting, so it reaches hashcat once. When `hcatCachePath` is empty the
  `hcatTuning` value is adopted (and validated like the key); when both are set
  and differ, the config key wins and hate_crack warns that it ignored the
  `hcatTuning` value.

**Per-engagement profile (`hcatProfileDir`).** hashcat keeps its potfile and
session files (restore points, logs) in one per-user directory, so cracks and
sessions from every engagement end up mixed. Set `hcatProfileDir` to give a
run its own, passed to hashcat as `--profile-dir`:

    HCAT_PROFILE_DIR="$PWD/hashcat-profile" hate_crack.py hashes.txt 1000

or, in `config.json`, `"hcatProfileDir": ".hashcat"`. A relative path resolves
against the directory you start hate_crack from, and a leading `~` is
expanded, so that one setting gives every engagement directory its own profile.
The profile is passed to every attack and to `--show`.

- hate_crack creates the directory (mode 0700) if it is missing; hashcat
  itself refuses a missing one.
- The potfile moves with it only while the effective potfile setting is `"auto"`
  (the `hcatPotfilePath` key, or `--potfile-path auto`; any other
  `--potfile-path` or `--no-potfile-path` on the command line overrides it). The
  potfile then becomes `<profile>/hashcat.potfile`. An explicit potfile path
  stays where it is, because hashcat prefers an explicit `--potfile-path`; only
  the sessions move.
- On Linux and macOS the kernel cache does not move (use `hcatCachePath` for
  that).
- To resume a session started with a profile, hashcat needs the same
  `--profile-dir` again: `hashcat --profile-dir <dir> --session <name> --restore`.
- According to hashcat's source, it skips its "Found ~/.hashcat" notice when a
  profile is set, but hate_crack still reports a stranded `~/.hashcat`, and
  `--migrate-hashcat-home` always copies into the shared directory, never into
  a profile.
- hashcat brain state (hate_crack's brain dumps under `~/.hate_crack/brain`) is
  shared across engagements and does not move with the profile.
- On a hashcat without `--profile-dir` the setting is ignored with a warning,
  and nothing else changes.
- A `--profile-dir` written in `hcatTuning` is lifted out. It is adopted when
  `hcatProfileDir` is empty. If both are set and differ, the config key wins
  and hate_crack prints a note.

### Optimized kernels (`optimizedKernelAttacks`)

hashcat's `-O` flag selects optimized kernels, which are substantially faster
but cap candidate length (roughly 31 characters, lower for some modes) and
silently skip anything longer. `optimizedKernelAttacks` in `config.json` lists
the attacks that run with `-O`; omit an attack from the list to run it with
full-length kernels. The list in `config.json.example` matches the built-in
default that applies when no `config.json` exists. The native PCFG engine
(`-a 4`) never receives `-O` regardless of this setting, because hashcat refuses
`-O` on modes whose only PCFG kernel is the pure one; the `hcatPCFG` list entry
governs the pipe only.

Four attacks honour the setting but are **not** optimized by default, because
they feed candidates that can exceed the `-O` ceiling — add them to the list to
opt in:

- `hcatNgramX`, `hcatOllama`, `hcatOmen`, `hcatLMtoNT`

To turn `-O` off everywhere for a single run without editing the config, pass
`--no-optimized-kernel` (short form `--no-optimize`). It overrides the list for
every attack and also drops an `-O` written into `hcatTuning`, which would
otherwise reach hashcat regardless of the list.

Names are matched exactly, and an unrecognized entry is reported at startup
rather than ignored. Note that attacks which delegate to another attack are
controlled by the attack they delegate to, not by their own name: PRINCE-LING
follows `hcatPrince`, while Spoonman, Rosetta, and the LLM pattern-rule modes
follow `hcatQuickDictionary`.

### Bypassing slow mask-queue items (`bypass_eta_seconds`)

`bypass_eta_seconds` in `config.json`, default `0` (off). When set above 0, attacks that hand hashcat a queue of masks pass `--bypass-eta=<n>`, so hashcat skips any queue item it estimates will take longer than that many seconds and moves on to the next. That covers Brute Force, Markov Brute Force, Top Mask, Rosetta Mask, Smart Mask's widened pass, Corporate Masks, Pathwell and Bandrel, plus ad-hoc masks run with `--increment` or from a mask file. A single ad-hoc mask, Token Mask, and LM-to-NT never bypass: each is one queue item, so a bypass would skip the whole attack (LM-to-NT also has to enumerate both LM halves completely).

**Hybrid is the exception to watch.** Each Hybrid pass is a single mask, so a pass whose estimate is above the value is skipped entirely rather than shortened, and `--bypass-eta` takes precedence over the pass's `--runtime` share of `hcatHybridMaxRuntime`. Set the value at or above the time you expect a pass to need, or Hybrid can skip every pass. Each skipped pass prints a `[!] hashcat bypassed part of Hybrid` warning; the end-of-attack budget summary counts only passes the budget never reached, not bypassed ones.

A run in which anything was bypassed is never recorded as covered (see coverage tracking below), so the skipped masks are offered again next time. The setting needs a hashcat build with `--bypass-eta`; on one without it, the setting is ignored with a one-time warning. An `--bypass-eta` you put in `hcatTuning` takes precedence, but `hcatTuning` applies to every hashcat run, including LM-to-NT, so prefer this setting.

### Plateau stop (`plateau_stop`)

Recent hashcat builds project, while an attack runs, how many hashes it will
recover in the next hour and how many it would recover if it ran forever
(`Recovered.Limit`). Set `plateau_stop` in `config.json` to use that:

- `off` (default) — hashcat's output is left exactly as it is.
- `notify` — hate_crack runs hashcat with `--status --status-json
  --status-timer=30`, passes all its other output through, prints one status
  line per tick, and when the attack has recovered as many hashes as hashcat
  projected for it, prints a hint to press `q` and move on.
- `stop` — as `notify`, but hate_crack stops hashcat itself at that point,
  gracefully (SIGTERM: hashcat writes its restore point first), and the next
  attack starts.

To read those ticks without losing hashcat's keys, hate_crack runs hashcat on
a pseudo-terminal of its own and forwards your keystrokes to it, so `s`, `p`,
`c`, `q` and the rest work as usual; hashcat's status block (`s`) appears as
the one-line summary. When hashcat reads candidates from a generator (PRINCE,
PCFG and the like) or hate_crack is not attached to a terminal, hashcat has no
keypress menu anyway, and the hint says ctrl-C instead. A stopped attack is
never recorded as covered. The Pushover job-done notification gains hashcat's
next-hour outlook and projected ceiling when it had them. hashcat builds
without `--status-json` are never watched; builds without the projection
fields are watched but never trigger a stop. An `--status-timer` you set in
`hcatTuning` is kept. For attacks fed by a generator, hashcat's output reaches
your terminal through a pipe while watched, so it is not laid out as for a
terminal.

### Attack coverage tracking (`coverage_enabled`)

Across a long engagement the same hash file gets attacked in many sessions with
a rotating set of wordlists, rule files and mask lists, and it is easy to burn
hours re-running ground you already covered — especially since the same rule
line lives in more than one rule file. hate_crack records what it has already
run against each hash file and offers to skip the overlap.

Coverage is recorded **per entry, not per file**: individual rule lines and
individual `.hcmask` lines, each paired with the wordlist it ran against. That
is what lets it recognise that a custom rule file you run today repeats 40 of
the rules `best64.rule` already covered last week, and it is also why a rule is
only "covered" for the specific wordlist it was tried with — the same rules over
a different corpus try entirely different candidates.

The hash file is identified by a sha256 of its contents, so coverage survives
renaming or moving it between sessions. Wordlists are identified the same way,
with the digest memoized against size and mtime so a multi-gigabyte corpus is
hashed once rather than on every attack.

You are only prompted when there is genuinely something to skip:

```
[*] Coverage: 40 of 45 rules in this Dictionary have already been run against this hash file.
[?] Skip them and run only the 5 new rules? [Y/n]:
```

Answer `Y` and hate_crack builds a temporary rule file holding just the untried
entries; answer `n` to run the whole thing anyway. If *every* entry is a repeat
you are asked whether to skip the attack outright, so deliberately re-running
covered ground never requires restarting the tool.

Attacks that are never filtered are still recorded as having run, which is what
lets you answer "did I already run PRINCE against this target?".

An attack that selects several rule files at once (Quick Crack, Loopback) asks
the skip question **once for the whole batch, up front**, before any hashcat
invocation. That question is deliberately cheap — it does not read or hash any
of the selected rule files, since a YOLO batch can run to millions of lines and
you should not wait through that to answer a yes/no. It asks the store only
whether this attack has already run against this hash file **with one of these
wordlists**; the per-entry diff still happens lazily, one rule file at a time,
and decides what actually gets skipped. So a fresh corpus is never flagged, even
when the rules on it have all run against a different one.

Three deliberate limits:

- **Coverage is recorded only when hashcat exhausts the keyspace** (exit 1). A
  ctrl-C or an error records nothing (ctrl-C asks hashcat to stop with SIGTERM,
  so it saves its restore point first), and neither does exit 0 — that means
  every hash cracked, which hashcat reports *without* finishing the keyspace,
  and in the degenerate "all hashes found as potfile entries" case without
  trying a single candidate. Nor does a run in which hashcat **bypassed** a
  queue item — pressing `b`, `--bypass-eta`/`--bypass-threshold` in
  `hcatTuning`, or a mask too long for the kernel. hashcat still exits 1 for
  those, so hate_crack reads the `status-after-work` lines its session log
  gained during the run; when that log cannot be read, it falls back to the exit
  code alone. Under-recording only costs a redundant run later.
- **Dynamic candidate generators are never filtered.** PRINCE, PCFG, OMEN,
  Markov brute force and the LLM modes have no fixed set to diff, so they are
  logged as having run and otherwise left alone. Chained rule files (`-r a -r b`)
  are tracked as a single unit rather than per entry, because hashcat applies the
  *cartesian product* of the two files and dropping an individual line would
  silently remove every combination it took part in.
- **`--loopback` runs are recorded but never filtered.** hashcat feeds freshly
  cracked plaintexts back in as *extra* candidates, so such a run tries the full
  wordlist and rule set plus whatever those recycled plaintexts reach. That makes
  the two directions asymmetric: recording it is sound, so a later ordinary run
  of the same wordlist and rules is correctly recognised as a repeat, but a
  second loopback run has more cracks to recycle and is never skipped.

**Completed masks are rejected on slow-candidate runs.** When a plain mask run (`-a 3`, no rules, increment or custom charsets) finishes cleanly, hate_crack also keeps the mask text. A later slow-candidate run against the same hash file and mode then gets `--reject-masks <hashfile>.reject.hcmask`, rewritten each run, so hashcat drops candidates those masks already tried. It needs a hashcat build that has `--reject-masks`; otherwise nothing is added. A slow-candidate run is one with a literal `-S` (`--slow-candidates`), or a brain client run with client features 1 or 3, whether hate_crack added brain or `hcatTuning` did: that run already generates on the host, so hate_crack adds the `-S` hashcat demands alongside the option. Features 2 runs, and runs with `--backend-vector-width` in `hcatTuning` (hashcat refuses it together with `-S`), do not get it. If the brain fallback retries without brain, the added `-S` and the reject list are dropped again. A `--reject-masks` in `hcatTuning` is left alone. The count of rejected candidates is printed at the end of the run, but only when the run is status-watched (`plateau_stop` set to `notify` or `stop`), because it comes from hashcat's status JSON.

Set `coverage_enabled` to `false` in `config.json` to turn this off, or pass
`--no-coverage` for a single run — which neither consults nor updates the store.

#### Inspecting and resetting coverage

Main-menu option **85 — Attack Coverage** shows what has been run against the
loaded hash file, its run history, and can reset or clear it. The same four actions are
scriptable:

```bash
# What has already been run against this hash file?
hate_crack coverage status --hashfile hashes.txt

# Every attack that has run against it, oldest first
hate_crack coverage history --hashfile hashes.txt

# Start over for this hash file only (prompts unless --yes)
hate_crack coverage forget --hashfile hashes.txt --yes

# Re-run everything against this hash file, keeping the record of generator runs (prompts unless --yes)
hate_crack coverage reset --hashfile hashes.txt --yes
```

The hash file is identified by content, so these work regardless of where it has
been moved since. `forget` and `reset` affect only that one target. The store is
`<hashfile>.coverage.sqlite3` beside the hash file; deleting it resets coverage for
every target that file has held.

**Coverage from an older hashcat is dropped automatically for some modes.**
Every run records the hashcat build (`hashcat --version`) and hash mode. For
modes a later hashcat fixed — Kerberos 7500, 13100, 18200, 19600, 19700,
35300, 35400, 38500 and 39400; 7-Zip 11600; 17240 and 23800; 2300; IKE-PSK
5300 and 5400; WPA 22000 and 22001; PDF owner passwords 25400; WD drives
47200 — coverage recorded by an older build, or by a hate_crack
version that did not record the build, is dropped the first time you attack
that hash file with a build that has the fix, with a `[!]` line naming the
hashcat change. Builds are ordered by `git describe` (`v8.0.0-255-g…`), which
is reliable for release and master builds but not for a fork. Opening a store
with an older hate_crack disables coverage for that hash file
(`unknown schema version 2`). For IKE-PSK (5300 and 5400), dropping coverage
makes those attacks run again but does not repair potfile entries an older
hashcat wrote; those older entries may stop matching in `--show`.

#### Stopping an attack

Ctrl-C asks hashcat to stop (SIGTERM) rather than killing it, so it writes its
restore point and flushes `<hashfile>.out` and the potfile before it exits.
hate_crack waits up to 10 seconds and kills hashcat if it is still running
then; press ctrl-C again to kill it at once.
hashcat builds older than v8.0.0-198 have no SIGTERM handler and stop
immediately, as before. A local brain server started by hate_crack is stopped
the same way, so it writes its databases out. Top Mask's PACK steps and Markov
training are signalled this way only where hate_crack itself stops them (for
example the `hcstat2gen` timeout); on ctrl-C they die of the terminal's SIGINT.

#### Scripted runs

A scripted attack that coverage skips entirely still exits `0` by default, so
enabling coverage cannot start failing an existing harness. Pass
`--exit-code-on-skip` to get exit code **3** instead when nothing was launched:

```bash
hate_crack --exit-code-on-skip hashes.txt dict
# 0 = ran, 1 = bad input, 2 = unknown command, 3 = everything was already covered
```

Exit 3 means *nothing* ran. A pass that was partially filtered — some entries
skipped, some tried — still exits `0`, because the attack did do work.

### hashcat brain support (`brain_enabled`)

hashcat itself ships a "brain" — a small server that a running hashcat
instance streams candidate passwords to, so a second run against the same
target can skip candidates the first one already tried. hate_crack engages it
automatically, with no menu step required: whenever it is about to launch an
attack against a hash mode hashcat reports as slow (bcrypt, scrypt, and other
KDF-backed modes, where the hash itself is the bottleneck rather than
candidate generation), it starts or reuses a local brain server and adds the
`--brain-*` flags to the hashcat invocation for you. On hashcat 8 or newer a fast mode
also gets brain, with `--brain-client-features=2` (attack positions only, which
keeps hashcat's device generator and does not force `-S`); set
`brain_fast_hashes` to `false` to leave fast modes alone. On older hashcat a
fast mode is left alone, unless its mode number is listed in `brain_modes_force`, and a mode
listed in `brain_modes_exclude` never engages brain regardless of hashcat's
own verdict — exclude always wins.

Native PRINCE (`-a 10`) is the one exception to features 2: hashcat cannot
compute its keyspace up front, so it cannot reserve attack positions and
refuses to start ("The keyspace is unknown and can pass 2^64 positions").
hate_crack therefore runs PRINCE without brain on a fast mode, and with
`--brain-client-features=1` instead of 2 on a slow mode; features 1 makes
hashcat generate candidates on the host (`-S`), which matters little when the
hash is the bottleneck.

**Brain is not the same thing as attack coverage, and the two are
complementary rather than redundant.** Coverage (above) de-duplicates at the
level of whole rules, mask lines and wordlists — it decides what to launch in
the first place, before hashcat ever runs. Brain de-duplicates at the level of
individual candidate passwords, and it does so through a persistent server
that outlives any one hashcat invocation, so it catches overlap coverage
cannot see: a candidate reachable through two different rules or two
different wordlists within the same run, and — as the round trip in
`tests/e2e/test_brain_e2e.py` demonstrates — the same candidates re-sent in a
second, separate hashcat run against the same target. Both can be enabled at
once with no conflict.

Eight keys in `config.json` control it, all under the `brain_*` prefix:
`brain_enabled` (master switch, default on), `brain_host` (empty means
hate_crack manages a local server on loopback; a value means connect to that
host only — hate_crack never spawns a server it wasn't told to manage),
`brain_fast_hashes` (default on; hashcat 8+ only, see above), `brain_port` (default `6863`), `brain_client_features` (`1` hashed passwords,
`2` attack positions, `3` both — `3` de-duplicates the most but costs the
server roughly 12 bytes of RAM per candidate seen), `brain_server_timer`
(hashcat's own setting for how often the server writes its `.ldmp`/`.admp`
dump to disk, minimum 60 seconds, default `300`), and `brain_modes_force` /
`brain_modes_exclude` (comma-separated hash-mode numbers that override
hashcat's own slow/fast verdict, exclude taking priority).

**The auto-spawned server has no idle timeout at all.** `brain_server_timer`
does not control how long it stays up — nothing does; it runs for the life of
the process that spawned it (or until `shutdown()`/`atexit` stops it) and is
reused across every attack in the session. At the default of `300`, that
means a dump write to `~/.hate_crack/brain/` every five minutes for as long
as hate_crack is running.

A ninth key, `BRAIN_PASSWORD`, lives in `.env` instead of `config.json`
because it is a shared secret, not because brain is a third-party
integration — it is used only when connecting to a remote brain server you
already run; the auto-spawned local server generates its own random password
per session and needs no configuration.

**The brain password is visible to `ps` for the life of the hashcat run,**
because hashcat only accepts it as a command-line argument — there is no
environment-variable form. For the local auto-spawned server this is a small
window: the password is random and scoped to that one session, so another
local user can see it only while an attack is actually running, and it is
useless once the session ends. A shared remote brain server's password has no
such mitigation — it is the same value on every invocation, visible to any
other local user on the machine for as long as any hate_crack run against
that server is in progress. Treat it accordingly on shared or multi-tenant
hardware.

Pass `--no-brain` to disable brain for a single run regardless of
`brain_enabled`, or set `brain_enabled` to `false` in `config.json` to turn it
off everywhere.

**Brain keeps state in `~/.hate_crack/brain/`** — a small `slow_modes.json`
cache of hashcat's own slow/fast verdict per hashcat version, plus, for the
auto-spawned server, its `.ldmp`/`.admp` dump files. Those dumps are
candidate-derived material: they let a fresh server resume knowing what has
already been tried against a target, which on an engagement means
client-derived data accumulating in the operator's home directory for as
long as brain has ever run there. As with the coverage store above, deleting
the directory resets brain — a previously-rejected candidate stops being
remembered, at the cost of losing the de-duplication that dump represented.
If brain looks like it's skipping work it shouldn't be (a stale dump from a
previous, differently-scoped run), this is the fix.

**Deleting `~/.hate_crack/brain/` does not clear an orphaned server.** The
auto-spawned server runs in its own session (`start_new_session=True`) so it
survives a closed terminal or a SIGHUP — only an explicit kill, or the
process that spawned it exiting cleanly and running its `atexit` handler,
stops it. An orphan keeps holding the loopback port. With the default empty
`BRAIN_PASSWORD`, you'll notice it as `"[!] ... no brain server could be
reached; running without candidate de-duplication"` on every slow-mode
attack: the orphan's password was ephemeral and died with the process that
generated it, so hate_crack refuses to adopt the port it's sitting on rather
than guess a password that can't be verified. Find and stop it with:

```bash
pgrep -f 'hashcat --brain-server'
kill <pid>
```

after which the next attack spawns a fresh server as usual.

### Notifications (menu option 82)

hate_crack can send Pushover push notifications when attacks complete and,
optionally, when individual hashes are cracked. All controls live under
main-menu option `82 — Notifications`:

1. **Toggle Pushover Notifications [ON/OFF]** — master switch. Persists to `config.json` as `notify_enabled`.
2. **Toggle Per-Crack Notifications [ON/OFF]** — when ON, a background tailer watches the `.out` file and pushes a notification per crack (with per-tick burst aggregation). Persists to `config.json` as `notify_per_crack_enabled`. Cannot be enabled while the master switch is OFF — enable option 1 first.
3. **Send Test Pushover Notification** — fires a canned push so you can confirm your Pushover token/user pair works. Works even when the master switch is OFF.

Credentials live in `.env`; the remaining tuning knobs are config-file-only in `config.json`:

- `NOTIFY_PUSHOVER_TOKEN`, `NOTIFY_PUSHOVER_USER` (in `.env`) — required for any push to fire. Nothing in the menu writes these; edit `.env` yourself.
- `notify_attack_allowlist` — attack names that auto-consent without the `[y/N/always]` prompt. Populated automatically when you answer `always`.
- `notify_suppress_in_orchestrators` (default `true`) — silences the individual attacks chained by Extensive Crack, which fires a single summary instead. Set to `false` to get a notification per chained attack. Other menu entries that run several passes (for example Quick Crack with multiple rule chains) are not orchestrators and always notify per pass.
- `notify_max_cracks_per_burst` (default `5`), `notify_poll_interval_seconds` (default `5.0`) — per-crack tailer tuning. See `hate_crack/notify/tailer.py` for the burst aggregation logic.

### Wordlist Tools (menu option 80)

The Wordlist Tools submenu provides wordlist preprocessing utilities backed by hashcat-utils binaries, plus wordlist downloads from Hashmob.net and Weakpass. Access via option **80** in the main menu.

| Option | Binary | What it does |
|--------|--------|--------------|
| 1 | `len.bin` | Filter by length - keep only words between a min and max length |
| 2 | `req-include.bin` | Require character classes - keep only words containing all required character types |
| 3 | `req-exclude.bin` | Exclude character classes - remove words containing any excluded character type |
| 4 | `cutb.bin` | Extract substring - cut a byte range from each word |
| 5 | `splitlen.bin` | Split by length - create separate files per word length (files named `01`-`64` in an output directory) |
| 6 | `rli.bin` / `rli2.bin` | Subtract words - remove entries that appear in one or more other files |
| 7 | `gate.bin` | Shard - extract every N-th word for distributed cracking across multiple machines |
| 8 | - | Optimize wordlists - dedupe and split into per-length files under the optimized wordlists directory |
| 9 | - | Download wordlists from Hashmob.net |
| 10 | - | Download wordlists from Weakpass (via BitTorrent) |

**Character class mask bits** (used by options 2 and 3): `1`=lowercase, `2`=uppercase, `4`=digit, `8`=symbol, `16`=other. Add values together: `7` = lowercase+uppercase+digit.

**How sharding is meant to be used**: sharding splits one wordlist into N equal, non-overlapping parts so the work can be spread across multiple machines or GPUs. Each part is *interleaved* (every N-th line), so every shard is a representative sample of the whole list rather than a contiguous front/back chunk — no single node is stuck cracking only the low-probability tail.

Run option 7 once, give it an input wordlist, an output base path, and a shard count (N). It writes all N parts in a single pass, named with zero-padded part numbers (`base.001`, `base.002`, … up to `base.00N`). Copy one part to each node and point that node's hashcat run at it. On a single-GPU system sharding gives no speedup, but a single part is still a fast, representative sample for a quick triage pass before committing to the full list.

#### Automatic Update Checks

hate_crack can automatically check GitHub for newer releases on startup. This feature is controlled by the `check_for_updates` config option:

```json
{
  "check_for_updates": true
}
```

- **`check_for_updates`** — Enable automatic version checks on startup (default: `true`).
- When enabled, hate_crack fetches the latest release info from GitHub and displays a notice if an update is available.
- The check runs asynchronously and does not block startup. Network errors are silently ignored.

##### Update Channels

| Channel | Flag | Source | What you get |
|---------|------|--------|--------------|
| Release | `--update` | `main` | The latest cut release. This is the default and what the startup check offers. |
| Nightly | `--nightly` | `nightly-dev` | Work that has passed CI but has not been released yet. |

Versions follow ordinary semver, with the bump derived from what is actually in
the batch. The second component moves **only for features**: a cycle containing
any `feat` commit is heading for `X.(Y+1).0`, and a cycle of nothing but fixes,
docs and chores is heading for `X.Y.(Z+1)`.

`nightly-dev` tags release candidates for whichever version the batch is heading
toward — `v2.20.1rc1`, `v2.20.1rc2`, … — and merging down to `main` promotes that
same target to its final release. Candidates are real PEP 440 pre-releases, so
they order correctly at both ends:

    2.20.0  <  2.20.1rc1  <  2.20.1rc2  <  2.20.1  <  2.21.0rc1  <  2.21.0

The target can change mid-cycle: the first `feat` to land moves it from
`X.Y.(Z+1)` to `X.(Y+1).0`, and candidate numbering restarts for the new target.
The number always names what the batch would ship as today.

The major component is never bumped automatically — a `!` subject or a
`BREAKING CHANGE:` footer counts as a feature, because an automatic major is one
mistyped subject line away from an irreversible published release. A major is an
explicit human act: tag and push it by hand.

The policy lives in `tools/next_version.py`, shared by both tagging workflows and
unit-tested in `tests/test_next_version.py`.

The startup check only ever offers releases, because nightly builds publish no
GitHub release at all and the check reads GitHub's "latest release" endpoint — so
enabling `check_for_updates` will never pull you onto a nightly. Two things keep
the channels apart now: that, and the fact that a candidate is a genuine PEP 440
pre-release, so a tool ranking raw version numbers also treats it as older than
the release it becomes.

Either flag switches your checkout to the corresponding branch first (and
refuses to do so if you have uncommitted changes). If you are running a nightly
and want to go back to released code, `--update` moves you back to `main`.

#### Automatic Found Hash Merging (Download Left Only)

When downloading left hashes (uncracked hashes), hate_crack automatically:
1. Attempts to download any found (cracked) hashes from Hashview as an auxiliary operation
2. Merges found hashes with local `.out` files (e.g., `left_1_123.txt.out` or `left_1_123.nt.txt.out` for pwdump format)
3. Removes duplicate entries
4. Cleans up temporary split files after merging

This ensures your local cracking results stay synchronized with Hashview's centralized database when working with uncracked hashes.

**Note:** The download-found option downloads already-cracked hashes separately for reference purposes and does not perform any merging or prompt for cracking.

The <hash_type> is attained by running `hashcat --help`

Example Hashes: http://hashcat.net/wiki/doku.php?id=example_hashes


```
$ hashcat --help |grep -i ntlm
   5500 | NetNTLMv1                                        | Network protocols
   5500 | NetNTLMv1 + ESS                                  | Network protocols
   5600 | NetNTLMv2                                        | Network protocols
   1000 | NTLM                                             | Operating-Systems
```

```
$ ./hate_crack.py <hash file> 1000

  ___ ___         __             _________                       __
 /   |   \_____ _/  |_  ____     \_   ___ \____________    ____ |  | __
/    ~    \__  \\   __\/ __ \    /    \  \/\_  __ \__  \ _/ ___\|  |/ /
\    Y    // __ \|  | \  ___/    \     \____|  | \// __ \\  \___|    <
 \___|_  /(____  /__|  \___  >____\______  /|__|  (____  /\___  >__|_ \
       \/      \/          \/_____/      \/            \/     \/     \/
                          Version 2.0
```

-------------------------------------------------------------------
## Testing

The test suite is mostly offline and uses mocks/fixtures. Live network checks and
system dependency checks are opt-in via environment variables.

### Running Tests Locally

```bash
# Run all tests
uv run pytest -v

# Run specific test
uv run pytest tests/test_hashview.py -v
```

You can also run the full suite with `make test`.

### Live Tests (Opt-In)

Set any of the following to enable live checks:

- `HASHMOB_TEST_REAL=1` — live Hashmob connectivity/CLI menu check
- `HASHVIEW_TEST_REAL=1` — live Hashview CLI menu check
- `WEAKPASS_TEST_REAL=1` — live Weakpass CLI menu check
- `HATE_CRACK_REQUIRE_DEPS=1` — fail if `7z`, `transmission-daemon`, or `transmission-remote` is missing

### Live Hashview Upload Test

The live Hashview upload test is skipped by default. To run it, set the
environment variable and provide valid credentials in `.env`:

```bash
HATE_CRACK_RUN_LIVE_TESTS=1 uv run pytest tests/test_upload_cracked_hashes.py -v
```

### Live Hashview Tests Against a Local Docker Stack

Instead of pointing the live tests at a remote Hashview server, you can have
the suite spin up a local [Hashview](https://github.com/hashview/hashview)
Docker stack, seed it, run the live tests against it, and tear it down. Set
`HASHVIEW_TEST_LOCAL=1` and point `HASHVIEW_REPO` at a Hashview checkout:

```bash
HASHVIEW_TEST_LOCAL=1 HASHVIEW_REPO=~/projects/hashview \
  HATE_CRACK_SKIP_INIT=1 uv run pytest tests/test_hashview_cli_subcommands_subprocess.py -v
```

This brings up `docker compose` in the Hashview repo, seeds an admin API key,
a customer, a hashfile, and cracked "effective task" data, then exports the
`HASHVIEW_*` env vars the tests read. Useful env vars:

- `HASHVIEW_TEST_LOCAL=1` — enable the local stack (no-op otherwise)
- `HASHVIEW_REPO=<path>` — Hashview checkout (default `~/projects/hashview`)
- `HASHVIEW_KEEP=1` — leave containers running after the session (faster re-runs)
- `HASHVIEW_LOCAL_PORT=5000` — host port the app is published on

The hate_crack CLI honours the `HASHVIEW_URL` / `HASHVIEW_API_KEY` environment
variables (overriding the `.env` those two keys live in), which is what lets the
suite point the CLI at the local stack without editing your persisted config.

### End-to-End Install Tests (Local + Docker)

Local uv tool install + script execution (uses a temporary HOME):

```bash
HATE_CRACK_RUN_E2E=1 uv run pytest tests/test_e2e_local_install.py -v
```

Docker-based end-to-end install/run (cached via `Dockerfile.test`):

```bash
HATE_CRACK_RUN_DOCKER_TESTS=1 uv run pytest tests/test_docker_script_install.py -v
```

The Docker E2E test also downloads a small subset of rockyou and runs a basic
hashcat crack to validate external tool integration.

Lima VM end-to-end test (macOS only):

Prerequisites: [Lima](https://lima-vm.io/) and `rsync` must be installed.

```bash
brew install lima
```

The test VM provisions automatically with all Linux dependencies (hashcat, build-essential, curl, git, gzip, p7zip-full, transmission-daemon, ocl-icd-libopencl1, pocl-opencl-icd, uv).

```bash
HATE_CRACK_RUN_LIMA_TESTS=1 uv run pytest tests/test_lima_vm_install.py -v
```

This test validates installation and execution within a lightweight Linux VM on macOS.

### Test Structure

- **tests/test_hashview.py**: Comprehensive test suite for HashviewAPI class with mocked API responses, including:
  - Customer listing and data validation
  - Authentication and authorization tests
  - Hashfile upload functionality
  - Complete job creation workflow

All tests use mocked API calls, so they can run without connectivity to a Hashview server.

-------------------------------------------------------------------

  (1) Quick Crack
  (2) Extensive Pure_Hate Methodology Crack
  (3) Brute Force Attack
  (4) Top Mask Attack
  (5) Fingerprint Attack
  (6) Combinator Attacks
  (7) Hybrid Attack
  (8) Pathwell Top 100 Mask Brute Force Crack
  (9) PRINCE Attack
  (10) Bandrel Methodology
  (11) Loopback Attack
  (12) LLM Attack
  (13) OMEN Attack
  (14) Ad-hoc Mask Attack
  (15) Markov Brute Force Attack
  (16) N-gram Attack
  (17) Permutation Attack
  (18) Random Rules Attack
  (19) Combipow Passphrase Attack
  (20) PCFG Attack
  (21) PRINCE-LING Attack
  (22) Spoonman Attack
  (23) Rosetta Attack
  (24) Corporate Masks Brute Force
  (25) Smart Mask Attack
  (26) PCFG Hints
  (27) Token Mask Attack
  (28) Association Attack
  (29) Table Attack

  (80) Wordlist Tools
  (81) Rule File Tools
  (82) Notifications
  (83) Mask Tools

  (93) Regenerate .out from POT file
  (94) Hashview API
  (95) Analyze hashes with Pipal
  (96) Export Output to Excel Format
  (97) Display Cracked Hashes
  (98) Display README/CHANGELOG
  (99) Quit

Select a task:
```

Option `94 — Hashview API` is only listed when `HASHVIEW_API_KEY` is set in `.env`.

The YOLO, Middle, and Thorough Combinator attacks were previously at keys 10-12. They now live in the Combinator Attacks submenu (option 6) along with Combinator3 and CombinatorX.
-------------------------------------------------------------------
#### Quick Crack
Runs a dictionary attack against wordlists in your `hcatOptimizedWordlists` directory (falls back to `hcatWordlists` if not configured) and optionally applies rules. Multiple rules can be selected by comma-separated list, chains can be created with the '+' symbol (every rule of the first file combined with every rule of the second: the counts multiply), and files can be joined into one list with '&' (the counts add). '&' uses hashcat's `--rules-concat` (master after 2026-09-10); on an older hashcat the joined files run one after another, which tries the same candidates. Coverage records a joined list line by line, so a line already run from either file on its own is recognized, and the joined run is skipped once every line is covered. A joined run that is only partly covered runs in full. '+' and '&' cannot be mixed in one entry; `--rules` rejects it and the menu skips that entry with a warning. Pressing Enter at the wordlist prompt uses the configured optimized wordlists directory as the default.

Selecting a directory — including that default — expands to the wordlists
directly inside it before hashcat runs. Subdirectories are not searched,
matching hashcat's own behaviour for a directory in the dictionary position, and
dot-files and `.7z`/`.torrent`/`.out` files are skipped, which hashcat would
otherwise try to read. The candidates are the same either way; the expansion is
what lets attack coverage track each wordlist separately, since a directory has
no content fingerprint to key on. If the expansion finds nothing — an empty
directory, or one holding only subdirectories or archives — the attack aborts
rather than launching hashcat with no wordlist, which would put it in stdin
mode and leave it reading the terminal.

```
Which rule(s) would you like to run?
(1) best64.rule
(2) d3ad0ne.rule
(3) T0XlC.rule
(4) dive.rule
(99) YOLO...run all of the rules
Enter Comma separated list of rules you would like to run. To run rules chained use the + symbol, or & to join them into one list.
For example 1+1 will run best64.rule chained twice, 1,2 would run best64.rule and then d3ad0ne.rule sequentially, and 1&2 runs both as one list (rule counts add instead of multiply).
Choose wisely:
```




#### Extensive Pure_Hate Methodology Crack
Runs several attack methods provided by Martin Bos (formerly known as pure_hate):
  * Brute Force Attack (7 characters)
  * Dictionary Attack
    * All wordlists in `hcatWordlists` with `best64.rule`
    * `rockyou.txt` with `d3ad0ne.rule`
    * `rockyou.txt` with `T0XlC.rule`
  * Top Mask Attack (Target Time = 4 Hours)
  * Fingerprint Attack
  * Smart Mask Attack
  * Combinator Attack
  * Hybrid Attack
  * Extra - Just For Good Measure
    - Runs a dictionary attack using `rockyou.txt` with chained `combinator.rule` and `InsidePro-PasswordsPro.rule` rules

#### Brute Force Attack
Brute forces all characters with the choice of a minimum and maximum password length. A maximum length of 10 or more asks for confirmation first: `?a` at length 10 is past 2^64 candidates, which hashcat used to refuse and now (since v8.0.0-194) starts. A scripted `brute` run refuses it with exit 1 unless `--force-long` is passed.

#### Top Mask Attack
Uses StatsGen and MaskGen from PACK (https://thesprawl.org/projects/pack/) to perform a top mask attack using passwords already cracked for the current session.
Presents the user a choice of target cracking time to spend (default 4 hours).

#### Fingerprint Attack
https://hashcat.net/wiki/doku.php?id=fingerprint_attack

Runs a fingerprint attack using passwords already cracked for the current session. Expander substring length escalates automatically (7, 14, 21, ... up to the chosen ceiling), and an optional wordlist can be combined against the expanded fragments in addition to self-combination. Set `hcatFingerprintWordlist` in `config.json` to a default wordlist path so the prompt offers it instead of asking for a path every time; leave it as `""` to always ask (or skip).

Two guardrails decide whether a combination step runs; neither ever prompts, because Fingerprint runs unattended:

* **Candidates** — `--keyspace-limit` / the menu prompt (default 50,000,000,000). A step whose `left × right` candidate count is larger is skipped.
* **Time** — `hcatFingerprintMaxRuntime` in `config.json` or `--max-runtime` on the `fingerprint` subcommand, in seconds (default `0`, off). hate_crack runs the step's exact hashcat command with `--progress-only --status-json` first and skips it when hashcat's `estimated_runtime` is over the budget. A dictionary step runs both orders (expanded fragments + wordlist, then wordlist + expanded fragments) on one estimate, so it can take about twice that. That accounts for the hash mode's real speed on your hardware, which a candidate count cannot. Each check costs one hashcat start-up, usually a few seconds; the first check against a large wordlist can take longer while hashcat counts it, and a check that takes over two minutes is abandoned and the step runs. On a hashcat build that cannot estimate, the step runs and only the candidate guard applies. The estimate is approximate on salted slow modes: hashcat measures it against the whole hash list, ignoring hashes already in the potfile, and without the brain client flags hate_crack adds to the real run. A negative value is ignored with a warning; Ctrl-C during a check skips that step.

#### Smart Mask Attack
Looks for literal "skeleton" patterns shared by 3+ already-cracked passwords for the current session -- e.g. a fixed stem like `CrawlingHorse` followed by a run of digits, or `ChangeMe2day` followed by digits and symbols drawn from a consistent charset. Every qualifying pattern runs against the full remaining hash list, so other accounts sharing a stem get swept up even though brute-forcing the stem itself was never tried.

Patterns with a fixed run at either end -- nearly all of them -- are grouped by mask and run as hybrid attacks (`-a 6` when the mask trails the stem, `-a 7` when it leads), with every pattern's literal stem a line in that group's wordlist. Dozens of patterns that vary the same way therefore become one hashcat pass over one wordlist rather than one mask line each. Whatever cannot be grouped that way -- variation at *both* ends, which leaves no fixed run to seed a wordlist with -- falls back to a single `-a 3` mask file, and has its charsets widened (up to `?a`) to compensate, as far as the guardrail below allows.

Prompts once, before the attack starts, for an optional per-pattern candidate-count guardrail (default 50,000,000,000; 0 disables it) that excludes any individual pattern whose keyspace is too large without blocking the rest.

#### Combinator Attack
https://hashcat.net/wiki/doku.php?id=combinator_attack

Runs a combinator attack using the "rockyou.txt" wordlist.

#### Hybrid Attack
https://hashcat.net/wiki/doku.php?id=hybrid_attack

* Runs sixteen hybrid passes per wordlist, cheapest first. Each mask length
  from 1 to 4 is tried appended and then prepended, first over `?s?d` and then
  over `?a`, and a single ctrl-C abandons the whole attack rather than only the
  current pass.
  - Hybrid Wordlist + Mask - ?s?d wordlists/rockyou.txt ?1
  - Hybrid Mask + Wordlist - ?s?d ?1 wordlists/rockyou.txt
  - ... the same for ?1?1, ?1?1?1 and ?1?1?1?1
  - Hybrid Wordlist + Mask - wordlists/rockyou.txt ?a
  - Hybrid Mask + Wordlist - ?a wordlists/rockyou.txt
  - ... the same for ?a?a, ?a?a?a and ?a?a?a?a

  `?a` is every printable character, so the second group is a superset of the
  first plus letters and roughly 24x the work at the longest mask — over
  rockyou.txt those passes alone are ~1.2e15 candidates, about ten hours for
  NTLM on hardware doing 32 GH/s. That is why the cheap `?s?d` group runs first
  and why the attack as a whole is time-bounded:

  - `hcatHybridMaxRuntime` in `config.json`, in seconds, default `3600`, is the
    time the **whole attack** may spend — not the time one pass may spend. All
    sixteen passes share one deadline, and each is handed whatever is left of it
    as hashcat's `--runtime`. Any pass the budget does not reach is reported
    rather than skipped quietly. Set it to `0` for no limit, which runs every
    pass to exhaustion.

  - `bypass_eta_seconds` also applies to each Hybrid pass, and can skip a pass outright — see [Bypassing slow mask-queue items](#bypassing-slow-mask-queue-items-bypass_eta_seconds).

  Within each group the order is by mask length across every wordlist rather
  than all lengths of one wordlist and then the next, so a budget that runs out
  has still given every wordlist its cheap passes.

  Each pass declares what it covers to the attack-coverage store, so a repeat
  hybrid against the same hash file offers to skip the passes already run. A
  pass that runs out of budget is not recorded, so it will be retried.
  Wordlist entries may be glob patterns or directories; both are expanded
  before hashcat runs, a directory into the wordlists directly inside it.
  Subdirectories are not searched, matching hashcat's own behaviour, and
  dot-files and `.7z`/`.torrent`/`.out` files are skipped — a Weakpass
  download leaves archives in the wordlists directory and hashcat would
  otherwise try to read them.

* On a hashcat that applies rules outside `-a 0` (master after 2026-09-20), the menu asks for one optional rule file, and `hate_crack hybrid --rule FILE` takes one. hashcat applies the rules to the word before joining the mask (`password` + `c` + `?d` gives `Password1`). Coverage keys each pass by its mask *and* the rule file's content, so the same masks with the same rules are a repeat, while other rules, an edited rule file, or no rules are new ground. A rule file with no rule lines (empty or comments only), or one that cannot be read, still runs, but that run records no coverage. On older builds the prompt is not shown and `--rule` exits 1.
* These rule runs write no `--debug-mode` log. hashcat before `3a475696` (2026-11-27) credited the wrong wordlist in hybrid-with-rules debug logs, and the Rosetta attack mines those logs.

#### Pathwell Top 100 Mask Brute Force Crack
Runs a brute force attack using the top 100 masks from KoreLogic:
https://blog.korelogic.com/blog/2014/04/04/pathwell_topologies

#### PRINCE Attack
https://hashcat.net/events/p14-trondheim/prince-attack.pdf

Runs a PRINCE attack over `hcatPrinceBaseList` (default `rockyou.txt`) with `prince_optimized.rule`.

When the hashcat build has attack mode 10 (checked by probing `hashcat --help`), hate_crack runs hashcat's built-in PRINCE engine: no `pp64.bin` pipe, a real keyspace and progress bar, and hashcat writes its own session restore file. princeprocessor's `--case-permute` is reproduced by expanding the base list once (the first letter of each word in both cases) into `hcatOptimizedWordlists/prince_casepermute_v2_<name>_<key>.txt`; the file is reused until the base list changes. The expansion loads the same words princeprocessor loads: the same 10,000,000 source-word cap (blank lines and words over 16 characters are not counted), the case variants, and the same duplicate removal, which hashcat's feed does (hate_crack leaves duplicates in the file). The one exception to equivalence is the chain cap below. Native runs pass no `-O` (the engine refuses it), cap chains at 8 elements (the pipe allowed 16; with the default 16-character maximum, a chain of nine or more words fits only if its words average under two characters, so few candidates are lost), and use the hashcat session label `<attack> native`.

Set `princeEngine` in `config.json` to `legacy` to force the princeprocessor pipe, or `native` to require the built-in engine. The default, `auto`, uses the pipe on any hashcat without mode 10. PRINCE-LING (option 21) follows the same setting.

#### YOLO Combinator Attack
Runs a continuous combinator attack using random wordlists from the configured wordlists directory for the left and right sides.

#### Middle Combinator Attack
https://jeffh.net/2018/04/26/combinator_methods/

Runs a modified combinator attack adding a middle character mask:
wordlists/rockyou.txt + masks + worklists/rockyou.txt

Where the masks are some of the most commonly used separator characters:
2 4 <space> - _ , + . &

On a hashcat with attack mode 12 (master after 2026-08-11), the whole separator list runs as one `-a 12` invocation over a temporary `.middle.hcmask` file beside the hash file of `?w<separator>?q` lines instead of one `-a 1 -j` run per separator. The candidates are identical. Each line is recorded in the attack-coverage store, so a rerun skips separators already tried against the same base list, and adding a separator to `hcatMiddleCombinatorMasks` runs only the new one. Older hashcat builds keep the per-separator loop, with no coverage.

#### Thorough Combinator Attack
https://jeffh.net/2018/04/26/combinator_methods/

* Runs many rounds of different combinator attacks with the rockyou list.
  - Standard Combinator attack: rockyou.txt + rockyou.txt
  - Middle Combinator attack: rockyou.txt + ?n + rockyou.txt
  - Middle Combinator attack: rockyou.txt + ?s + rockyou.txt
  - End Combinator attack: rockyou.txt + rockyou.txt + ?n
  - End Combinator attack: rockyou.txt + rockyou.txt + ?s
  - Hybrid middle/end attack: rockyou.txt + ?n + rockyou.txt + ?n
  - Hybrid middle/end attack: rockyou.txt + ?s + rockyou.txt + ?s

On a hashcat with attack mode 12, all four passes run as one `-a 12` invocation over a temporary `.thorough.hcmask` file beside the hash file: `?w?q`, then `?w<separator>?q`, `?w?q<separator>` and `?w<separator>?q<separator>` for every separator, in that order. Coverage is recorded per line, and the Middle Combinator's lines are the same keys, so separators Middle already ran over the same base list are skipped here. Older builds keep the `-a 1 -j/-k` loops.


#### Bandrel Methodology

Prompts for comma-separated names and creates a pseudo hybrid attack by capitalizing the first letter and adding up to six additional characters at the end. Each word is limited to a total of five minutes.

  - Built-in common words (seasons, months) included as a customizable `config.json` entry (`bandrel_common_basedwords`)
  - The default five-minute time limit is customizable via `bandrelmaxruntime` in `config.json`

#### Loopback Attack
https://hashcat.net/wiki/doku.php?id=loopback_attack

Uses hashcat's loopback mode to feed cracked passwords from the current session back into the attack pipeline with rules applied. This generates new password candidates based on variations of already-cracked passwords, which is particularly effective for finding related passwords that follow similar patterns.

* Prompts for rule selection to apply to the loopback candidates
* Uses an empty wordlist with the --loopback flag to process previously cracked passwords
* Automatically downloads Hashmob rules if no rules are available locally

#### LLM Attack
Uses a local LLM — Ollama by default, or a vLLM, LM Studio or OpenAI-compatible server via `LLM_BACKEND` — to generate password candidates for a capture-the-flag scenario. Prompts for the fake company name, industry, location, and parent company / acquisition history, then sends these details to the configured LLM model to produce likely password candidates using industry terms and company name permutations. The generated candidates are fed into a hashcat wordlist+rules attack.

* Requires a running server at `OLLAMA_HOST` (default: `http://localhost:11434`, Ollama's port; override in `.env` or the environment) already serving the model — hate_crack does not auto-pull
* Candidate generation uses structured (JSON) output via Atomic Agents, so pick a model with good schema adherence (default: `qwen3:4b-instruct`)
* Configurable backend, model, context window, request timeout, and sample size via `.env` (see [LLM Configuration](#llm-configuration))
* Prompts for target company name, industry, location, and parent company / acquisition history. The industry, location, and parent company prompts are pre-filled with the local model's guesses about the named organization (editable, and clearly labelled as guesses rather than verified OSINT); disable with `ollamaAutoResearch: false`
* Alternatively derives basewords from a sample **wordlist**, or from the **cracked passwords** of the current session (`<hashfile>.out`) so the model mirrors the target organization's own password conventions and produces new candidates in that style (only offered once something has been cracked)
* A live spinner with an elapsed-seconds counter runs during generation, and requests are bounded by `ollamaTimeout` so a model stuck loading into VRAM reports a timeout instead of hanging

**Pattern rules mode** (option 4 in the LLM submenu) takes the same shape as the [Spoonman Attack](#spoonman-attack) — a baseword list run through a rule file, both derived from one corpus — but infers each side with the model instead of extracting it. Spoonman is exact and therefore bounded: its basewords all appear in the corpus and its rules only reproduce transformations the corpus already shows. This asks the model to generalize on both axes, so it can name the *word families* behind a sample (the company and its products, site names, local sports teams, seasons, mascots) and write decorations the corpus does not contain.

* Pattern source is either the current session's cracked passwords (offered first, and only once something has been cracked, since those reveal the target's real conventions) or a sample wordlist
* **You are not asked to pick a rule file.** The model writes one, from the same corpus statistics — a stock rule file encodes the internet's habits, and the point of spending a model round trip is to encode *this* organization's
* Basewords are normalized to lowercase letters only, discarding anything under 3 characters, so the generated rules supply case, digits, and punctuation exactly once
* Generated rules are validated before hashcat sees them, and anything using an op hashcat does not have, a position argument outside `0-9A-Z`, more than 31 functions, or a stray comment or non-ASCII character is discarded. hashcat drops an invalid rule *silently* when valid rules share the file, so an unscreened line would become missing coverage rather than an error. The op table was established by testing hashcat itself, not from its rule documentation, which lists ops hashcat will not actually run
* On a hashcat newer than 8.0.0 that runs them, the model is also offered `AN"STR"` (insert a whole string, e.g. `Az"2025"` to append 2025) and `NnXY` (replace only occurrence *n* of a character), and rules using them are kept. hate_crack checks once per session by running one known-answer rule per function through `hashcat --stdout` against a literal word; on any other hashcat the prompt and the validation are unchanged, because an older build drops these rules silently. Each character of an `A` string still counts as one of the 31 functions
* Local-model yield varies a lot run to run, so a thin answer is asked again once and the two rounds are merged — a handful of rules would waste the pass they are spent on
* If no rule survives validation the basewords still run, unmutated, rather than throwing away the expensive half of the run
* Output lands in `<hashfile>.llm_patterns/` as `basewords.txt` and `rules.rule` — per-run scratch, laid out like `.spoonman/` and removed on exit

#### OMEN Attack
Uses the Ordered Markov ENumerator (OMEN) to train a statistical password model from a wordlist and generate password candidates. This attack learns patterns from known passwords and generates new candidates based on those patterns.

* Requires OMEN binaries (createNG and enumNG) to be built from the omen submodule
* Interactive menu: use existing model, train new model, or cancel
* Training wordlist picker shows available wordlists from configured directory or accepts a custom path
* Validates all 5 required model files (createConfig, CP/IP/EP/LN.level) before running
* Captures and reports enumNG errors instead of failing silently
* Generates up to a specified number of password candidates (configurable via `omenMaxCandidates`)
* Pipes generated candidates directly into hashcat for cracking
* Model files and metadata are stored in `~/.hate_crack/omen/` for persistence across sessions

#### Combinator Attacks Submenu
Opens an interactive submenu with six combinator attack variants (formerly at menu keys 10-12). Consolidates related attacks for cleaner menu organization:
- Combinator Attack - combines two wordlists
- YOLO Combinator Attack - combines all permutations of multiple wordlists
- Middle Combinator Attack - combines wordlists with an extra word in the middle
- Thorough Combinator Attack - comprehensive combination of wordlists with rules
- Combinator3 Attack - combines exactly 3 wordlists using `combinator3.bin`, generating all `word1+word2+word3` combinations piped to hashcat
- CombinatorX Attack - combines 2-8 wordlists using `combinatorX.bin` with optional `--sepFill` separator character between word segments

#### Ad-hoc Mask Attack
Runs hashcat mask attack (mode 3) with a user-specified custom mask string. Allows fine-grained control over character-set brute forcing.

* Opens with a choice between typing a mask and selecting a mask file
* Prompts for a hashcat mask (e.g., `?u?l?l?l?d?d` for uppercase + lowercase + lowercase + lowercase + digit + digit)
* Supports custom character sets for specialized character combinations: `-1` through `-4` on any hashcat, plus `-5` through `-8` on hashcat 7 and newer. A mask using `?5`–`?8` against an older hashcat is flagged before the run rather than failing inside it; if the version cannot be read, the mask is passed through and hashcat decides
* Only prompts for the custom slots the mask actually references — `?1?3?d` asks about `-1` and `-3` and nothing else, and a mask with no custom tokens is never asked at all. Detection is token-aware, so the escaped `??1` is a literal `?1` and prompts for nothing. A slot left blank is still skipped, with a warning that hashcat will reject a mask whose charset is undefined
* Mask files (`.hcmask`) can be selected with tab completion, defaulting to the bundled `masks/` directory; hashcat runs every mask in the file in order. Because a mask file defines its own charsets inline, the `-1` through `-4` prompts are skipped when one is chosen
* Optionally runs the mask incrementally (`--increment`), trying shorter lengths before the full mask. Answering yes prompts for an increment minimum and maximum; either can be left blank, and leaving both blank increments over the mask's full keyspace with hashcat choosing the bounds. Offered for typed masks and mask files alike
* Useful for targeted brute forcing when you know password structure patterns

#### Markov Brute Force Attack
Generates password candidates using Markov chain statistical models. Similar to OMEN but simpler and faster.

* Checks for existing `.hcstat2` Markov table from previous sessions (with option to reuse, regenerate, or cancel)
* Generates table from training source if needed:
  - Can use cracked passwords from current session (`.out` file) as training data
  - Or select any wordlist from configured directory or custom path
* Interactive menu: choose minimum and maximum password length
* A maximum length of 10 or more asks for confirmation first, as Brute Force does
* Uses `--increment` flag to test lengths in sequence
* Markov table persists with hash file (filename.out.hcstat2) for fast subsequent runs
* Faster than OMEN for general-purpose brute forcing

#### N-gram Attack
Generates n-gram candidates from a corpus file using `ngramX.bin` from hashcat-utils and pipes them into hashcat.

* Prompts for a corpus file with tab completion, defaulting to the configured wordlist directory
* Prompts for an n-gram group size (default 3)
* Gzip-compressed corpus files are auto-detected and decompressed on the fly
* Useful when you have target-relevant prose (scraped site copy, leaked documents, internal wiki exports) rather than a password list

#### Permutation Attack
Generates all character permutations of each word in a targeted wordlist and pipes them to hashcat via `permute.bin` from hashcat-utils.

* Prompts for a single wordlist file (not a directory)
* Effective against short targeted wordlists where the character set is known but the order is not (company abbreviations, name fragments, known tokens)
* WARNING: Scales as N! per word - an 8-character word produces 40,320 permutations. Only practical for words up to ~8 characters.
* Uses `permute.bin < wordlist | hashcat` pipeline pattern

#### Random Rules Attack
Generates a set of random hashcat mutation rules using `generate-rules.bin`, writes them to a temporary file, then runs hashcat against a chosen wordlist with those rules.

* Prompts for rule count (default 65536)
* Prompts for wordlist path with tab-completion and numbered selection
* Temporary rules file is cleaned up after the run regardless of outcome
* Useful when known rule sets are exhausted - explores random rule-space for additional cracks

#### Combipow Passphrase Attack
Generates all unique non-empty subset combinations from a short wordlist using `combipow.bin` and pipes them into hashcat. Designed for passphrase cracking when you know the pool of words a password was built from.

* Prompts for a wordlist file (max 63 lines - combipow generates up to 2^n-1 combinations)
* Optional space separator (`-s` flag) to insert spaces between words in each combination
* Warns if the wordlist exceeds 20 lines (output volume may be large)
* Aborts with a clear message if the wordlist exceeds 63 lines (hard limit)
* Candidates are piped directly to hashcat stdin

#### PCFG Attack
Generates candidates from a Probabilistic Context-Free Grammar. A PCFG models password *structure* (baseword + digits + symbol, capitalization habits, keyboard walks) with learned probabilities, so candidates come out roughly in descending likelihood order.

When the hashcat build supports attack mode 4 (checked by probing `hashcat --help`), hate_crack runs hashcat's built-in PCFG engine: candidates are generated on the GPU with no pipe, and hashcat's own restore and skip work. Native runs pass no `-O`, are not filtered by attack coverage, and use the hashcat session label `PCFG_native`. The ruleset comes from `pcfgNativeRuleset` (default `default-passwords`). Set `pcfgEngine` to `legacy` to force the pipe, or `native` to require the built-in engine.

Fallback (pipe) path, used when the build has no `-a 4` or `pcfgEngine` is `legacy`: uses [pcfg_cracker](https://github.com/lakiw/pcfg_cracker), piping `pcfg_guesser.py` output directly into hashcat's stdin mode.

* Requires the `pcfg_cracker` submodule, but only for this pipe fallback and for PRINCE-LING (option 21). The native engine needs no submodule. Presence is checked at startup and reported non-fatally; run `make` to fetch it.
* Uses the trained grammar named by `pcfgRuleset` in `config.json` (default `Default`), read from `pcfg_cracker/Rules/<name>/`
* Candidate count is capped by `pcfgMaxCandidates` (default 50,000,000)
* hate_crack does not wrap grammar training. To build a grammar from a target-specific password set, run pcfg_cracker's own `trainer.py` and point `pcfgRuleset` at the resulting ruleset name

On the native engine, option 20 also asks for optional shape constraints (blank skips each): a `mask` in hashcat mask syntax, else `contains` (comma-separated substrings that must all appear), then a minimum and a maximum length. A mask and `contains` are alternatives, since hashcat refuses both together, and a mask drops the OMEN escape. A mask fixes the length, so the length prompts are skipped after one. `contains` needs a hashcat build whose PCFG feed has that setting (added after hashcat v7.1.2-907; the v8.0.0 source tree has it); an older build prints `contains: no such setting` and the attack does not run. hate_crack does not currently propagate hashcat's exit status, so a scripted `hate_crack pcfg --contains ...` can still exit 0. After the constraints, if any `keyboard-walks-<layout>` rulesets are installed, an optional picker merges the chosen one with the default ruleset at weights 9:1. See hashcat's own `docs/hashcat-pcfg.md` for what these settings do.

Non-interactively, `hate_crack pcfg <hashfile> <hashtype> [--ruleset NAME_OR_PATH ...] [--costmax N] [--mask M] [--contains S ...] [--pwmin N] [--pwmax N] [--weights A:B[:C...]]` accepts `--ruleset` (repeatable, rulesets are merged), `--costmax`, the shape flags `--mask`, `--contains` (repeatable), `--pwmin` and `--pwmax`, and `--weights` (one value per ruleset). All of them work only on the native engine; the command exits 1 with a message on the pipe or when hashcat refuses the settings.

#### PCFG Hints Attack
Menu option 26. Runs hashcat's bundled `hints` ruleset, which models structure only: every candidate contains at least one of the words you supply, and each hint word appears at most once per candidate unless `hintrepeat` is set. It needs the native `-a 4` engine and refuses with an error on the pipe.

* Prompts for hint words, a file path, or the keyword `pipal`. An existing file path is read as a hint file, one word per line; `pipal` runs Pipal over the passwords cracked so far and uses its top basewords (`PIPAL_COUNT`, default 10; needs `PIPAL_PATH` set and at least one crack); anything else is a comma-separated list (for example `alpha,beta`)
* Scripted runs use `--from-pipal` for the same thing; it combines with `--hintwords` and `--hintfile`
* Every Pipal-derived list is also saved to `<hashfile>.hints`, one word per line, so you can edit it and reuse it with `--hintfile`
* Extensive Pure_Hate runs this attack automatically (Pipal basewords as hints, just before the Good Measure step) when hashcat has the native `-a 4` engine and `PIPAL_PATH` is set; otherwise it skips the step silently
* Then asks for the same optional shape constraints as the PCFG attack (mask or contains, then minimum and maximum length; a mask fixes the length, so the length prompts are skipped after one; `contains` has the same hashcat build requirement described under the PCFG Attack)
* `hintrank` and `hintrepeat` are not asked by the menu; they are scripted-flag-only (`--hintrank zipf|linear|flat`, default `zipf`, and `--hintrepeat`)
* See hashcat's `docs/hashcat-pcfg.md` for the ruleset's behaviour

Non-interactively: `hate_crack pcfghints <hashfile> <hashtype> (--hintwords a,b | --hintfile FILE) [--hintrank zipf|linear|flat] [--hintrepeat] [--mask M] [--contains S ...] [--pwmin N] [--pwmax N] [--costmax N]`. Native engine only; exits 1 otherwise or when hashcat refuses the run.

#### Token Mask Attack
Menu option 27. Runs hashcat's token mask attack (`-a 13`), where a custom charset slot holds multi-byte tokens instead of single bytes, so `?1?1?1` over a tokenset of accented or non-Latin characters builds candidates a byte-wise mask cannot express. Tokensets are the `.tokenset` files that ship with hashcat.

* Needs a hashcat build with attack mode 13 (master after 2026-11-26); the menu and the `tokenmask` subcommand refuse, with a message, when `hashcat --help` does not list it
* Prompts for one mask. A mask file is not accepted, only a literal mask
* For each `?N` slot in the mask, shows a numbered list of the tokensets found and accepts a number, a file path, or an inline charset
* Tokensets are searched for, in order, in `<hcatPath>/tokensets`, `tokensets` beside the resolved hashcat binary, `share/hashcat/tokensets` and `share/doc/hashcat/tokensets` under that binary's install prefix (where `make install` puts them), `$XDG_DATA_HOME/hashcat/tokensets` (default `~/.local/share/hashcat/tokensets`), then `share/hashcat/tokensets` and `share/doc/hashcat/tokensets` under `/usr/local` and `/usr`. A tokenset may be given with or without the `.tokenset` suffix
* When a slot holds an accent-only Latin set, the menu offers (default yes) to add `a-z` and `A-Z` by moving the tokenset file to a free slot `J` and setting the original slot's charset to `?l?u?J`; the mask itself is unchanged, and plain letters mix with the accented ones
* The increment prompt counts token positions, not bytes, because each position is one token
* No attack-coverage tracking, and hate_crack never adds `-O` to this attack. An `-O` in `hcatTuning` is passed through, though: depending on the hash mode hashcat then either refuses the run ("The device engine has no optimized kernel for this hash-mode. Run this without -O.") or lowers the maximum candidate length and skips longer token candidates without an error. Leave `-O` out of `hcatTuning` for this attack

Non-interactively: `hate_crack tokenmask <hashfile> <hashtype> --mask M [-1 .. -8 TOKENSET] [--ascii N ...] [--increment] [--increment-min N] [--increment-max N]`. `-1` through `-8` take a tokenset name, a file, or an inline charset. `--ascii N` (repeatable) adds `a-z` and `A-Z` to slot `N`, which must hold a tokenset file. Either increment bound implies `--increment`. Exits 1 on bad input or a hashcat without mode 13.

#### Association Attack
Menu option 28. Runs hashcat's account-aware association attack (`-a 9` with no wordlist). hashcat splits each hash's account name into words (`j.smith` gives `smith`, `jsmith` and `j.smith`) and tries candidates built from them against that one hash only, so a list of 20,000 accounts is 20,000 small attacks rather than one large one.

* Needs a hashcat built from master after 2026-09-12 (the `phases` setting); the menu and the `association` subcommand refuse, with a message, when `hashcat --help` lacks the hash-file-only `-a 9` usage line
* Salted modes only, because hashcat pairs a candidate with one hash through its salt. NetNTLMv1/v2 (5500, 5600) and the Kerberos modes (7500, 13100, 18200, 19600, 19700, 19800, 19900, 32100, 32200, 35300, 35400, 38500, 38600, 39000-39400) carry the username inside the hash, where hashcat does not look, so hate_crack writes `<hash file>.assoc` with `user:` in front of each line, attacks it, and deletes it. Lines with no username (an empty NetNTLMv1 user, the user-less Kerberos forms) are left out and counted. WPA (22000) supplies its own hints (network name and MACs) and runs on the hash file as is. NTLM (1000) and other unsalted modes are refused
* Phases: `words` (the account's words as they stand), `rules` (the words through `rules/rockyou-30000.rule`, first 1000 rules, or a rule file and count you choose), and `pcfg` (a grammar around the words; it never ends, so stop it with ctrl-C). The default is `words,rules`
* hashcat turns the potfile off for `-a 9`, so cracks go only to `<hash file>.out`, and the hashcat brain is never added to this attack (hashcat refuses it)
* No attack-coverage tracking: the candidates come from the hash file, not from a wordlist or mask

Non-interactively: `hate_crack association <hashfile> <hashtype> [--phases words,rules,pcfg] [--rule FILE] [--rule-max N]`. `--rule` takes a name in the rules directory or a path, and with `--rule-max` needs the rules phase. Exits 1 on an unsupported mode, a hashcat without the account-aware form, or bad input.

#### Table Attack
Menu option 29. Runs hashcat's table attack (`-a 5`) over one wordlist: each character or token of each word is replaced from one or more tables, choosing independently at every position, so `example` reaches `3x@mpl3` and not only the all-or-nothing substitutions a rule makes. Several tables merge into one set (leetspeak plus case in one run).

* Needs a hashcat build with attack mode 5 (master after 2026-09-10); the menu and the `table` subcommand refuse, with a message, when `hashcat --help` does not list it
* Lists the tables found, including `layouts/<lang>` and `layouts/<lang>-reverse`, and accepts numbers, names or a path to your own table. Tables are searched for in the same places as token mask tokensets, under `tables/` instead of `tokensets/`: `<hcatPath>/tables`, beside the hashcat binary, `share/hashcat/tables` and `share/doc/hashcat/tables` under its install prefix, `$XDG_DATA_HOME/hashcat/tables`, then `/usr/local` and `/usr`
* A layout table converts a whole word typed on the wrong keyboard layout, so the menu offers `identity=0` (default yes) when one is picked; without it a word of n mapped letters gives 2^n mixtures
* `cap=N` keeps the first N replacements of each source, which matters most on slow hashes; `single=1` makes each candidate carry one substitution. `template=1` and `maxperm=N` are on the command line only. See hashcat's `docs/hashcat-table.md`
* Coverage: a run is recorded against the wordlist under the tables' contents and the settings, so the same wordlist, tables and settings are skipped next time, while another cap, another table, or an edited table is new ground
* hate_crack never adds `-O` to this attack

Non-interactively: `hate_crack table <hashfile> <hashtype> --wordlist W --table T [--table T ...] [--cap N] [--single] [--no-identity] [--template] [--maxperm N]`. Exits 1 on an unknown table, `--single` with `--no-identity`, or a hashcat without mode 5.

#### PRINCE-LING Attack
Uses pcfg_cracker's `prince_ling.py` to derive an optimized PRINCE base wordlist from a trained grammar, then hands it to the existing PRINCE attack. PRINCE-LING picks base words the grammar says are actually productive, so the PRINCE combination space is far less wasteful than pointing PRINCE at a generic wordlist.

* Requires the `pcfg_cracker` submodule and a trained ruleset directory, same as the PCFG attack
* The generated wordlist is cached at `<hcatOptimizedWordlists>/pcfg_prince_ling_<ruleset>_<pcfgPrinceLingMaxCandidates>.txt` and reused across sessions
* Regenerates only when the ruleset directory is newer than the cached wordlist, so retraining a grammar invalidates the cache automatically
* Generation is written to a temporary file and atomically moved into place; a failed or interrupted run cleans up its partial file and leaves any existing cache intact
* Base wordlist size is capped by `pcfgPrinceLingMaxCandidates` (default 10,000,000)

#### Spoonman Attack
Derives a baseword list and a hashcat rule file from a corpus of known plaintext passwords — a previous engagement's cracked output, a leak dump, or any password list — such that the baseword x rule cross product reconstructs the corpus exactly (see the memory bound below for the one case where it does not). Contributed as issue #169 by @Spoonman1091.

Each password is split into its letters-only lowercased core (the baseword) plus a rule that rebuilds the original from it, using `l`/`u`/`c` for casing, `T{p}` toggles, `${x}`/`^{x}` for trailing and leading characters, and `i{p}{x}` for interior ones.

* When the current session already has cracked plaintexts (`<hash file>.out` exists and is non-empty), a picker offers those as the corpus ahead of a free-form path — the target's own recovered passwords derive rules describing that target's actual conventions, which is exactly what you want to fire back at the remaining uncracked hashes. Deriving from `.out` and then cracking the same hash file appends new plaintexts to that same file, growing the corpus for the next run; that is the intended feedback loop, not corruption. Sessions with no cracked output yet see no picker at all — just today's path prompt
* Prompts for the corpus, then for how much of the rule file to run: top 50% coverage (listed first and recommended), top 75%, top 95%, top 99%, or the full set
* Rules are sorted by how many passwords each one rebuilds, so a truncated file keeps the most productive rules. Coverage is extremely long-tailed: on a 98.2M-password sample, 50% coverage needed 4,120 rules while 95% needed 16,119,661 and 100% needed 21,029,696 — the last few percent typically costs orders of magnitude more rules than the first half, which is why the smallest tier is listed first and is usually the right choice
* Output is written beside the hash file in `<hash file>.spoonman/`, alongside the other ephemeral wordlists: `basewords.txt`, `rules.full.rule`, the capped rule files, and `coverage.txt` with per-milestone rule counts. Derivation is skipped on later runs of the same hash file unless the corpus has been modified since, and the directory is removed on exit by the temp-file cleanup
* Derivation is bounded in memory. Both counters would otherwise grow for the whole read with nothing written until the end, so a corpus large enough to exhaust RAM lost the entire pass to an OOM kill and produced no output; a measured run against a 31 GB corpus reached 14.1 GB resident at 11% of the file and was still accelerating. Each counter is now capped at 20 million distinct keys (about 1.6 GB apiece), and the lowest-frequency keys are discarded once it is exceeded. If that happens, the run says so on the console and in `coverage.txt`, the output reconstructs the retained keys rather than 100% of the corpus, and the coverage percentages are relative to those. Corpora below the cap are unaffected
* Spoonman never writes `AN"STR"` or `NnXY`, so its rule files run on any hashcat 7.x or later
* Passwords that cannot be expressed as a rule are written verbatim as their own baseword with a `:` no-op, so coverage stays complete. This covers two hashcat limits: rule positions cannot address past index 35, and hashcat rejects any rule with more than 31 functions — silently, when valid rules share the file
* A password carrying a literal CR or LF (which arrives hex-wrapped, as `$HEX[...0a]`) cannot go in a baseword at all, because a wordlist line has no escape syntax for one. The break is lifted out into an insert op instead, spelled `\x0a`/`\x0d` in the rule, which hashcat decodes to the byte. When the break sits past addressable index 35 the rule reverses the word first, inserts from the other end, and reverses back. One frame has to hold every break in the password, so what is still skipped is a password with one break outside the first 36 characters *and* another outside the last 36, or one needing more inserts than the 31-function cap leaves room for. Those are counted as `unwritable basewords` in `coverage.txt` and reported, never dropped silently
* The derivation self-checks every password by reconstructing it in-process, and reports any failures rather than reporting success
* Corpus lines may carry a hash in front of the password, as cracked output does. A leading field is dropped only when it has the shape of a hash (a hex digest at a known length, or a crypt-style `$id$` string), so `hash:salt:plain` is handled while a plaintext or wordlist entry containing a colon survives intact. `$HEX[...]` plaintexts are decoded. If most lines look like an uncracked dump rather than cracked output, `coverage.txt` records the count and the attack warns — the derived basewords and rules would otherwise be meaningless without any error being raised

#### Rosetta Attack
Mines hashcat `--debug-mode 5` logs for the basewords and rules that already cracked something, then runs their full cross product. Powered by [HashcatRosetta](https://github.com/bandrel/HashcatRosetta), the same library behind [Analyze Hashcat Rules](#analyze-hashcat-rules-rule-file-tools-option-5).

No setup is needed to feed it: `_add_debug_mode_for_rules` appends `--debug-mode 5 --debug-file` to every rule-based hashcat invocation hate_crack makes, so the logs accumulate in `hcatDebugLogPath` (`~/.hate_crack/hashcat_debug` by default, one file per session) as a side effect of normal use. A mode 5 log records only candidates that cracked a hash, in the form `baseword:rule:candidate:wordlist`, which is what makes both halves known-productive against this target population; the trailing wordlist field also shows which list is earning its keep on a multi-wordlist run. HashcatRosetta parses mode 4 and mode 5 alike, so logs written before the switch are still read.

The value is in the cross product rather than the recorded pairs. A pair present in a log has already cracked its hash and will not crack another, but a rule that worked on one baseword has usually never been tried against the others — so N basewords and M rules yield close to N x M untried candidates.

The menu first asks how to rank rules — choices 1-3 below, plus a fourth, unrelated mode:

* Rules can be ranked by application frequency, by how many distinct basewords each one worked on, or by how many unique candidates each one generated. Frequency is the default; baseword spread is the better choice when the goal is a rule set that generalizes past the specific words it was learned from
* Only after one of those three is picked does hate_crack list the logs found in `hcatDebugLogPath` newest-first with their sizes; pick one, pick all of them (up to 20), or type a path to a log from elsewhere
* Prompts for how many top rules to keep and how many top basewords. Both default to all — a blank answer keeps every winning rule the logs contain, and zero means the same thing. Enter a number to cap either. The keyspace is the product of the two and is printed before hashcat starts
* Output is written beside the hash file in `<hash file>.rosetta/` as `basewords.txt` and `rules.rule`, alongside the other ephemeral wordlists, and the directory is removed on exit by the temp-file cleanup
* Reading stops at 1,000,000 debug lines, since the analyzer needs the whole batch in memory at once. Truncation is reported on the console rather than assumed harmless — logs from a long run routinely exceed this, in which case the newest log is the one worth selecting
* **LLM Mask Attack** (4) - a different mode entirely, and the only one that needs no debug logs. Prompts for a natural-language description of the passwords you expect (length, character patterns, symbols, etc.), sends it to the locally configured Ollama model, writes the returned masks to `<hash file>.hcmask`, and runs a `-a 3` hashcat mask attack against them. On a hashcat that applies rules in mask attacks, it also asks for one optional rule file to apply to every candidate. These runs write no rule-debug log.

#### Corporate Masks Brute Force
Statistical masks (8-14 characters) derived from analysis of 3.2M NTLM hashes cracked on real engagements. Powered by [Corporate_Masks](https://github.com/golem445/Corporate_Masks), these masks encode realistic password patterns from successful penetration tests.

* Prompts for minimum and maximum mask length (default 8-10)
* Longer lengths cost exponentially more keyspace—start with 8-10 for speed, or 8-12 for thoroughness
* Each mask file is run as a separate hashcat invocation in ascending length order
* Gracefully handles missing mask files (skips them) and absent submodule (prints warning and returns)
* Supports optimized kernels (`-O` flag) for faster cracking
* Ctrl-C during one length aborts remaining lengths
* On a hashcat that applies rules in mask attacks (master after 2026-09-20), asks for one optional rule file (`--rule FILE` non-interactively), applied to every candidate of every mask. Coverage is still per mask line, keyed by the rule file's content as well (a rule file with no rule lines, or one that cannot be read, still runs but records no coverage), and these runs write no debug log

#### Wordlist Tools (option 80)
A submenu of wordlist preprocessing utilities using hashcat-utils binaries. All tools read from and write to files on disk. All file and directory path prompts support tab completion.

| Key | Tool | Description |
|-----|------|-------------|
| 1 | Filter by Length | Keep only words between a min and max length (`len.bin`) |
| 2 | Require Char Classes | Keep words that include all char classes in mask (`req-include.bin`). Mask: 1=lower, 2=upper, 4=digit, 8=symbol (additive) |
| 3 | Exclude Char Classes | Remove words containing any char class in mask (`req-exclude.bin`). Same mask encoding |
| 4 | Extract Substring | Cut bytes from each word at a given offset and optional length (`cutb.bin`) |
| 5 | Split by Length | Create per-length files in an output directory (`splitlen.bin`) |
| 6 | Subtract Wordlist | Remove lines from a wordlist that appear in one or more remove files. Mode 1 uses `rli2.bin` (single file); mode 2 uses `rli.bin` (multiple files) |
| 7 | Shard Wordlist | Split a wordlist into N equal, interleaved parts in one run, written as `base.001`…`base.00N` for distributed cracking (`gate.bin`) |
| 8 | Optimize Wordlists | Dedupe and split the selected wordlists into per-length files under an output directory |
| 9 | Download from Hashmob.net | Browse and download wordlists from Hashmob.net into the configured wordlist directory |
| 10 | Download from Weakpass | Browse and download Weakpass wordlist torrents, with automatic extraction |
| 11 | Hashmob Downloads | Access a submenu for downloading Hashmob archives (yearly full-found corpora) and combined-left lists (per-mode uncracked hashes) |

All binaries are in `hate_crack/hashcat-utils/bin/`.

#### Rule File Tools (option 81)
Preprocesses hashcat rule files using `cleanup-rules.bin` and `rules_optimize.bin` from hashcat-utils, and downloads rule files from Hashmob.net.

* **Clean** (1) - removes invalid syntax and duplicate rules using `cleanup-rules.bin`. Useful after combining rule files or downloading rules from external sources.
* **Optimize** (2) - consolidates redundant operations using `rules_optimize.bin`. Reduces rule file size and improves cracking speed.
* **Clean and optimize** (3) - runs both operations in sequence via a temporary file, then writes the final result.
* **Download rules from Hashmob.net** (4) - fetches rule files into the configured `rulesDirectory`.
* **Analyze Hashcat rules** (5) - opcode frequency analysis of a rule file, powered by HashcatRosetta.

The three preprocessing operations read from an input file and write to a separate output file (original is never modified).

#### Download Rules from Hashmob.net (Rule File Tools option 4)
Downloads the latest rule files from Hashmob.net's rule repository. These rules are curated and optimized for password cracking and can be used with the Quick Crack and Loopback Attack modes.

* Downloads rule sets in parallel using a thread pool (up to 4 concurrent downloads)
* Skips rules already downloaded locally
* Reports download summary with success/failure counts
* Stores rules in the configured rules directory

#### Analyze Hashcat Rules (Rule File Tools option 5)
Powered by HashcatRosetta (https://github.com/bandrel/HashcatRosetta), this feature analyzes hashcat rule files to provide detailed insights into rule composition and complexity.

* Prompts for a rule file path
* Displays frequency analysis of rule opcodes (operations)
* Helps understand what transformations a rule set performs
* Useful for rule debugging and optimization

#### Mask Tools (option 83)
Downloads mask files from Hashmob.net. This is a minimal submenu today — masks
have no local file-tooling counterpart to the rule/wordlist cleanup and
optimization utilities, only a download capability.

* **Download masks from Hashmob.net** (1) - fetches mask files into the hate_crack masks directory.

#### Download Masks from Hashmob.net (Mask Tools option 1)
Downloads mask files from Hashmob.net's mask repository into the hate_crack masks directory for use with mask-based attacks.

* Downloads mask sets in parallel using a thread pool (up to 4 concurrent downloads)
* Skips masks already downloaded locally
* Reports download summary with success/failure counts
* Stores masks in the configured masks directory used by the Ad-hoc Mask Attack
* Supports interactive listing, range selection, and browsing of available mask files

#### Download Wordlists from Hashmob.net (Wordlist Tools option 9)
Downloads wordlists from Hashmob.net's collection of cracked passwords and commonly used wordlists.

* Interactive menu for browsing available wordlists
* Progress tracking for large downloads
* Stores wordlists in configured wordlist directory

#### Weakpass Wordlist Menu (Wordlist Tools option 10)
Interactive menu for downloading and managing wordlists from Weakpass.com via BitTorrent, pulling the listing from Weakpass's public REST API.

* Browse available Weakpass wordlists, showing tier (S-F) and crack rate (%)
* Filter by tier using the `--rank` flag (7=S, 6=A, 5=B, 4=C, 3=D, 2=E, 1=F; -1 defaults to S/A/B)
* Download specific wordlists by selection
* Automatic extraction of compressed archives
* Progress tracking for torrent downloads

#### Hashmob Downloads (Wordlist Tools option 11)
Access a submenu for downloading large-scale password corpora and specialized wordlists from Hashmob.net.

**Archives** - Downloads yearly full-found password corpora (multi-GB archives containing all cracked passwords from a given year)
* Requires confirmation before downloading -- these archives are large (the listing may show "(unknown size)" since Hashmob's API doesn't currently report a file size per archive)
* Lists all available archives across every year as one globally-numbered list to browse and pick from by index, rather than a per-year picker
* Accepts `a` (or `all`) at the selection prompt to download every listed archive, one at a time. A single confirmation naming the archive count and the summed size covers the whole batch; an archive already on disk at its listed size is skipped, one whose size does not match is re-downloaded, and a failure is counted rather than aborting the rest
* Stores archives in the configured wordlist directory for extraction and use

**Combined Left Lists** - Downloads per-hashcat-mode combined lists of uncracked ("left") hashes from Hashmob.net
* Each list is a set of hashes, not plaintexts, still awaiting a crack for that hashcat mode
* Useful for spotting overlap between your own hash list and hashes the community hasn't cracked yet
* Supports mode selection from the listed hash counts per algorithm

**Submitting founds** - Sends hashes you cracked from a combined-left list back to Hashmob (submenu item 3, or the `hashmob submit-founds` subcommand)
* hate_crack runs `hashcat --show` against the list with your potfile and submits each cracked `hash:plaintext` pair. **The plaintexts are uploaded to a third party, Hashmob, and cannot be withdrawn**, so only submit hashes you are free to share
* A found is **verified** when hate_crack can recompute the hash from the plaintext (unsalted MD5, SHA-1, SHA-2, NTLM and the like). Founds in modes it cannot recompute are **unverified**; they are skipped unless you opt in (`a` at the menu prompt, `--include-unverified` on the command line). A pair that fails verification is reported as invalid and never sent
* Founds already submitted are remembered and skipped, so re-running is safe
* The menu asks for a yes with a default of No. The subcommand never prompts and refuses to send without `--yes`. On a first run use `--dry-run`, which prints the verified, unverified, invalid and already-submitted counts and sends nothing
* Needs `HASHMOB_API_KEY` in `.env`

```bash
hate_crack.py hashmob submit-founds --file combined_left_all_1000.txt --dry-run
hate_crack.py hashmob submit-founds --file combined_left_all_1000.txt --yes [--mode N] [--include-unverified]
```

The mode is read from a `combined_left_<tier>_<mode>.txt` file name; pass `--mode` for any other name. Exit codes: `0` success, a dry run, or nothing new to submit; `1` when `hashcat --show` fails or any batch is rejected or fails; `2` for a usage error (missing file, mode unknown, or neither `--yes` nor `--dry-run`).

-------------------------------------------------------------------
### Version History

The full, per-release changelog now lives in [CHANGELOG.md](CHANGELOG.md).
