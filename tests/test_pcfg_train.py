"""Tests for hate_crack.pcfg_train: training-set building and helpers."""

import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

from hate_crack import pcfg_native, pcfg_train

NT_A = "a" * 32
NT_B = "b" * 32
NT_C = "c" * 32


def _write(path, data: bytes):
    path.write_bytes(data)
    return str(path)


def test_paths_sit_beside_the_hash_file():
    paths = pcfg_train.TrainPaths.for_hashfile("/x/hashes.txt")
    assert paths.grammar == "/x/hashes.txt.pcfg"
    assert paths.training == "/x/hashes.txt.pcfg.train"
    assert paths.log == "/x/hashes.txt.pcfg.log"


def test_pwdump_weights_by_account(tmp_path):
    orig = _write(
        tmp_path / "dump.txt",
        (
            f"u1:1001:aad3:{NT_A}:::\n"
            f"u2:1002:aad3:{NT_A}:::\n"
            f"u3:1003:aad3:{NT_A.upper()}:::\n"
            f"u4:1004:aad3:{NT_B}:::\n"
        ).encode(),
    )
    out = _write(
        tmp_path / "dump.txt.nt.out", f"{NT_A}:alpha1\n{NT_B}:beta2\n".encode()
    )
    train = tmp_path / "t.train"
    stats = pcfg_train.build_training_set(out, orig, str(train), field=4)
    assert train.read_bytes() == b"3 alpha1\n1 beta2\n"
    assert stats == pcfg_train.TrainingSet(cracked=2, accounts=4, malformed=0)


def test_user_hash_uses_field_two(tmp_path):
    orig = _write(tmp_path / "u.txt", f"u1:{NT_A}\nu2:{NT_A}\n".encode())
    out = _write(tmp_path / "u.txt.nt.out", f"{NT_A}:alpha1\n".encode())
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, orig, str(train), field=2)
    assert train.read_bytes() == b"2 alpha1\n"


def test_plain_list_counts_duplicate_lines(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n{NT_A}\n{NT_B}\n".encode())
    out = _write(tmp_path / "h.txt.out", f"{NT_A}:alpha1\n{NT_B}:beta2\n".encode())
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"2 alpha1\n1 beta2\n"


def test_salted_hashes_weigh_one_each(tmp_path):
    hashes = _write(
        tmp_path / "h.txt", b"user1::DOM:1122:aa:bb\nuser2::DOM:3344:cc:dd\n"
    )
    out = _write(
        tmp_path / "h.txt.out",
        b"user1::DOM:1122:aa:bb:alpha1\nuser2::DOM:3344:cc:dd:alpha1\n",
    )
    train = tmp_path / "t.train"
    stats = pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"1 alpha1\n1 alpha1\n"
    assert stats.cracked == 2


def test_unmatched_key_still_weighs_one(tmp_path):
    hashes = _write(tmp_path / "h.txt", b"something-else\n")
    out = _write(tmp_path / "h.txt.out", f"{NT_C}:gamma3\n".encode())
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"1 gamma3\n"


def test_malformed_lines_are_skipped_and_counted(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n".encode())
    out = _write(
        tmp_path / "h.txt.out", f"no-colon-here\n{NT_B}:\n\n{NT_A}:alpha1\n".encode()
    )
    train = tmp_path / "t.train"
    stats = pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == b"1 alpha1\n"
    assert stats.malformed == 2


def test_plaintext_bytes_pass_through_unchanged(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n{NT_B}\n{NT_C}\n".encode())
    raw = b"caf\xc3\xa9" + b"9"
    out = _write(
        tmp_path / "h.txt.out",
        f"{NT_A}:$HEX[616c7068613a31]\n".encode()
        + NT_B.encode()
        + b":"
        + raw
        + b"\n"
        + f"{NT_C}:two words\n".encode(),
    )
    train = tmp_path / "t.train"
    pcfg_train.build_training_set(out, hashes, str(train))
    assert train.read_bytes() == (
        b"1 $HEX[616c7068613a31]\n" + b"1 " + raw + b"\n" + b"1 two words\n"
    )


def test_training_file_is_private(tmp_path):
    hashes = _write(tmp_path / "h.txt", f"{NT_A}\n".encode())
    out = _write(tmp_path / "h.txt.out", f"{NT_A}:alpha1\n".encode())
    train = tmp_path / "t.train"
    train.write_text("old")
    os.chmod(train, 0o644)
    pcfg_train.build_training_set(out, hashes, str(train))
    assert (os.stat(train).st_mode & 0o777) == 0o600


def test_count_cracked_counts_unique_wellformed_keys(tmp_path):
    out = _write(
        tmp_path / "h.out",
        f"{NT_A}:alpha1\n{NT_A}:alpha1\n{NT_B}:beta2\nbroken\n".encode(),
    )
    assert pcfg_train.count_cracked(out) == 2
    assert pcfg_train.count_cracked(str(tmp_path / "missing.out")) == 0


def test_is_stale(tmp_path):
    out = tmp_path / "h.out"
    out.write_text("x")
    grammar = tmp_path / "h.pcfg"
    assert pcfg_train.is_stale(str(out), str(grammar)) is True
    grammar.mkdir()
    old = time.time() - 100
    os.utime(out, (old, old))
    assert pcfg_train.is_stale(str(out), str(grammar)) is False
    os.utime(out, None)
    os.utime(grammar, (old, old))
    assert pcfg_train.is_stale(str(out), str(grammar)) is True


def test_resolve_setting_accepts_in_range():
    assert pcfg_train.resolve_setting("pcfgTrainWeight", 80, 70, 1, 99) == (80, None)
    assert pcfg_train.resolve_setting("pcfgTrainMinCracked", 0, 100, 0) == (0, None)


def test_resolve_setting_falls_back_with_a_warning():
    for bad in (0, 100, -1, "70", True):
        value, warning = pcfg_train.resolve_setting("pcfgTrainWeight", bad, 70, 1, 99)
        assert value == 70
        assert "pcfgTrainWeight" in warning and "1-99" in warning
    value, warning = pcfg_train.resolve_setting(
        "pcfgTrainExtensiveRuntime", -5, 3600, 0
    )
    assert value == 3600
    assert "0 or greater" in warning


def test_hash_counts_ignores_lines_not_in_the_cracked_set(tmp_path):
    path = _write(tmp_path / "h.txt", b"x\nx\ny\n")
    assert pcfg_train._hash_counts(path, None, {b"x"}) == Counter({b"x": 2})


FAKE_OK = """
import os, sys
rule = sys.argv[sys.argv.index("--rule") + 1]
os.makedirs(os.path.join(rule, "Grammar"))
with open(os.path.join(rule, "Grammar", "grammar.txt"), "w") as fh:
    fh.write("A5\\t1.0\\n")
print("trained")
"""

FAKE_READS_STDIN = "import sys\nsys.stdin.read()\n" + FAKE_OK

FAKE_SLEEPS = "import time\ntime.sleep(60)\n"

FAKE_NO_GRAMMAR = "print('Exiting...')\n"  # trainer.py exits 0 on failure

FAKE_FAILS = "import sys\nprint('boom')\nsys.exit(3)\n"


def _script(tmp_path, body, name="trainer.py"):
    path = tmp_path / name
    path.write_text(body)
    return str(path)


def _train_input(tmp_path):
    path = tmp_path / "h.txt.pcfg.train"
    path.write_bytes(b"2 alpha1\n1 beta2\n")
    return str(path)


def test_run_trainer_installs_grammar_and_builds_argv(tmp_path, monkeypatch):
    seen = {}
    real_popen = subprocess.Popen

    def spy(cmd, **kwargs):
        seen["cmd"], seen["kwargs"] = cmd, kwargs
        return real_popen(cmd, **kwargs)

    monkeypatch.setattr(pcfg_train.subprocess, "Popen", spy)
    grammar = tmp_path / "h.txt.pcfg"
    log = tmp_path / "h.txt.pcfg.log"
    pcfg_train.run_trainer(
        _script(tmp_path, FAKE_OK), _train_input(tmp_path), str(grammar), str(log)
    )
    assert (grammar / "Grammar" / "grammar.txt").is_file()
    assert (os.stat(grammar).st_mode & 0o777) == 0o700
    assert (os.stat(log).st_mode & 0o777) == 0o600
    cmd = seen["cmd"]
    assert cmd[:3] == [sys.executable, "-W", "ignore"]
    rule = cmd[cmd.index("--rule") + 1]
    assert os.path.isabs(rule) and rule.startswith(str(grammar) + ".tmp-")
    assert cmd[cmd.index("--encoding") + 1] == "utf-8"
    assert "--prefixcount" in cmd
    assert "--save_sensitive" not in cmd
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["umask"] == 0o077
    assert not list(tmp_path.glob("h.txt.pcfg.tmp-*"))


def test_run_trainer_does_not_hang_on_stdin(tmp_path):
    grammar = tmp_path / "h.txt.pcfg"
    pcfg_train.run_trainer(
        _script(tmp_path, FAKE_READS_STDIN),
        _train_input(tmp_path),
        str(grammar),
        str(tmp_path / "log"),
        timeout=20,
    )
    assert grammar.is_dir()


def test_run_trainer_replaces_an_existing_grammar(tmp_path):
    grammar = tmp_path / "h.txt.pcfg"
    (grammar / "Alpha").mkdir(parents=True)
    (grammar / "Alpha" / "old.txt").write_text("old")
    pcfg_train.run_trainer(
        _script(tmp_path, FAKE_OK),
        _train_input(tmp_path),
        str(grammar),
        str(tmp_path / "log"),
    )
    assert (grammar / "Grammar" / "grammar.txt").is_file()
    assert not (grammar / "Alpha" / "old.txt").exists()
    assert not list(tmp_path.glob("h.txt.pcfg.old-*"))


def test_run_trainer_removes_stray_dirs(tmp_path):
    grammar = tmp_path / "h.txt.pcfg"
    (tmp_path / "h.txt.pcfg.tmp-99999").mkdir()
    (tmp_path / "h.txt.pcfg.old-99999").mkdir()
    pcfg_train.run_trainer(
        _script(tmp_path, FAKE_OK),
        _train_input(tmp_path),
        str(grammar),
        str(tmp_path / "log"),
    )
    assert not list(tmp_path.glob("h.txt.pcfg.tmp-*"))
    assert not list(tmp_path.glob("h.txt.pcfg.old-*"))


@pytest.mark.parametrize("body", [FAKE_FAILS, FAKE_NO_GRAMMAR])
def test_failed_training_keeps_the_existing_grammar(tmp_path, body):
    grammar = tmp_path / "h.txt.pcfg"
    grammar.mkdir()
    (grammar / "keep.txt").write_text("keep")
    with pytest.raises(pcfg_train.TrainerError) as err:
        pcfg_train.run_trainer(
            _script(tmp_path, body),
            _train_input(tmp_path),
            str(grammar),
            str(tmp_path / "log"),
        )
    assert (grammar / "keep.txt").read_text() == "keep"
    assert not list(tmp_path.glob("h.txt.pcfg.tmp-*"))
    assert ("boom" in str(err.value)) or ("Exiting" in str(err.value))


def test_unwritable_log_path_is_a_trainer_error(tmp_path):
    with pytest.raises(pcfg_train.TrainerError, match="trainer log"):
        pcfg_train.run_trainer(
            _script(tmp_path, FAKE_OK),
            _train_input(tmp_path),
            str(tmp_path / "h.txt.pcfg"),
            str(tmp_path / "missing" / "log"),
        )


def test_popen_oserror_is_a_trainer_error(tmp_path, monkeypatch):
    def boom(cmd, **kwargs):
        raise OSError("no exec")

    monkeypatch.setattr(pcfg_train.subprocess, "Popen", boom)
    with pytest.raises(pcfg_train.TrainerError, match="no exec"):
        pcfg_train.run_trainer(
            _script(tmp_path, FAKE_OK),
            _train_input(tmp_path),
            str(tmp_path / "h.txt.pcfg"),
            str(tmp_path / "log"),
        )
    assert not list(tmp_path.glob("h.txt.pcfg.tmp-*"))


def test_failed_install_restores_the_existing_grammar(tmp_path, monkeypatch):
    grammar = tmp_path / "h.txt.pcfg"
    grammar.mkdir()
    (grammar / "marker.txt").write_text("keep")
    real_rename = os.rename

    def flaky(src, dst):
        if str(dst) == str(grammar) and ".tmp-" in str(src):
            raise OSError("rename refused")
        return real_rename(src, dst)

    monkeypatch.setattr(pcfg_train.os, "rename", flaky)
    with pytest.raises(pcfg_train.TrainerError, match="rename refused"):
        pcfg_train.run_trainer(
            _script(tmp_path, FAKE_OK),
            _train_input(tmp_path),
            str(grammar),
            str(tmp_path / "log"),
        )
    assert (grammar / "marker.txt").read_text() == "keep"
    assert not list(tmp_path.glob("h.txt.pcfg.old-*"))
    assert not list(tmp_path.glob("h.txt.pcfg.tmp-*"))


def test_existing_world_readable_log_ends_private_even_on_failure(tmp_path):
    log = tmp_path / "log"
    log.write_text("stale")
    os.chmod(log, 0o644)
    with pytest.raises(pcfg_train.TrainerError):
        pcfg_train.run_trainer(
            _script(tmp_path, FAKE_FAILS),
            _train_input(tmp_path),
            str(tmp_path / "h.txt.pcfg"),
            str(log),
        )
    assert os.stat(log).st_mode & 0o777 == 0o600


def test_timeout_kills_the_trainer(tmp_path):
    grammar = tmp_path / "h.txt.pcfg"
    with pytest.raises(pcfg_train.TrainerError, match="timed out after 1s"):
        pcfg_train.run_trainer(
            _script(tmp_path, FAKE_SLEEPS),
            _train_input(tmp_path),
            str(grammar),
            str(tmp_path / "log"),
            timeout=1,
        )
    assert not grammar.exists()
    assert not list(tmp_path.glob("h.txt.pcfg.tmp-*"))


def test_keyboard_interrupt_kills_cleans_and_propagates(tmp_path, monkeypatch):
    killed = []

    class FakeProc:
        def __init__(self, cmd, **kwargs):
            rule = cmd[cmd.index("--rule") + 1]
            os.makedirs(rule)
            self.calls = 0

        def wait(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                raise KeyboardInterrupt
            return -9

        def kill(self):
            killed.append(True)

    monkeypatch.setattr(pcfg_train.subprocess, "Popen", FakeProc)
    with pytest.raises(KeyboardInterrupt):
        pcfg_train.run_trainer(
            "unused.py",
            _train_input(tmp_path),
            str(tmp_path / "h.txt.pcfg"),
            str(tmp_path / "log"),
        )
    assert killed == [True]
    assert not list(tmp_path.glob("h.txt.pcfg.tmp-*"))


REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_TRAINER = REPO_ROOT / "pcfg_cracker" / "trainer.py"


def _require_real_trainer():
    if REAL_TRAINER.is_file():
        return
    if os.environ.get("CI"):
        pytest.fail("pcfg_cracker submodule is missing in CI")
    pytest.skip(
        "pcfg_cracker submodule not checked out (git submodule update --init pcfg_cracker)"
    )


def _synthetic_training_file(tmp_path):
    lines = []
    for i in range(50):
        lines.append(f"{(i % 3) + 1} alpha{i}")
        lines.append(f"1 Beta{i}{i}!")
    path = tmp_path / "real.pcfg.train"
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def test_real_trainer_writes_only_where_told(tmp_path):
    _require_real_trainer()
    rules = REPO_ROOT / "pcfg_cracker" / "Rules"
    before = sorted(os.listdir(rules))
    grammar = tmp_path / "real.pcfg"
    pcfg_train.run_trainer(
        str(REAL_TRAINER),
        _synthetic_training_file(tmp_path),
        str(grammar),
        str(tmp_path / "log"),
        timeout=300,
    )
    assert (grammar / "Grammar" / "grammar.txt").is_file()
    assert sorted(os.listdir(rules)) == before
    assert os.stat(grammar / "Grammar" / "grammar.txt").st_mode & 0o077 == 0


def test_real_grammar_loads_in_hashcat_merged_with_default(tmp_path):
    _require_real_trainer()
    hashcat = shutil.which("hashcat")
    if not hashcat:
        pytest.skip("hashcat not installed")
    # Probe directly: conftest stubs hashcat_paths.help_mentions to False in
    # this module, so pcfg_native.supports_pcfg() can never report True here.
    help_out = subprocess.run(
        [hashcat, "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    ).stdout
    if not re.search(r"^\s*4 \| PCFG\b", help_out, re.MULTILINE):
        pytest.skip("hashcat with attack mode 4 not available")
    if "default-passwords" not in pcfg_native.list_rulesets():
        pytest.skip("hashcat default-passwords ruleset not installed")
    grammar = tmp_path / "real.pcfg"
    pcfg_train.run_trainer(
        str(REAL_TRAINER),
        _synthetic_training_file(tmp_path),
        str(grammar),
        str(tmp_path / "log"),
        timeout=300,
    )
    result = subprocess.run(
        [
            hashcat,
            "-m",
            "0",
            "-a",
            "4",
            "--stdout",
            "-l",
            "5",
            str(grammar),
            "default-passwords",
            "weights=70:30",
        ],
        capture_output=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout.strip()
