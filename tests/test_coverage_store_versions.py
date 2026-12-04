"""Schema v2 of the coverage store: hashcat build and mode per run."""

import sqlite3

import pytest

from hate_crack import coverage_store as cs

# The v1 runs table exactly as shipped before this change.
V1_RUNS = """
CREATE TABLE runs (
    id          INTEGER PRIMARY KEY,
    target_id   INTEGER NOT NULL,
    attack      TEXT NOT NULL,
    kind        INTEGER NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    ran_at      TEXT NOT NULL,
    new_entries INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE targets (id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL UNIQUE);
CREATE TABLE variants (id INTEGER PRIMARY KEY, variant TEXT NOT NULL UNIQUE);
CREATE TABLE covered (
    target_id  INTEGER NOT NULL,
    wl_id      INTEGER NOT NULL,
    variant_id INTEGER NOT NULL,
    kind       INTEGER NOT NULL,
    entry_h    INTEGER NOT NULL,
    PRIMARY KEY (target_id, wl_id, variant_id, kind, entry_h)
) WITHOUT ROWID;
"""

TARGET = "a" * 64


@pytest.fixture
def hash_file(tmp_path):
    path = tmp_path / "left.txt"
    path.write_text("x\n")
    return path


@pytest.fixture
def store(hash_file):
    s = cs.CoverageStore(cs.store_path_for(str(hash_file)))
    yield s
    s.close()


def _columns(path):
    conn = sqlite3.connect(path)
    try:
        return {row[1] for row in conn.execute("PRAGMA table_info(runs)")}
    finally:
        conn.close()


def _version(path):
    conn = sqlite3.connect(path)
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()


def _record(store, entries=(11, 22), version="", mode="", attack="Dictionary"):
    store.record(
        target=TARGET,
        kind="rule",
        variant="",
        attack=attack,
        wordlist_ids=(),
        rows=[(cs.NO_WORDLIST, h) for h in entries],
        hashcat_version=version,
        hash_mode=mode,
    )


def test_fresh_store_is_v2_with_build_columns(store, hash_file):
    assert store.available()
    path = cs.store_path_for(str(hash_file))
    assert cs.SCHEMA_VERSION == 2
    assert _version(path) == 2
    assert {"hashcat_version", "hash_mode"} <= _columns(path)


def test_v1_store_is_migrated_in_place_and_keeps_its_coverage(hash_file):
    path = cs.store_path_for(str(hash_file))
    conn = sqlite3.connect(path)
    conn.executescript(V1_RUNS)
    conn.execute("INSERT INTO targets (id, sha256) VALUES (1, ?)", (TARGET,))
    conn.execute("INSERT INTO variants (id, variant) VALUES (1, '')")
    conn.execute(
        "INSERT INTO runs (target_id, attack, kind, ran_at) VALUES (1, 'Dictionary', 1, 't')"
    )
    conn.execute("INSERT INTO covered VALUES (1, 0, 1, 1, 11)")
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    s = cs.CoverageStore(path)
    try:
        assert s.available()
        assert s.covered(TARGET, cs.NO_WORDLIST, "", "rule", [11]) == {11}
        assert s.coverage_builds(TARGET) == {("", "")}
    finally:
        s.close()
    assert _version(path) == 2
    assert {"hashcat_version", "hash_mode"} <= _columns(path)


def test_migration_is_idempotent_when_an_old_build_restamped_v1(store, hash_file):
    """Old hate_crack writes user_version = 1 on every connect; the columns
    are already there the next time this version opens the file."""
    assert store.available()
    store.close()
    path = cs.store_path_for(str(hash_file))
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()
    s = cs.CoverageStore(path)
    try:
        assert s.available()
        assert s.disabled_reason is None
    finally:
        s.close()
    assert _version(path) == 2


def test_record_stores_build_and_mode(store):
    _record(store, version="v8.0.0-255-g01bcc9677", mode="13100")
    assert store.coverage_builds(TARGET) == {("v8.0.0-255-g01bcc9677", "13100")}


def test_history_rows_are_not_coverage_builds(store):
    store.log_run(TARGET, attack="PRINCE", hashcat_version="v7.1.2", hash_mode="13100")
    assert store.coverage_builds(TARGET) == set()


def test_reset_drops_coverage_keeps_generator_history_and_logs_itself(store):
    _record(store, version="v7.1.2", mode="13100")
    store.log_run(TARGET, attack="PRINCE")
    other = "b" * 64
    store.record(
        target=other,
        kind="rule",
        variant="",
        attack="Dictionary",
        wordlist_ids=(),
        rows=[(cs.NO_WORDLIST, 11)],
    )

    dropped = store.reset_coverage(TARGET, reason="manual reset")

    assert dropped == 2
    assert store.covered(TARGET, cs.NO_WORDLIST, "", "rule", [11, 22]) == set()
    assert store.coverage_builds(TARGET) == set()
    attacks = [row[0] for row in store.history(TARGET)]
    assert attacks == ["PRINCE", cs.RESET_ATTACK]
    assert store.history(TARGET)[-1][1] == "manual reset"
    assert store.covered(other, cs.NO_WORDLIST, "", "rule", [11]) == {11}


def test_reset_of_an_unknown_target_is_a_no_op(store):
    assert store.available()
    assert store.reset_coverage("c" * 64, reason="x") == 0
