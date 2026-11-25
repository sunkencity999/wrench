"""[store] retention policy: parsing, the prune engine, CLI and heartbeat.

The engine tests drive Store directly with hand-planted timestamps; the CLI
tests isolate config/data dirs by monkeypatching wrench.config (paths are
computed at import time, env vars in fixtures are too late).
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from wrench.store import HISTORY_RETENTION_FLOOR_DAYS, Retention, Store, retention_from

runner = CliRunner()

DAY = 86400
NOW = time.time()


class Cfg:
    retention_days = 30

    def __init__(self, data_dir: Path, raw: dict | None = None):
        self._dd = Path(data_dir)
        self.raw = raw if raw is not None else {"notify": {"desktop": False}}

    @property
    def data_dir(self) -> Path:
        return self._dd

    @property
    def db_path(self) -> Path:
        return self._dd / "w.db"


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "w.db")
    yield s
    s.close()


def _snap(store, kind: str, age_days: float, payload: str = "{}") -> None:
    store.db.execute("INSERT INTO snapshots (ts, kind, payload) VALUES (?,?,?)",
                     (NOW - age_days * DAY, kind, payload))
    store.db.commit()


def _sample(store, sensor: str, age_days: float) -> None:
    store.db.execute("INSERT INTO samples (ts, sensor, payload) VALUES (?,?,?)",
                     (NOW - age_days * DAY, sensor, "{}"))
    store.db.commit()


# ---------------- retention_from ----------------

def test_retention_defaults(tmp_path):
    ret = retention_from(Cfg(tmp_path))
    assert ret == Retention()
    assert ret.enabled and ret.snapshot_days == 30 and ret.sample_days == 90


def test_retention_parses_store_section(tmp_path):
    ret = retention_from(Cfg(tmp_path, raw={"store": {
        "prune_enabled": False, "snapshot_days": 7, "snapshot_keep_per_kind": 5,
        "sample_days": 10, "sample_downsample_days": 2, "sample_downsample_s": 300,
        "patrol_days": 60, "vacuum_min_reclaim_mb": 0,
    }}))
    assert not ret.enabled
    assert (ret.snapshot_days, ret.snapshot_keep_per_kind) == (7, 5)
    assert (ret.sample_days, ret.sample_downsample_days, ret.sample_downsample_s) == (10, 2, 300)
    assert (ret.patrol_days, ret.vacuum_min_reclaim_mb) == (60, 0)


def test_retention_bad_values_fall_to_defaults(tmp_path):
    ret = retention_from(Cfg(tmp_path, raw={"store": {
        "snapshot_days": "soon", "sample_days": None, "sample_downsample_s": 1,
    }}))
    assert ret.snapshot_days == 30 and ret.sample_days == 90
    assert ret.sample_downsample_s == 30  # clamped to the floor
    assert retention_from(Cfg(tmp_path, raw={"store": "nope"})) == Retention()


# ---------------- prune engine ----------------

def test_prune_keeps_newest_snapshot_per_kind(store):
    for age in (400, 200, 100, 1):
        _snap(store, "security", age)
    _snap(store, "drift", 500)  # ancient, but the only one of its kind
    out = store.prune_retention(Retention(), now=NOW)
    kinds = store.db.execute(
        "SELECT kind, COUNT(*) FROM snapshots GROUP BY kind").fetchall()
    assert dict(kinds) == {"security": 1, "drift": 1}
    assert out["tables"]["snapshots"] == 3
    # the survivor is the newest
    ts = store.db.execute(
        "SELECT ts FROM snapshots WHERE kind='security'").fetchone()[0]
    assert ts == pytest.approx(NOW - 1 * DAY)


def test_prune_snapshot_count_cap(store):
    for i in range(10):
        _snap(store, "scan", age_days=i / 100)  # all fresh
    store.prune_retention(Retention(snapshot_keep_per_kind=4), now=NOW)
    n = store.db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    assert n == 4


def test_prune_samples_age_out_and_downsample(store):
    _sample(store, "os", 365)                 # beyond sample_days — gone
    for m in range(10):
        store.db.execute("INSERT INTO samples (ts, sensor, payload) VALUES (?,?,?)",
                         (NOW - 30 * DAY + m * 60, "os", "{}"))  # 1-min grid, old band
    _sample(store, "os", 0.01)                # fresh — untouched
    store.db.commit()
    ret = Retention(sample_days=90, sample_downsample_days=7, sample_downsample_s=600)
    out = store.prune_retention(ret, now=NOW)
    rows = store.db.execute("SELECT ts FROM samples ORDER BY ts").fetchall()
    # 10 one-minute rows collapse to one per 600s bucket (the 10-min spread
    # straddles at most 2 buckets); the fresh row survives
    assert 2 <= len(rows) <= 3
    assert out["tables"]["samples"] >= 8


def test_prune_patrols_and_history_floor(store):
    old = NOW - (HISTORY_RETENTION_FLOOR_DAYS + 10) * DAY
    recent = NOW - 10 * DAY
    for ts, md in ((old, "ancient"), (recent, "recent")):
        store.db.execute(
            "INSERT INTO patrols (ts, model, status, summary, findings, report_md, tokens) "
            "VALUES (?,?,?,?,?,?,?)", (ts, "m", "ok", "s", "[]", md, 0))
    for ts in (old, recent):
        store.db.execute(
            "INSERT INTO actions (ts, tier, kind, command, approved, result) "
            "VALUES (?,?,?,?,?,?)", (ts, "observe", "k", "c", 1, "r"))
    store.db.commit()
    out = store.prune_retention(Retention(patrol_days=180), now=NOW)
    assert out["tables"]["patrols"] == 1
    assert store.db.execute("SELECT report_md FROM patrols").fetchall() == [("recent",)]
    # actions honor the one-year floor even with a short patrol_days
    assert out["tables"]["actions"] == 1
    assert store.db.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 1


def test_prune_never_touches_live_memories_or_baselines(store):
    store.db.execute(
        "INSERT INTO memories (ts, updated, kind, text, source, status) "
        "VALUES (?,?,'fact','keep me','test','active')",
        (NOW - 400 * DAY, NOW - 400 * DAY))
    store.db.execute(
        "INSERT INTO memories (ts, updated, kind, text, source, status) "
        "VALUES (?,?,'fact','drop me','test','forgotten')",
        (NOW - 400 * DAY, NOW - 60 * DAY))
    store.update_baseline("os", "cpu_pct", 10.0)
    out = store.prune_retention(Retention(), now=NOW)
    assert out["tables"]["memories"] == 1
    assert [r[0] for r in store.db.execute("SELECT text FROM memories")] == ["keep me"]
    assert store.db.execute("SELECT COUNT(*) FROM baselines").fetchone()[0] == 1


def test_prune_dry_run_changes_nothing(store):
    for age in (400, 200, 1):
        _snap(store, "security", age)
    out = store.prune_retention(Retention(), dry_run=True, now=NOW)
    assert out["dry_run"] and out["tables"]["snapshots"] == 2
    assert store.db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 3
    assert out["est_bytes"].get("snapshots", 0) >= 2  # payload length estimate


def test_prune_disabled_is_a_no_op(store):
    _snap(store, "security", 400)
    _snap(store, "security", 1)
    out = store.prune_retention(Retention(enabled=False), now=NOW)
    assert not out["enabled"] and out["tables"] == {}
    assert store.db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 2


def test_prune_vacuum_threshold(store, tmp_path):
    # plant a fat deletable payload, then prune with a 0-MB threshold → VACUUM
    _snap(store, "scan", 400, payload="x" * 2_000_000)
    _snap(store, "scan", 1)
    # WAL: land the fat page in the main file so there is something to reclaim
    store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    out = store.prune_retention(Retention(vacuum_min_reclaim_mb=0), now=NOW)
    assert out["vacuumed"]
    assert out["db_bytes_after"] < out["db_bytes_before"]
    assert out["bytes_reclaimed"] > 0
    # and with a huge threshold, no vacuum
    _snap(store, "scan", 400, payload="y" * 2_000_000)
    out2 = store.prune_retention(Retention(vacuum_min_reclaim_mb=10_000), now=NOW)
    assert not out2["vacuumed"]


def test_maybe_prune_retention_throttles(store):
    assert store.maybe_prune_retention(Retention(), now=NOW) is not None
    assert store.maybe_prune_retention(Retention(), now=NOW) is None  # cached
    assert store.maybe_prune_retention(Retention(enabled=False), now=NOW) is None


# ---------------- CLI ----------------

@pytest.fixture()
def tmp_env(tmp_path, monkeypatch):
    from wrench import config
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.toml")
    return tmp_path


def test_cli_prune_json(tmp_env):
    from wrench.cli import app
    result = runner.invoke(app, ["prune", "--dry-run", "--json"])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.output)  # stdout purity: exactly one JSON doc
    assert doc["schema"] == "wrench.prune.v1"
    assert doc["dry_run"] is True and doc["enabled"] is True
    for key in ("tables", "db_bytes_before", "bytes_reclaimed", "vacuumed"):
        assert key in doc


def test_cli_prune_human(tmp_env):
    from wrench.cli import app
    result = runner.invoke(app, ["prune", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "dry run" in result.output or "nothing to prune" in result.output
    result = runner.invoke(app, ["prune"])
    assert result.exit_code == 0, result.output


# ---------------- heartbeat action ----------------

def test_heartbeat_prune_action(tmp_path):
    from wrench import heartbeat as hb
    assert "prune" in hb.ACTIONS
    fn, _desc, notify = hb.ACTIONS["prune"]
    assert notify == "never"
    cfg = Cfg(tmp_path)
    s = Store(cfg.db_path)
    try:
        _snap(s, "security", 400)
        _snap(s, "security", 1)
        status, summary = fn(cfg, s, {})
        assert status == "ok" and "1 row(s) removed" in summary
        status, summary = fn(cfg, s, {"dry_run": True})
        assert "dry run" in summary
        cfg2 = Cfg(tmp_path, raw={"store": {"prune_enabled": False},
                                  "notify": {"desktop": False}})
        status, summary = fn(cfg2, s, {})
        assert "disabled" in summary
    finally:
        s.close()
