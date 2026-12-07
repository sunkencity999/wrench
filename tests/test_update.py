"""wrench update: what is installed, the check, the install, the daily look,
fleet visibility and the self-reload. No network and no real installer: the
HTTP and subprocess seams are replaced.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from wrench import update
from wrench.store import Store

runner = CliRunner()

OLD = "a" * 40
NEW = "b" * 40


class Cfg:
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


@pytest.fixture
def pipx_install(monkeypatch):
    """Pretend this copy was installed with pipx from GitHub at commit OLD."""
    info = {"version": "3.2.0", "commit": OLD, "method": "pipx", "source_dir": "",
            "url": "https://github.com/sunkencity999/wrench"}
    monkeypatch.setattr(update, "installed", lambda runner=None: dict(info))
    return info


def _github(monkeypatch, behind: int = 2, status: int = 200, calls: list | None = None):
    commits = [{"sha": f"{i:040x}", "commit": {"message": f"change {i}\n\nbody"}}
               for i in range(1, behind)] + ([{"sha": NEW, "commit": {"message": "newest"}}]
                                             if behind else [])

    def get(url):
        if calls is not None:
            calls.append(url)
        if "/compare/" in url:
            return status, {"ahead_by": behind, "commits": commits}
        return 200, {"sha": NEW}
    monkeypatch.setattr(update, "_get", get)


# ---------------- what is installed ----------------

def test_repo_of_and_spec():
    assert update.repo_of("https://github.com/someone/fork.git") == "someone/fork"
    assert update.repo_of("https://example.com/x/y") == update.DEFAULT_REPO
    assert update.repo_of("") == update.DEFAULT_REPO
    assert update.install_spec({"url": "https://github.com/someone/fork"}) \
        == "git+https://github.com/someone/fork"


def test_installed_reads_the_pip_record(monkeypatch):
    monkeypatch.setattr(update, "_direct_url", lambda: {
        "url": "https://github.com/sunkencity999/wrench", "vcs_info": {"commit_id": OLD}})
    monkeypatch.setattr(update.sys, "prefix", "/home/u/.local/share/pipx/venvs/wrench-agent")
    info = update.installed()
    assert info["commit"] == OLD and info["method"] == "pipx"


def test_installed_editable_is_a_source_checkout(monkeypatch):
    monkeypatch.setattr(update, "_direct_url", lambda: {"url": "file:///src/wrench",
                                                        "dir_info": {"editable": True}})
    assert update.installed(runner=lambda *a, **k: SimpleNamespace(returncode=1, stdout=""))[
        "method"] == "source"


# ---------------- check ----------------

def test_check_reports_how_far_behind(tmp_path, store, pipx_install, monkeypatch):
    _github(monkeypatch, behind=3)
    res = update.check(Cfg(tmp_path), store, force=True)
    assert res["ok"] and res["update_available"] and res["behind"] == 3
    assert res["latest"] == NEW and res["changes"][0] == "newest"      # newest first, subject only
    assert "3 change(s) behind" in update.summary_line(res)


def test_check_up_to_date_and_cached(tmp_path, store, pipx_install, monkeypatch):
    calls: list = []
    _github(monkeypatch, behind=0, calls=calls)
    cfg = Cfg(tmp_path)
    res = update.check(cfg, store, force=True)
    assert res["ok"] and res["update_available"] is False and res["latest"] == OLD
    assert update.check(cfg, store)["ok"] and len(calls) == 1          # second answer is cached
    assert update.summary_line(res).startswith("up to date")


def test_check_unknown_commit_falls_back_to_branch_head(tmp_path, store, pipx_install,
                                                       monkeypatch):
    _github(monkeypatch, status=404)
    res = update.check(Cfg(tmp_path), store, force=True)
    assert res["ok"] and res["latest"] == NEW and res["update_available"] is True


def test_check_refused_offline(tmp_path, store, pipx_install, monkeypatch):
    monkeypatch.setattr(update, "_get", lambda url: pytest.fail("no egress in offline mode"))
    res = update.check(Cfg(tmp_path, {"general": {"offline": True}}), store, force=True)
    assert not res["ok"] and "offline" in res["skipped"]
    assert "offline" in update.summary_line(res)


def test_check_network_failure_never_raises(tmp_path, store, pipx_install, monkeypatch):
    def boom(url):
        raise OSError("no route")
    monkeypatch.setattr(update, "_get", boom)
    res = update.check(Cfg(tmp_path), store, force=True)
    assert not res["ok"] and "could not reach GitHub" in res["error"]


def test_rate_limit_is_explained(tmp_path, store, pipx_install, monkeypatch):
    monkeypatch.setattr(update, "_get", lambda url: (403, {}))
    assert "hourly limit" in update.check(Cfg(tmp_path), store, force=True)["error"]


# ---------------- apply ----------------

def test_plan_uses_pipx_then_falls_back_to_pip(monkeypatch):
    info = {"method": "pipx", "url": "https://github.com/sunkencity999/wrench"}
    monkeypatch.setattr(update.shutil, "which", lambda name: "/usr/bin/pipx")
    assert update.plan(info) == [["/usr/bin/pipx", "install", "--force",
                                  "git+https://github.com/sunkencity999/wrench"]]
    monkeypatch.setattr(update.shutil, "which", lambda name: None)
    argv = update.plan(info)[0]
    assert argv[1:4] == ["-m", "pip", "install"] and "--user" not in argv
    with pytest.raises(update.UpdateError, match="git pull"):
        update.plan({"method": "source", "source_dir": "/src", "url": ""})


def _installer(ran: list, rc: int = 0, new_commit: str = NEW):
    def run(argv, timeout=60, cwd=None):
        ran.append(argv)
        if argv[-2:] == ["version", "--json"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(
                {"version": "3.2.1", "commit": new_commit}))
        return SimpleNamespace(returncode=rc, stdout="", stderr="boom: no network")
    return run


def test_apply_installs_verifies_and_audits(tmp_path, store, pipx_install, monkeypatch):
    from wrench import audit
    _github(monkeypatch, behind=2)
    monkeypatch.setattr(update.shutil, "which", lambda name: "/usr/bin/pipx")
    ran: list = []
    cfg = Cfg(tmp_path)
    out = update.apply(cfg, store, runner=_installer(ran))
    assert out["ok"] and out["changed"] and "→ 3.2.1 (bbbbbbb)" in out["message"]
    assert ran[0][:3] == ["/usr/bin/pipx", "install", "--force"]
    events = [e for e in audit.read_records(tmp_path) if e["kind"] == "update.apply"]
    assert events and events[-1]["detail"]["from"] == OLD and events[-1]["detail"]["to"] == NEW
    assert update.cached(store) is None                # the old answer is not reused


def test_apply_nothing_to_do(tmp_path, store, pipx_install, monkeypatch):
    _github(monkeypatch, behind=0)
    ran: list = []
    out = update.apply(Cfg(tmp_path), store, runner=_installer(ran))
    assert out["ok"] and not out["changed"] and "already up to date" in out["message"]
    assert ran == []


def test_apply_failed_install_is_reported(tmp_path, store, pipx_install, monkeypatch):
    _github(monkeypatch, behind=1)
    monkeypatch.setattr(update.shutil, "which", lambda name: "/usr/bin/pipx")
    out = update.apply(Cfg(tmp_path), store, runner=_installer([], rc=1))
    assert not out["ok"] and "no network" in out["message"]


# ---------------- the daily look ----------------

@pytest.fixture
def told(monkeypatch):
    sent: list = []
    monkeypatch.setattr(update, "_tell", lambda cfg, sev, text: sent.append((sev, text)))
    return sent


def test_scheduled_tells_once_per_version_and_once_a_day(tmp_path, store, pipx_install,
                                                         monkeypatch, told):
    calls: list = []
    _github(monkeypatch, behind=2, calls=calls)
    cfg, now = Cfg(tmp_path), time.time()
    assert update.scheduled(cfg, store, now)["update_available"]
    assert len(told) == 1 and "wrench update" in told[0][1]
    assert update.scheduled(cfg, store, now + 3600) is None            # not due
    assert update.scheduled(cfg, store, now + 25 * 3600) is not None   # next day: checks…
    assert len(told) == 1 and len(calls) == 2                          # …but does not nag


def test_scheduled_opt_out(tmp_path, store, pipx_install, monkeypatch, told):
    monkeypatch.setattr(update, "_get", lambda url: pytest.fail("check is switched off"))
    assert update.scheduled(Cfg(tmp_path, {"update": {"check": False}}), store) is None


def test_scheduled_auto_installs(tmp_path, store, pipx_install, monkeypatch, told):
    _github(monkeypatch, behind=1)
    applied: list = []
    monkeypatch.setattr(update, "apply", lambda cfg, store, **kw: applied.append(kw) or {
        "ok": True, "message": "updated 3.2.0 (aaaaaaa) → 3.2.1 (bbbbbbb)"})
    res = update.scheduled(Cfg(tmp_path, {"update": {"auto": True}}), store)
    assert applied == [{"actor": "heartbeat"}] and res["applied"]["ok"]
    assert told == [("info", "wrench updated 3.2.0 (aaaaaaa) → 3.2.1 (bbbbbbb)")]


def test_scheduled_auto_waits_for_the_maintenance_window(tmp_path, store, pipx_install,
                                                         monkeypatch, told):
    from wrench import windows
    _github(monkeypatch, behind=1)
    monkeypatch.setattr(windows, "gate", lambda *a, **k: SimpleNamespace(
        allowed=False, reason="outside the window"))
    monkeypatch.setattr(update, "apply", lambda *a, **k: pytest.fail("must wait"))
    cfg, now = Cfg(tmp_path, {"update": {"auto": True}}), time.time()
    update.scheduled(cfg, store, now)
    assert len(told) == 1 and "next maintenance window" in told[0][1]
    assert update.scheduled(cfg, store, now + 1200) is not None        # looks again soon


def test_scheduled_retries_sooner_after_a_failed_check(tmp_path, store, pipx_install,
                                                       monkeypatch, told):
    monkeypatch.setattr(update, "_get", lambda url: (500, {}))
    cfg, now = Cfg(tmp_path), time.time()
    assert not update.scheduled(cfg, store, now)["ok"]
    assert update.scheduled(cfg, store, now + 600) is None
    assert update.scheduled(cfg, store, now + 3700) is not None


def test_heartbeat_tick_runs_the_daily_look(tmp_path, monkeypatch):
    from wrench import heartbeat
    seen: list = []
    monkeypatch.setattr(update, "scheduled", lambda cfg, store, now=None: seen.append(1) or {
        "ok": True, "update_available": False, "current": OLD})
    s = Store(tmp_path / "w.db")
    try:
        out = heartbeat.tick(Cfg(tmp_path, {"heartbeat": {"propose_routines": False},
                                            "notify": {"desktop": False}}), s)
    finally:
        s.close()
    assert seen == [1] and out["update"].startswith("up to date")


# ---------------- fleet ----------------

def test_fleet_meta_carries_a_clean_commit():
    from wrench.fleet import sanitize_meta
    assert sanitize_meta({"commit": "80D4852DA4E0946F"})["commit"] == "80d4852da4e0"
    assert "commit" not in sanitize_meta({"commit": "<script>"})
    assert "commit" not in sanitize_meta({"commit": "abc"})


# ---------------- self-reload ----------------

@pytest.mark.skipif(os.name != "posix", reason="a running server reloads itself only on POSIX")
def test_reload_watcher_restarts_once_the_new_copy_runs(monkeypatch):
    import threading
    stamps = iter(["3.2.0+" + OLD] + ["3.2.1+" + NEW] * 50)
    monkeypatch.setattr(update, "install_stamp", lambda: next(stamps))
    monkeypatch.setattr(update, "_probe", lambda runner=None: {"version": "3.2.1"})
    done = threading.Event()
    assert update.start_reload_watcher(poll_s=0.01, settle_s=0.01, restart=done.set)
    assert done.wait(5)


def test_reload_watcher_off_for_source_checkouts_and_by_config(tmp_path, monkeypatch):
    monkeypatch.setattr(update, "install_stamp", lambda: "")
    assert update.start_reload_watcher() is False
    monkeypatch.setattr(update, "install_stamp", lambda: "3.2.0+" + OLD)
    assert update.start_reload_watcher(Cfg(tmp_path, {"update": {"reload": False}})) is False


# ---------------- CLI ----------------

@pytest.fixture()
def tmp_env(tmp_path, monkeypatch):
    from wrench import config
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.toml")
    return tmp_path


def test_cli_check_json(tmp_env, pipx_install, monkeypatch):
    from wrench.cli import app
    _github(monkeypatch, behind=2)
    result = runner.invoke(app, ["update", "--check", "--json"])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.output)
    assert doc["schema"] == "wrench.update.v1" and doc["update_available"] is True
    assert doc["behind"] == 2 and doc["settings"] == {"check": True, "auto": False,
                                                      "reload": True}


def test_cli_update_needs_a_yes_when_nobody_is_there(tmp_env, pipx_install, monkeypatch):
    from wrench.cli import app
    _github(monkeypatch, behind=1)
    monkeypatch.setattr(update, "apply", lambda *a, **k: pytest.fail("no consent given"))
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 1 and "--yes" in result.output


def test_cli_update_yes_installs(tmp_env, pipx_install, monkeypatch):
    from wrench.cli import app
    _github(monkeypatch, behind=1)
    monkeypatch.setattr(update, "apply", lambda cfg, store, **kw: {
        "ok": True, "changed": True, "message": "updated 3.2.0 (aaaaaaa) → 3.2.1 (bbbbbbb)",
        "before": {}, "after": {}, "behind": 1, "changes": ["newest"]})
    result = runner.invoke(app, ["update", "--yes"])
    assert result.exit_code == 0 and "updated 3.2.0" in result.output


def test_cli_auto_on_off_writes_config(tmp_env):
    from wrench import config
    from wrench.cli import app
    assert runner.invoke(app, ["update", "--auto", "on"]).exit_code == 0
    assert update.settings(config.load_config())["auto"] is True
    assert runner.invoke(app, ["update", "--auto", "off"]).exit_code == 0
    assert update.settings(config.load_config())["auto"] is False
    assert runner.invoke(app, ["update", "--auto", "maybe"]).exit_code == 2


def test_version_shows_the_commit(tmp_env, pipx_install):
    from wrench.cli import app
    assert "(aaaaaaa)" in runner.invoke(app, ["version"]).output
    doc = json.loads(runner.invoke(app, ["version", "--json"]).output)
    assert doc["commit"] == OLD and doc["method"] == "pipx"
