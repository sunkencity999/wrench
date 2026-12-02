"""wrench update — keep this install current.

Three things, and nothing more:

* **check** — ask GitHub how far the installed commit is behind the branch it
  was installed from, and what changed. Cached for a day. A public call, so it
  is refused in offline mode like every other one.
* **apply** — reinstall from the same source this copy came from, with the
  tool that installed it (pipx, or pip inside the environment wrench runs in),
  then prove the new copy starts. Sealed in the audit chain.
* **scheduled** — once a day the heartbeat checks. By default it only tells
  the operator; with ``[update] auto = true`` it installs, inside the
  ``[maintenance]`` window when one is set.

A hub or dashboard that is running when the install changes notices and
re-executes itself (POSIX), so an update needs no service restart and no root.

The hub never pushes code to nodes. Each machine updates itself; the hub only
shows which commit each one runs.

Config::

    [update]
    check  = true    # look for a newer version once a day
    auto   = false   # true: also install it
    reload = true    # a running hub/dashboard restarts itself after an update
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from importlib import metadata
from pathlib import Path

from . import __version__

DIST_NAME = "wrench-agent"
DEFAULT_REPO = "sunkencity999/wrench"
BRANCH = "main"
API = "https://api.github.com/repos/{repo}"
CACHE_KEY = "_update_check"
NOTIFIED_KEY = "_update_notified"
CHECK_EVERY_S = 24 * 3600
RETRY_AFTER_ERROR_S = 3600
HTTP_TIMEOUT = 8
INSTALL_TIMEOUT_S = 900
MAX_SUBJECTS = 8
RELOAD_POLL_S = 60.0
RELOAD_SETTLE_S = 20.0

_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_GITHUB_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")


class UpdateError(RuntimeError):
    """An update that cannot be carried out; the message says what to do."""


# ---------------------------------------------------------------- settings
def settings(cfg) -> dict:
    sec = (getattr(cfg, "raw", None) or {}).get("update", {})
    if not isinstance(sec, dict):
        sec = {}
    return {"check": bool(sec.get("check", True)),
            "auto": bool(sec.get("auto", False)),
            "reload": bool(sec.get("reload", True))}


def short(commit: str) -> str:
    return (commit or "")[:7]


# ---------------------------------------------------------------- what is installed
def _direct_url() -> dict:
    """PEP 610 record pip leaves beside an install that came from a URL."""
    try:
        raw = metadata.distribution(DIST_NAME).read_text("direct_url.json")
        return json.loads(raw) if raw else {}
    except (metadata.PackageNotFoundError, OSError, ValueError):
        return {}


def _run(argv: list[str], timeout: float = 60, cwd: str | None = None):
    """Subprocess seam (tests replace it)."""
    return subprocess.run(argv, check=False, capture_output=True, text=True,  # noqa: S603
                          timeout=timeout, cwd=cwd)


def installed(runner=None) -> dict:
    """{version, commit, url, method, source_dir}. ``method`` is how this copy
    got here and therefore how it is updated: pipx | venv | pip | source."""
    d = _direct_url()
    url = str(d.get("url") or "")
    commit = str((d.get("vcs_info") or {}).get("commit_id") or "")
    info = {"version": __version__, "commit": commit if _SHA_RE.match(commit) else "",
            "url": url, "method": "pip", "source_dir": ""}
    parts = Path(sys.prefix).parts
    if (d.get("dir_info") or {}).get("editable") or (url.startswith("file:") and not commit) \
            or not d and (Path(__file__).resolve().parent.parent / "pyproject.toml").is_file():
        # a working copy: the operator's git checkout is the source of truth
        info["method"] = "source"
        src = Path(__file__).resolve().parent.parent
        info["source_dir"] = str(src)
        if shutil.which("git") and (src / ".git").exists():
            try:
                r = (runner or _run)(["git", "rev-parse", "HEAD"], 10, str(src))
                out = (getattr(r, "stdout", "") or "").strip()
                if getattr(r, "returncode", 1) == 0 and _SHA_RE.match(out):
                    info["commit"] = out
            except (OSError, subprocess.SubprocessError):
                pass
    elif "pipx" in parts and "venvs" in parts:
        info["method"] = "pipx"
    elif sys.prefix != getattr(sys, "base_prefix", sys.prefix):
        info["method"] = "venv"
    return info


def repo_of(url: str) -> str:
    """owner/name when ``url`` is a GitHub repository, else the default — so a
    fork installed from its own URL is compared with, and updated from, itself."""
    m = _GITHUB_RE.match((url or "").strip())
    return m.group(1) if m else DEFAULT_REPO


def install_spec(info: dict) -> str:
    return f"git+https://github.com/{repo_of(info.get('url', ''))}"


# ---------------------------------------------------------------- check
def _get(url: str) -> tuple[int, dict]:
    """HTTP seam (tests replace it). Returns (status, json body)."""
    import requests
    r = requests.get(url, timeout=HTTP_TIMEOUT,
                     headers={"Accept": "application/vnd.github+json",
                              "User-Agent": "wrench-update-check"})
    try:
        body = r.json()
    except ValueError:
        body = {}
    return r.status_code, body if isinstance(body, dict) else {}


def _subjects(commits: list) -> list[str]:
    out = []
    for c in reversed(commits or []):                     # newest first
        msg = str(((c or {}).get("commit") or {}).get("message") or "").strip()
        if msg:
            out.append(msg.splitlines()[0][:120])
        if len(out) >= MAX_SUBJECTS:
            break
    return out


def cached(store, max_age_s: float = 10 * 365 * 86400) -> dict | None:
    """The last check, if it still describes the copy that is installed."""
    try:
        res = store.cache_get(CACHE_KEY, max_age_s)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(res, dict) or res.get("current") != installed().get("commit"):
        return None
    return res


def check(cfg, store=None, force: bool = False, now: float | None = None) -> dict:
    """Compare the installed commit with the branch head.

    Returns {ok, update_available (True/False/None when it cannot be told),
    current, latest, behind, changes: [subject…], version, method, repo,
    checked_ts, error, skipped}. Never raises."""
    now = now if now is not None else time.time()
    info = installed()
    if store is not None and not force:
        res = cached(store, CHECK_EVERY_S)
        if res is not None and res.get("ok"):
            return res
    repo = repo_of(info["url"])
    res = {"ok": False, "update_available": None, "current": info["commit"], "latest": "",
           "behind": None, "changes": [], "version": info["version"],
           "method": info["method"], "repo": repo, "checked_ts": now, "error": "",
           "skipped": ""}
    base = API.format(repo=repo)
    from . import offline
    g = offline.guard(cfg, base, "update check")
    if not g.allowed:
        res["skipped"] = g.reason
        return res
    try:
        status, body = 404, {}
        if info["commit"]:
            status, body = _get(f"{base}/compare/{info['commit']}...{BRANCH}")
        if status == 200:
            commits = body.get("commits") or []
            behind = int(body.get("ahead_by") or 0)       # the branch is ahead of us
            res.update(ok=True, behind=behind, update_available=behind > 0,
                       changes=_subjects(commits),
                       latest=str((commits[-1] or {}).get("sha") or "") if commits
                       else info["commit"])
        elif status == 404:
            # no recorded commit, or one GitHub has never seen (a local build)
            status, body = _get(f"{base}/commits/{BRANCH}")
            if status == 200 and _SHA_RE.match(str(body.get("sha") or "")):
                res.update(ok=True, latest=body["sha"],
                           update_available=(body["sha"] != info["commit"])
                           if info["commit"] else None)
        if not res["ok"]:
            res["error"] = ("GitHub's hourly limit for unauthenticated checks was reached; "
                            "try again later" if status in (403, 429)
                            else f"GitHub answered HTTP {status}")
    except Exception as e:  # noqa: BLE001 — a check never breaks its caller
        res["error"] = f"could not reach GitHub ({e.__class__.__name__})"
    if store is not None:
        try:
            store.cache_put(CACHE_KEY, res)
        except Exception:  # noqa: BLE001
            pass
    return res


def summary_line(res: dict) -> str:
    """One plain sentence for doctor, notifications and the CLI."""
    cur = short(res.get("current", "")) or "unknown commit"
    if res.get("skipped"):
        return "not checked — offline mode"
    if not res.get("ok"):
        return f"could not check — {res.get('error') or 'unknown error'}"
    if res.get("update_available"):
        n = res.get("behind")
        how = f"{n} change(s) behind" if n else "a newer version exists"
        return f"update available — {how} ({cur} → {short(res.get('latest', ''))})"
    if res.get("update_available") is None:
        return ("this copy does not record which commit it was built from; "
                f"the latest is {short(res.get('latest', ''))}")
    return f"up to date ({cur})"


# ---------------------------------------------------------------- apply
def plan(info: dict) -> list[list[str]]:
    """The command(s) that reinstall this copy from its source."""
    if info["method"] == "source":
        raise UpdateError(
            f"this is a source checkout ({info.get('source_dir') or 'editable install'}) — "
            "update it with `git pull` there")
    spec = install_spec(info)
    pipx = shutil.which("pipx")
    if info["method"] == "pipx" and pipx:
        return [[pipx, "install", "--force", spec]]
    argv = [sys.executable, "-m", "pip", "install", "--upgrade", "--force-reinstall"]
    if info["method"] == "pip":
        try:
            import site
            if str(Path(__file__).resolve()).startswith(site.getusersitepackages()):
                argv.append("--user")
        except Exception:  # noqa: BLE001
            pass
    return [argv + [spec]]


def _probe(runner=None) -> dict:
    """Start the copy now on disk and ask what it is: proof the install runs."""
    r = (runner or _run)([sys.executable, "-m", "wrench", "version", "--json"], 60)
    if getattr(r, "returncode", 1) != 0:
        raise UpdateError("the new copy did not start: "
                          + ((getattr(r, "stderr", "") or getattr(r, "stdout", "") or "")
                             .strip()[-300:] or "no output"))
    try:
        doc = json.loads(getattr(r, "stdout", "") or "{}")
    except ValueError:
        doc = {}
    if not isinstance(doc, dict):
        doc = {}
    commit = str(doc.get("commit") or "")
    if not commit:                         # a copy too old to say: read pip's record
        commit = str((_direct_url().get("vcs_info") or {}).get("commit_id") or "")
    return {"version": str(doc.get("version") or ""), "commit": commit}


def apply(cfg, store=None, force: bool = False, runner=None, actor: str = "") -> dict:
    """Install the latest version. Returns {ok, changed, message, before,
    after, behind, changes}. Never raises."""
    from . import audit                      # loaded before the files change under us
    before = installed()
    out = {"ok": False, "changed": False, "message": "", "before": before, "after": {},
           "behind": None, "changes": []}
    res = check(cfg, store, force=True)
    out["behind"], out["changes"] = res.get("behind"), res.get("changes", [])
    if res.get("skipped"):
        out["message"] = res["skipped"]
        return out
    if res.get("ok") and res.get("update_available") is False and not force:
        out.update(ok=True, message=f"already up to date ({short(before['commit'])})")
        return out
    try:
        cmds = plan(before)
        run = runner or _run
        for argv in cmds:
            r = run(argv, INSTALL_TIMEOUT_S)
            if getattr(r, "returncode", 1) != 0:
                tail = (getattr(r, "stderr", "") or getattr(r, "stdout", "") or "").strip()
                raise UpdateError(f"`{' '.join(argv[:4])} …` failed: {tail[-400:] or 'no output'}")
        after = _probe(runner)
    except UpdateError as e:
        out["message"] = str(e)
    except (OSError, subprocess.SubprocessError) as e:
        out["message"] = f"the installer could not be run: {e}"
    else:
        out["after"] = after
        out["changed"] = (after["commit"], after["version"]) != (before["commit"],
                                                                 before["version"])
        out["ok"] = True
        was = f"{before['version']} ({short(before['commit']) or 'unknown'})"
        now_ = f"{after['version'] or '?'} ({short(after['commit']) or 'unknown'})"
        out["message"] = (f"updated {was} → {now_}" if out["changed"]
                          else f"reinstalled {now_}; nothing newer was found")
    try:
        audit.log_event(cfg, "update.apply", {
            "ok": out["ok"], "changed": out["changed"], "method": before["method"],
            "from": before["commit"], "to": out["after"].get("commit", ""),
            "version_from": before["version"], "version_to": out["after"].get("version", ""),
            "by": actor or "operator", "error": "" if out["ok"] else out["message"][:300]})
    except Exception:  # noqa: BLE001
        pass
    if store is not None and out["ok"]:
        try:                                  # the cached answer describes the old copy
            store.cache_put(CACHE_KEY, {"ok": False, "current": "", "checked_ts": 0})
        except Exception:  # noqa: BLE001
            pass
    return out


# ---------------------------------------------------------------- scheduled
def _tell(cfg, severity: str, text: str) -> None:
    try:
        from . import notifications
        notifications.deliver(cfg, "update", severity, text)
    except Exception:  # noqa: BLE001 — telling the operator never fails the beat
        pass


def scheduled(cfg, store, now: float | None = None) -> dict | None:
    """The heartbeat's daily look. None when it is not time, or switched off.
    Tells the operator once per new version; installs only when ``auto`` is on
    and the maintenance window (if any) is open."""
    st = settings(cfg)
    if not st["check"]:
        return None
    now = now if now is not None else time.time()
    try:
        last = store.cache_get(CACHE_KEY, CHECK_EVERY_S)
    except Exception:  # noqa: BLE001
        last = None
    if isinstance(last, dict) and last.get("checked_ts"):
        age = now - float(last.get("checked_ts") or 0)
        if age < (CHECK_EVERY_S if last.get("ok") or last.get("skipped")
                  else RETRY_AFTER_ERROR_S):
            return None
    res = check(cfg, store, force=True, now=now)
    if not res.get("update_available"):
        return res
    latest = res.get("latest", "")
    blocked = ""
    if st["auto"] and res.get("method") != "source":
        try:
            from . import windows
            dec = windows.gate(cfg, "wrench update", override=False, has_consent=False)
            blocked = "" if dec.allowed else str(dec.reason)
        except Exception as e:  # noqa: BLE001 — a broken gate fails closed
            blocked = f"maintenance-window check failed ({e.__class__.__name__})"
        if not blocked:
            out = apply(cfg, store, actor="heartbeat")
            res["applied"] = out
            _tell(cfg, "info" if out["ok"] else "attention",
                  f"wrench {out['message']}" if out["ok"]
                  else f"wrench could not update itself: {out['message']}")
            return res
        # outside the window: look again at the next beat, not tomorrow
        try:
            store.cache_put(CACHE_KEY, {**res, "ok": False, "checked_ts": now
                                        - RETRY_AFTER_ERROR_S + 900})
        except Exception:  # noqa: BLE001
            pass
    try:
        told = (store.cache_get(NOTIFIED_KEY, 10 * 365 * 86400) or {}).get("latest")
    except Exception:  # noqa: BLE001
        told = None
    if told != latest:
        _tell(cfg, "info", "wrench " + summary_line(res)
              + (" — it installs in the next maintenance window" if blocked
                 else " — install it with `wrench update`"))
        try:
            store.cache_put(NOTIFIED_KEY, {"latest": latest})
        except Exception:  # noqa: BLE001
            pass
    return res


# ---------------------------------------------------------------- self-reload
def install_stamp() -> str:
    """What identifies the copy on disk right now ('' when it cannot be told —
    a source checkout, or an install caught half-replaced)."""
    d = _direct_url()
    commit = str((d.get("vcs_info") or {}).get("commit_id") or "")
    if not _SHA_RE.match(commit):
        return ""
    try:
        return f"{metadata.version(DIST_NAME)}+{commit}"
    except metadata.PackageNotFoundError:
        return ""


def _reexec() -> None:
    os.execv(sys.executable, [sys.executable, "-m", "wrench", *sys.argv[1:]])  # noqa: S606


def start_reload_watcher(cfg=None, poll_s: float = RELOAD_POLL_S,
                         settle_s: float = RELOAD_SETTLE_S, restart=None) -> bool:
    """Let a long-running server pick up an update by itself: when the install
    on disk changes and has settled, replace this process with the new copy.
    Returns whether a watcher was started (never on Windows, never for a
    source checkout, never when ``[update] reload = false``)."""
    if os.name != "posix" or (cfg is not None and not settings(cfg)["reload"]):
        return False
    started_as = install_stamp()
    if not started_as:
        return False

    def watch() -> None:
        while True:
            time.sleep(poll_s)
            seen = install_stamp()
            if not seen or seen == started_as:
                continue
            time.sleep(settle_s)                       # let the installer finish
            if install_stamp() != seen:
                continue
            try:
                _probe()
            except Exception:  # noqa: BLE001 — a copy that does not start is not adopted
                continue
            (restart or _reexec)()
            return

    threading.Thread(target=watch, name="wrench-update-reload", daemon=True).start()
    return True
