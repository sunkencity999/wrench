"""Backup verification — untested backups don't exist.

Wrench finds the backup jobs a box *actually* has (crontabs, systemd timers,
wrapper scripts), then climbs a verification ladder for each one:

    L1  did it run recently?     (systemd exec timestamps, the journal,
                                  destination mtime)
    L2  is the repository sane?  (cheap, read-only: borg/restic listing,
                                  dump freshness + size sanity)
    L3  can we restore from it?  (OPTIONAL, consent-gated --restore-test)

Everything is read-only by default; L3 never runs unless explicitly requested
and confirmed.

Backups usually run as root and wrench does not, and never asks to. A
repository this user may not read is **locked**, not failed. L1 still holds if
wrench can see the repository change on schedule, which needs only permission
to *enter* the directory it sits in, not to read it; where even that is shut,
the job carries a `hint` naming the directory and the one command that opens
it. A job wrench could neither see run nor open is unverified, never fine. A box with zero detected backup jobs gets a gentle warning —
that is itself a finding.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

BACKUPS_KIND = "backups_report"      # snapshot kind for the last computed report

# Tools we recognize as backup actors inside a command line.
BACKUP_TOOLS = ("borg", "restic", "rsync", "pg_dump", "pg_dumpall",
                "mysqldump", "rdiff-backup", "duplicity")

_CRON_FILES = ("/etc/crontab",)
_CRON_DIRS = ("/etc/cron.d",)
_CRON_PERIODIC = ("/etc/cron.hourly", "/etc/cron.daily",
                  "/etc/cron.weekly", "/etc/cron.monthly")

# Default expected cadence when we can't parse one (daily).
DEFAULT_CADENCE_S = 86400.0
_STALE_FACTOR = 2.0                   # stale when age > cadence * factor

_SEV_RANK = {"none": 0, "info": 1, "warning": 2, "critical": 3}


@dataclass
class BackupJob:
    """One detected backup job and its verification verdicts."""
    name: str
    tool: str
    command: str
    origin: str                       # crontab path, unit name, script path
    schedule: str = ""                # raw cron expr / OnCalendar value
    cadence_s: float = DEFAULT_CADENCE_S
    source: str = ""                  # best-effort parse of what's backed up
    dest: str = ""                    # best-effort parse of where it goes
    last_run_ts: float | None = None
    last_run_evidence: str = ""       # which evidence source produced the ts
    freshness: str = "unknown"        # fresh | stale | unknown
    integrity: str = "unknown"        # ok | locked | failed | unknown | skipped
    integrity_note: str = ""
    restore_test: str = "not-run"     # not-run | ok | failed | unsupported
    hint: str = ""                    # what would let wrench verify a closed job

    def age_s(self, now: float | None = None) -> float | None:
        if self.last_run_ts is None:
            return None
        return max(0.0, (now or time.time()) - self.last_run_ts)

    def as_dict(self) -> dict:
        d = {k: getattr(self, k) for k in (
            "name", "tool", "command", "origin", "schedule", "cadence_s",
            "source", "dest", "last_run_ts", "last_run_evidence",
            "freshness", "integrity", "integrity_note", "restore_test", "hint")}
        d["age_s"] = self.age_s()
        return d


def _run(argv: list[str], timeout: int = 20, env: dict | None = None) -> tuple[int, str]:
    """Run an allowlisted read-only command; (-1, reason) on failure."""
    try:
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, env=full_env)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return -1, f"{argv[0]}: not installed"
    except subprocess.TimeoutExpired:
        return -1, f"{argv[0]}: timed out after {timeout}s"
    except Exception as e:  # noqa: BLE001
        return -1, f"{argv[0]}: {e}"


# ---- looking at paths --------------------------------------------------------
#
# Backups usually run as root and wrench usually does not, so a repository or a
# wrapper script is often somewhere this user may not look. Path.exists() and
# friends raise on that rather than answer; everything below answers instead.


def _stat(path) -> os.stat_result | None:
    """os.stat that returns None where the path is missing or closed to us."""
    try:
        return os.stat(path)
    except (OSError, ValueError):
        return None


def _is_file(path) -> bool:
    st = _stat(path)
    return st is not None and stat.S_ISREG(st.st_mode)


def _is_dir(path) -> bool:
    st = _stat(path)
    return st is not None and stat.S_ISDIR(st.st_mode)


def _listing(path) -> list[Path]:
    try:
        return sorted(Path(path).iterdir())
    except (OSError, ValueError):
        return []


def _text(path) -> str:
    try:
        return Path(path).read_text(errors="replace")
    except (OSError, ValueError):
        return ""


def _is_remote(dest: str) -> bool:
    return "@" in dest or bool(re.match(r"^[\w.-]+:", dest))


def _closed(path: str, read: bool = False) -> bool:
    """Is a local path shut to this user — as opposed to simply not there?

    True when a directory on the way to it cannot be entered. With `read`, also
    true when the path is visible but its contents are not.
    """
    try:
        st = os.stat(path)
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False
    if not read:
        return False
    need = os.R_OK | os.X_OK if stat.S_ISDIR(st.st_mode) else os.R_OK
    try:
        return not os.access(path, need)
    except (OSError, ValueError):
        return False


_CLOSED_NOTE = "not readable by this user (permissions \u2014 check skipped)"


def _blocker(path: str) -> str:
    """The first directory on the way to `path` this user cannot enter, or ''."""
    if not os.path.isabs(path):
        return ""
    for anc in reversed(Path(path).parents):          # from / downwards
        if _stat(anc) is None:
            return ""
        try:
            if not os.access(anc, os.X_OK):
                return str(anc)
        except (OSError, ValueError):
            return ""
    return ""


def _whoami() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 — no passwd entry, no env: say "this user"
        return ""


def access_hint(job: "BackupJob") -> str:
    """The smallest grant that lets this user see a closed backup keep running.

    Entering a directory (x, without r) shows nothing of what is in the
    backup: it only lets wrench read the repository's timestamps. Empty when
    nothing is in the way, or the destination is not a local path.
    """
    dest = (job.dest or "").split("::")[0]
    if not dest or _is_remote(dest):
        return ""
    shut = _blocker(dest)
    if not shut and job.tool in _MARKERS and _is_dir(dest) \
            and not os.access(dest, os.X_OK):
        shut = dest                 # the repository itself: its markers are inside
    if not shut:
        return ""
    who = _whoami()
    grant = (f"sudo setfacl -m u:{who}:x {shlex.quote(shut)}"
             if who and shutil.which("setfacl") else f"sudo chmod o+x {shlex.quote(shut)}")
    return (f"{who or 'this user'} cannot enter {shut}. To let wrench see that this "
            f"backup keeps running, without letting it read the backup: {grant}")


# ---- detection --------------------------------------------------------------


def _splittable(cmd: str) -> bool:
    try:
        shlex.split(cmd, posix=True)
        return True
    except ValueError:
        return False


def _tokens(cmd: str) -> list[str]:
    return shlex.split(cmd, posix=True) if _splittable(cmd) else cmd.split()


def _tool_in_command(cmd: str) -> str:
    """Return the first recognized backup tool named in a command line."""
    for tok in _tokens(cmd):
        base = os.path.basename(tok.strip("'\""))
        if base in BACKUP_TOOLS:
            return base
    return ""


_ASSIGN = re.compile(r'^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)=([\'\"]?)(.*?)\2\s*$')


def _follow_wrapper(cmd: str, max_bytes: int = 65536) -> tuple[str, str, str, dict]:
    """If cmd invokes a readable script, look inside it for the real tool.

    Also collects simple VAR="value" assignments so repo/dest variables can be
    resolved. Returns (tool, script_path, matched_line, env) or ("", "", "", {}).
    """
    for tok in _tokens(cmd):
        tok = tok.strip("'\"")
        if tok.startswith("-") or "=" in tok[:20]:
            continue
        p = Path(tok)
        if not (p.is_absolute() and _is_file(p) and os.access(p, os.R_OK)):
            continue
        if p.suffix in (".gz", ".tar", ".sqlite", ".db", ".png", ".jpg"):
            continue
        text = _text(p)[:max_bytes]
        if not text:
            continue
        env: dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("#"):
                continue
            m = _ASSIGN.match(line)
            if m:
                env[m.group(1)] = m.group(3)
                continue
            tool = _tool_in_command(line)
            if tool:
                return tool, str(p), _subst(line, env), env
    return "", "", "", {}


def _subst(line: str, env: dict) -> str:
    """Resolve ${VAR} / $VAR references from collected simple assignments."""
    for k, v in env.items():
        line = line.replace("${%s}" % k, v).replace("$%s" % k, v)
    return line


_CRON_LINE = re.compile(
    r"^\s*(?P<min>\S+)\s+(?P<hour>\S+)\s+(?P<dom>\S+)\s+(?P<mon>\S+)\s+(?P<dow>\S+)\s+"
    r"(?P<rest>.+)$")
_CRON_SPECIAL = re.compile(
    r"^\s*@(?P<special>hourly|daily|weekly|monthly|reboot)\s+(?P<rest>.+)$")

_SPECIAL_CADENCE = {"hourly": 3600.0, "daily": 86400.0,
                    "weekly": 7 * 86400.0, "monthly": 30 * 86400.0,
                    "reboot": DEFAULT_CADENCE_S}


def _cadence_from_cron(minute: str, hour: str, dom: str, dow: str) -> tuple[float, str]:
    expr = f"{minute} {hour} {dom} * {dow}"
    if "*/" in minute or minute == "*":
        return 3600.0, expr
    if hour == "*" or "*/" in hour:
        return 3600.0, expr
    if dom == "*" and dow == "*":
        return 86400.0, expr
    if dow != "*":
        return 7 * 86400.0, expr
    return 30 * 86400.0, expr


def _parse_cron_text(text: str, origin: str, has_user_field: bool) -> list["BackupJob"]:
    jobs: list[BackupJob] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        first = line.split()[0]
        if "=" in first:                      # VAR=value lines
            continue
        m = _CRON_SPECIAL.match(line)
        if m:
            rest = m.group("rest")
            parts = rest.split(None, 1)
            cmd = parts[1] if has_user_field and len(parts) == 2 else rest
            cadence = _SPECIAL_CADENCE[m.group("special")]
            sched = f"@{m.group('special')}"
        else:
            m = _CRON_LINE.match(line)
            if not m:
                continue
            rest = m.group("rest")
            parts = rest.split(None, 1)
            cmd = parts[1] if has_user_field and len(parts) == 2 else rest
            cadence, sched = _cadence_from_cron(m.group("min"), m.group("hour"),
                                                m.group("dom"), m.group("dow"))
        tool = _tool_in_command(cmd)
        script, inner, wenv = "", "", {}
        if not tool:
            tool, script, inner, wenv = _follow_wrapper(cmd)
        if not tool:
            continue
        parse_cmd = inner or cmd
        jobs.append(BackupJob(
            name=_job_name(tool, parse_cmd, origin), tool=tool, command=cmd.strip(),
            origin=origin if not script else f"{origin} → {script}",
            schedule=sched, cadence_s=cadence,
            **_parse_src_dest(tool, parse_cmd, wenv)))
    return jobs


def _job_name(tool: str, cmd: str, origin: str) -> str:
    for tok in _tokens(cmd):
        tok = tok.strip("'\"")
        if "::" in tok:                      # borg repo::archive
            repo = tok.split("::")[0]
            return f"{tool}:{os.path.basename(repo.rstrip('/')) or repo}"
    base = os.path.basename(origin.split()[0]) if origin else tool
    return f"{tool}:{base}"


def _parse_src_dest(tool: str, cmd: str, env: dict | None = None) -> dict:
    """Best-effort source/destination extraction per tool. Never raises."""
    out = {"source": "", "dest": ""}
    try:
        toks = _tokens(cmd)
        args = [t for t in toks if not t.startswith("-")]
        if tool == "borg":
            for t in toks:
                if "::" in t:
                    out["dest"] = t.split("::")[0]
                    break
            paths = [t for t in args if t.startswith("/") and "::" not in t]
            out["source"] = " ".join(paths[:3])
            if not out["dest"] and env and env.get("BORG_REPO"):
                out["dest"] = env["BORG_REPO"]
        elif tool == "restic":
            for i, t in enumerate(toks):
                if t in ("-r", "--repo", "--repository") and i + 1 < len(toks):
                    out["dest"] = toks[i + 1]
            out["source"] = " ".join(t for t in args if t.startswith("/"))[:200]
        elif tool == "rsync":
            paths = [t for t in args if "/" in t]
            if len(paths) >= 2:
                out["source"], out["dest"] = paths[-2], paths[-1]
        elif tool in ("pg_dump", "pg_dumpall", "mysqldump"):
            for i, t in enumerate(toks):
                if t in ("-f", "--file") and i + 1 < len(toks):
                    out["dest"] = toks[i + 1]
            if not out["dest"] and ">" in cmd:
                out["dest"] = cmd.split(">", 1)[1].split()[0].strip()
    except Exception:  # noqa: BLE001
        pass
    return out


def _detect_cron() -> list[BackupJob]:
    jobs: list[BackupJob] = []
    for f in _CRON_FILES:
        if _is_file(f):
            jobs += _parse_cron_text(_text(f), f, has_user_field=True)
    for d in _CRON_DIRS:
        for p in _listing(d):
            if _is_file(p):
                jobs += _parse_cron_text(_text(p), str(p), has_user_field=True)
    rc, out = _run(["crontab", "-l"], timeout=10)
    if rc == 0:
        jobs += _parse_cron_text(out, "crontab(user)", has_user_field=False)
    for d in _CRON_PERIODIC:
        dp = Path(d)
        cadence = _SPECIAL_CADENCE.get(dp.name.split(".")[-1], DEFAULT_CADENCE_S)
        for p in _listing(dp):
            if not (_is_file(p) and os.access(p, os.R_OK)):
                continue
            tool, script, inner, wenv = _follow_wrapper(str(p))
            if tool:
                jobs.append(BackupJob(
                    name=f"{tool}:{p.name}", tool=tool, command=str(p),
                    origin=f"{d}/{p.name}", schedule=f"@{dp.name.split('.')[-1]}",
                    cadence_s=cadence, **_parse_src_dest(tool, inner, wenv)))
    return jobs


_TIMER_CADENCE = (("hourly", 3600.0), ("daily", 86400.0),
                  ("weekly", 7 * 86400.0), ("monthly", 30 * 86400.0))


def _timer_cadence(oncal: str) -> float:
    low = oncal.lower()
    for key, s in _TIMER_CADENCE:
        if key in low:
            return s
    if re.search(r"\*-\*-\* \d", oncal):      # a daily-style OnCalendar
        return 86400.0
    if "minutely" in low:
        return 3600.0
    return DEFAULT_CADENCE_S


def _detect_systemd(user: bool = False) -> list[BackupJob]:
    scope = ["--user"] if user else []
    jobs: list[BackupJob] = []
    rc, out = _run(["systemctl", *scope, "list-timers", "--all",
                    "--no-legend", "--no-pager"], timeout=15)
    if rc != 0:
        return jobs
    timer_names = [t for line in out.splitlines()
                   for t in line.split() if t.endswith(".timer")]
    for timer in sorted(set(timer_names)):
        svc = timer[:-6] + ".service"
        rc, props = _run(["systemctl", *scope, "show", svc,
                          "--property=ExecStart", "--no-pager"], timeout=10)
        if rc != 0:
            continue
        m = re.search(r"argv\[\]=([^;]+)", props)
        cmd = m.group(1).strip() if m else ""
        if not cmd:
            m = re.search(r"ExecStart=\{?\s*([^;}\n]+)", props)
            cmd = (m.group(1).strip() if m else "")
        if not cmd:
            continue
        tool = _tool_in_command(cmd)
        script, inner, wenv = "", "", {}
        if not tool:
            tool, script, inner, wenv = _follow_wrapper(cmd)
        if not tool:
            continue
        rc2, tprops = _run(["systemctl", *scope, "show", timer,
                            "--property=TimersCalendar", "--no-pager"], timeout=10)
        oncal = ""
        if rc2 == 0:
            m = re.search(r"OnCalendar=([^;}\n]+)", tprops)
            oncal = m.group(1).strip() if m else ""
        jobs.append(BackupJob(
            name=f"{tool}:{timer[:-6]}", tool=tool, command=cmd,
            origin=f"{'user:' if user else ''}{timer}"
                   + (f" → {script}" if script else ""),
            schedule=oncal or "timer", cadence_s=_timer_cadence(oncal),
            **_parse_src_dest(tool, inner or cmd, wenv)))
    return jobs


TM_PLIST = "/Library/Preferences/com.apple.TimeMachine.plist"


def parse_time_machine(prefs: dict, now: float | None = None) -> BackupJob | None:
    """Time Machine preferences → a BackupJob with its verdicts filled in (pure).

    Time Machine records, per destination, when snapshots completed and how the
    last attempt ended. That is everything L1 (did it run?) and L2 (did it
    succeed?) need, without mounting the backup disk.
    """
    dests = prefs.get("Destinations") or []
    if not dests:
        return None
    import datetime as _dt

    def _ts(v) -> float | None:
        if isinstance(v, _dt.datetime):
            if v.tzinfo is None:
                v = v.replace(tzinfo=_dt.timezone.utc)   # plist dates are UTC
            return v.timestamp()
        return None

    last, names, notes, failed = None, [], [], False
    for d in dests:
        if not isinstance(d, dict):
            continue
        names.append(str(d.get("LastKnownVolumeName") or d.get("DestinationID") or "destination"))
        for snap in d.get("SnapshotDates") or []:
            t = _ts(snap)
            if t and (last is None or t > last):
                last = t
        result = d.get("RESULT")
        if result not in (None, 0):
            failed = True
            why = "; ".join(str(m) for m in (d.get("MessageParameters") or [])[:2])
            notes.append(f"last attempt on {names[-1]} did not complete"
                         + (f" ({why})" if why else f" (result {result})"))
    auto = bool(prefs.get("AutoBackup", True))
    cadence = float(prefs.get("AutoBackupInterval") or 3600)
    job = BackupJob(
        name="timemachine:" + (names[0] if names else "backup"), tool="timemachine",
        command="Time Machine", origin=TM_PLIST,
        schedule=("automatic" if auto else "manual only"),
        cadence_s=max(cadence, 3600.0) if auto else 7 * 86400.0,
        source="/", dest=", ".join(names),
        last_run_ts=last, last_run_evidence="time-machine" if last else "")
    if last is None:
        job.integrity, job.integrity_note = "unknown", "no completed snapshot recorded"
    elif failed:
        # the newest *attempt* failed, but an older snapshot exists: stale, not corrupt
        job.integrity, job.integrity_note = "ok", "; ".join(notes)
    else:
        job.integrity, job.integrity_note = "ok", "last backup completed"
    if not auto:
        job.integrity_note = (job.integrity_note + " · automatic backups are OFF").strip(" ·")
    return job


def _detect_time_machine() -> list[BackupJob]:
    from . import platforms
    if not platforms.is_macos():
        return []
    try:
        import plistlib
        with open(TM_PLIST, "rb") as fh:
            prefs = plistlib.load(fh)
    except Exception:  # noqa: BLE001 — not configured, or needs Full Disk Access
        return []
    job = parse_time_machine(prefs) if isinstance(prefs, dict) else None
    return [job] if job else []


def detection_supported() -> bool:
    """Can wrench find backup jobs on this OS at all?

    "No jobs detected" is only a finding where detection actually looks. On
    Windows there is no detector yet, so the honest answer is "not checked" —
    not a warning that nothing protects the data.
    """
    from . import platforms
    return not platforms.is_windows()


def detect_jobs() -> list[BackupJob]:
    """Find backup jobs: crontabs, systemd timers, and Time Machine. Read-only."""
    jobs = (_detect_cron() + _detect_systemd(user=False) + _detect_systemd(user=True)
            + _detect_time_machine())
    seen: dict[str, BackupJob] = {}
    for j in jobs:                      # de-dupe by (tool, command)
        seen.setdefault(f"{j.tool}|{j.command}", j)
    return list(seen.values())


# ---- verification ladder ----------------------------------------------------


def _parse_systemd_ts(raw: str) -> float | None:
    raw = raw.strip()
    if not raw or raw == "n/a":
        return None
    try:
        import datetime
        s = re.sub(r"^\w{3} ", "", raw)           # drop day-of-week
        s = re.sub(r" [A-Z]{3,5}$", "", s)        # drop timezone name (local)
        return datetime.datetime.fromisoformat(s).timestamp()
    except Exception:  # noqa: BLE001
        return None


def _systemd_last_run(job: BackupJob) -> float | None:
    m = re.match(r"(user:)?(\S+\.timer)", job.origin)
    if not m:
        return None
    scope = ["--user"] if m.group(1) else []
    svc = m.group(2)[:-6] + ".service"
    rc, out = _run(["systemctl", *scope, "show", svc,
                    "--property=ExecMainExitTimestamp", "--no-pager"], timeout=10)
    if rc != 0:
        return None
    m2 = re.search(r"ExecMainExitTimestamp=(.*)", out)
    return _parse_systemd_ts(m2.group(1)) if m2 else None


# systemd's own catalog ids for how a unit ended: "<unit>: Deactivated
# successfully." and "<unit>: Failed with result '...'."
_UNIT_OK = "7ad2d189f7e94e70a38c781354912448"
_UNIT_BAD = "d9b373ed55a64feb8242e02dbe79a49c"


def _journal_last_end(job: BackupJob) -> tuple[float, bool, str] | None:
    """How the job's unit last ended, from the journal: (when, ok, message).

    systemd keeps a unit's last run in memory only, so a reboot empties
    ExecMainExitTimestamp and resets Result until the timer fires again. The
    journal does not forget. It needs journal access (group adm or
    systemd-journal, which an admin account usually has); None without it.
    """
    m = re.match(r"(user:)?(\S+\.timer)", job.origin or "")
    if not m:
        return None
    svc = m.group(2)[:-6] + ".service"
    scope, field = (["--user"], "USER_UNIT") if m.group(1) else ([], "UNIT")
    rc, out = _run(["journalctl", *scope, "-o", "json", "--no-pager", "-n", "1",
                    f"{field}={svc}", f"MESSAGE_ID={_UNIT_OK}",
                    f"MESSAGE_ID={_UNIT_BAD}"], timeout=15)
    if rc != 0:
        return None
    for line in reversed(out.splitlines()):
        try:
            entry = json.loads(line)
            ts = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, TypeError, KeyError):
            continue                # a hint line, or no entries
        return ts, entry.get("MESSAGE_ID") == _UNIT_OK, str(entry.get("MESSAGE") or "")[:160]
    return None


def _systemd_failed(job: BackupJob) -> str | None:
    """Why the job's last systemd run failed, or None.

    ExecMainExitTimestamp is set whether the run succeeded or not, so "it ran
    recently" proved nothing about a backup that fails every night.
    """
    m = re.match(r"(user:)?(\S+\.timer)", job.origin or "")
    if not m:
        return None
    scope = ["--user"] if m.group(1) else []
    svc = m.group(2)[:-6] + ".service"
    rc, out = _run(["systemctl", *scope, "show", svc,
                    "--property=Result,ExecMainStatus", "--no-pager"], timeout=10)
    if rc != 0:
        return None
    result = re.search(r"Result=(\S+)", out)
    status = re.search(r"ExecMainStatus=(\d+)", out)
    if result and result.group(1) not in ("success", ""):
        return (f"last run of {svc} ended with result={result.group(1)}"
                + (f", exit {status.group(1)}" if status else ""))
    if status and status.group(1) != "0":
        return f"last run of {svc} exited {status.group(1)}"
    end = _journal_last_end(job)    # a failure from before a reboot still counts
    if end and not end[1]:
        return f"last run of {svc} failed ({end[2] or 'journal'})"
    return None


# Where a repository shows that it was written, for one we may enter but not
# list. A borg (1.x) repository replaces index/hints files at its top level on
# every commit, so its own mtime moves; a restic repository's top level never
# changes after init, but snapshots/ does. Anything else: we cannot tell.
_MARKERS = {"restic": ("snapshots", "index")}


def _dest_mtime(job: BackupJob) -> float | None:
    dest = (job.dest or "").split("::")[0]
    if not dest or _is_remote(dest):
        return None
    st = _stat(dest)
    if st is None:                  # not there, or somewhere we may not look
        return None
    if not stat.S_ISDIR(st.st_mode):
        return st.st_mtime
    try:
        children = list(islice(Path(dest).iterdir(), 200))
    except (OSError, ValueError):   # visible, but we may not list it
        seen = [c.st_mtime for c in (_stat(Path(dest) / name)
                                     for name in _MARKERS.get(job.tool, ())) if c]
        if seen:
            return max(seen)
        return st.st_mtime if job.tool == "borg" else None
    return max([st.st_mtime] + [c.st_mtime for c in map(_stat, children) if c])


def check_freshness(job: BackupJob, now: float | None = None) -> None:
    """L1 — mutate job with last-run evidence + freshness verdict."""
    now = now or time.time()
    ts = None if job.last_run_evidence else _systemd_last_run(job)
    if job.last_run_evidence:
        pass          # the detector already supplied first-hand evidence
    elif ts:
        job.last_run_ts, job.last_run_evidence = ts, "systemd"
    else:
        end = _journal_last_end(job)
        ts = _dest_mtime(job)
        if end and end[1]:
            job.last_run_ts, job.last_run_evidence = end[0], "journal"
        elif ts:
            job.last_run_ts, job.last_run_evidence = ts, "dest-mtime"
    if job.last_run_ts is None:
        job.freshness = "unknown"
        job.hint = access_hint(job)
        return
    job.hint = ""
    age = now - job.last_run_ts
    job.freshness = "fresh" if age <= job.cadence_s * _STALE_FACTOR else "stale"


def check_integrity(job: BackupJob, timeout: int = 30) -> None:
    """L2 — cheap, read-only repository sanity. Mutates the job. Never raises."""
    try:
        if job.tool == "timemachine":
            return          # verdict came from Time Machine's own records
        failed = _systemd_failed(job)
        if failed:
            job.integrity, job.integrity_note = "failed", failed
            return
        if job.tool == "borg":
            repo = (job.dest or "").split("::")[0]
            if not repo:
                job.integrity, job.integrity_note = "unknown", "repo path not parsed"
                return
            if not _is_remote(repo) and _closed(repo, read=True):
                # borg would call this "does not exist"; all we know is that
                # we may not look, which is not a failed backup
                job.integrity, job.integrity_note = "locked", f"repo {_CLOSED_NOTE}"
                return
            rc, out = _run(["borg", "list", "--short", "--last", "1", repo],
                           timeout=timeout,
                           env={"BORG_RELOCATED_REPO_ACCESS_IS_OK": "yes"})
            if rc == 0 and out.strip():
                job.integrity = "ok"
                job.integrity_note = f"latest archive: {out.strip().splitlines()[-1]}"
            elif rc == 0:
                job.integrity, job.integrity_note = "failed", "repository has no archives"
            elif ("passphrase" in out.lower() or "passcommand" in out.lower()
                  or "acquire the lock" in out.lower()
                  or "permission denied" in out.lower()):
                job.integrity, job.integrity_note = \
                    "locked", "repo not readable from here (lock/permissions — check skipped)"
            else:
                job.integrity, job.integrity_note = "failed", out.strip()[:160]
        elif job.tool == "restic":
            repo = job.dest
            if not repo:
                job.integrity, job.integrity_note = "unknown", "repo not parsed"
                return
            if not _is_remote(repo) and _closed(repo, read=True):
                job.integrity, job.integrity_note = "locked", f"repo {_CLOSED_NOTE}"
                return
            rc, out = _run(["restic", "-r", repo, "snapshots",
                            "--latest", "1", "--no-lock"], timeout=timeout)
            if rc == 0:
                job.integrity, job.integrity_note = "ok", "snapshots listable"
            elif "password" in out.lower():
                job.integrity, job.integrity_note = \
                    "locked", "repo needs a password (read check skipped)"
            else:
                job.integrity, job.integrity_note = "failed", out.strip()[:160]
        elif job.tool in ("pg_dump", "pg_dumpall", "mysqldump"):
            st = _stat(job.dest) if job.dest else None
            if st is not None and st.st_size > 0:
                job.integrity = "ok"
                job.integrity_note = f"dump present, {st.st_size} bytes"
            elif st is not None:
                job.integrity, job.integrity_note = "failed", "dump file is EMPTY"
            elif job.dest and _closed(job.dest):
                job.integrity, job.integrity_note = "locked", f"dump {_CLOSED_NOTE}"
            else:
                job.integrity, job.integrity_note = "unknown", "dump path not found/parsed"
        elif job.tool == "rsync":
            if job.dest and ("::" in job.dest or _is_remote(job.dest)):
                job.integrity, job.integrity_note = \
                    "skipped", "remote destination (read check skipped)"
                return
            if job.dest and _stat(job.dest) is not None:
                job.integrity, job.integrity_note = "ok", "destination present"
            elif job.dest and _closed(job.dest):
                job.integrity, job.integrity_note = \
                    "locked", f"destination {_CLOSED_NOTE}"
            else:
                job.integrity, job.integrity_note = "unknown", "destination not found/parsed"
        else:
            job.integrity, job.integrity_note = "skipped", f"no cheap check for {job.tool}"
    except Exception as e:  # noqa: BLE001
        job.integrity, job.integrity_note = "unknown", str(e)[:160]


def restore_test(job: BackupJob, timeout: int = 120) -> None:
    """L3 — consent-gated sample restore proof. Read-only variants only."""
    try:
        repo = (job.dest or "").split("::")[0]
        if job.tool in ("borg", "restic") and repo and not _is_remote(repo) \
                and _closed(repo, read=True):
            return          # we may not read it: no proof either way, so not-run
        if job.tool == "borg":
            rc, out = _run(["borg", "list", "--short", "--last", "1", repo],
                           timeout=30)
            if rc != 0 or not out.strip():
                job.restore_test = "failed"
                return
            archive = out.strip().splitlines()[-1]
            rc, _ = _run(["borg", "extract", "--dry-run", f"{repo}::{archive}"],
                         timeout=timeout)
            job.restore_test = "ok" if rc == 0 else "failed"
        elif job.tool == "restic":
            rc, _ = _run(["restic", "-r", job.dest, "check", "--no-lock"],
                         timeout=timeout)
            job.restore_test = "ok" if rc == 0 else "failed"
        else:
            job.restore_test = "unsupported"
    except Exception:  # noqa: BLE001
        job.restore_test = "failed"


# ---- report / patrol / notifications ---------------------------------------


def job_severity(job) -> str:
    """Severity ladder for one job (works on BackupJob or adapter)."""
    if job.integrity == "failed":
        return "critical"
    if job.freshness == "stale":
        return "warning"
    if job.freshness == "unknown" and job.integrity in ("unknown", "locked"):
        return "warning"            # nothing about this backup could be checked
    if job.integrity == "locked":
        return "info"
    return "none"


def job_severity_dict(j: dict) -> str:
    class _J:
        freshness = j.get("freshness", "unknown")
        integrity = j.get("integrity", "unknown")
    return job_severity(_J)


def scan(cfg=None, store=None, persist: bool = True, on_step=None) -> dict:
    """Full detection + L1 + L2 sweep. Returns the report dict."""
    def step(msg: str) -> None:
        if on_step:
            on_step(msg)
    step("detecting backup jobs...")
    jobs = detect_jobs()
    now = time.time()
    for j in jobs:
        step(f"verifying {j.name}...")
        check_freshness(j, now)
        check_integrity(j)
    sev_counts: dict[str, int] = {}
    worst = "none"
    for j in jobs:
        s = job_severity(j)
        sev_counts[s] = sev_counts.get(s, 0) + 1
        if _SEV_RANK[s] > _SEV_RANK[worst]:
            worst = s
    report = {
        "ts": now,
        "jobs": [j.as_dict() for j in jobs],
        "count": len(jobs),
        "severity_counts": sev_counts,
        "worst": worst if jobs else ("warning" if detection_supported() else "none"),
        "no_jobs": (not jobs) and detection_supported(),
        "unsupported": not detection_supported(),
    }
    if store is not None and persist:
        store.add_snapshot(BACKUPS_KIND, report)
    return report


def notify_scan(cfg, report: dict, store=None) -> dict | None:
    """Fan a scan's worst finding out through the notification sinks."""
    from .notifications import emit_event
    if report.get("no_jobs"):
        # this is a standing condition, not an event: say it once a day, not
        # every time the hourly scan cache expires
        if store is not None:
            if store.cache_get("backups_nojobs_notified", 86400) is not None:
                return None
            store.cache_put("backups_nojobs_notified", {"ts": time.time()})
        return emit_event(cfg, "backups", "warning",
                          "no backup jobs detected on this box — nothing is "
                          "protecting this data (run `wrench backups`)")
    worst = report.get("worst", "none")
    if worst == "none":
        return None
    bad = [j for j in report["jobs"] if job_severity_dict(j) == worst]
    names = ", ".join(j["name"] for j in bad[:4])
    return emit_event(cfg, "backups", worst,
                      f"backup verification: {len(bad)} job(s) at {worst} — {names}")


def patrol_findings(cfg, store, cadence_s: int = 3600) -> list[dict]:
    """Cached scan for the patrol: findings list, never raises."""
    try:
        cached = store.last_snapshot(BACKUPS_KIND)
        if cached and time.time() - cached[0] < cadence_s:
            report = cached[1]
        else:
            report = scan(cfg, store, persist=True)
            notify_scan(cfg, report, store)
        out = []
        if report.get("no_jobs"):
            out.append({"severity": "warning", "area": "backups",
                        "summary": "no backup jobs detected on this box"})
        for j in report.get("jobs", []):
            sev = job_severity_dict(j)
            if sev == "none":
                continue
            note = f" ({j['integrity_note']})" if j.get("integrity_note") else ""
            out.append({"severity": sev, "area": "backups",
                        "summary": f"{j['name']}: freshness={j['freshness']}, "
                                   f"integrity={j['integrity']}{note}"})
        return out
    except Exception:  # noqa: BLE001
        return []


def patrol_summary_line(cfg, store, cadence_s: int = 3600) -> str:
    try:
        cached = store.last_snapshot(BACKUPS_KIND)
        report = cached[1] if cached and time.time() - cached[0] < cadence_s \
            else scan(cfg, store, persist=True)
        if report.get("no_jobs"):
            return "backups: NO backup jobs detected"
        fresh = sum(1 for j in report["jobs"] if j["freshness"] == "fresh")
        return (f"backups: {report['count']} job(s) tracked, {fresh} fresh, "
                f"worst={report.get('worst', 'none')}")
    except Exception:  # noqa: BLE001
        return "backups: check unavailable"


def narration_lines(report: dict) -> list[str]:
    """Flatten a report into briefing lines for the brain narration."""
    if report.get("no_jobs"):
        return ["No backup jobs were detected on this machine at all."]
    lines = []
    for j in report.get("jobs", []):
        age = j.get("age_s")
        age_h = f"{age / 3600:.1f}h ago" if age is not None else "never seen"
        note = f" — {j['integrity_note']}" if j.get("integrity_note") else ""
        hint = f" — not verified: {j['hint']}" if j.get("hint") else ""
        lines.append(f"{j['name']} ({j['tool']}, {j['origin']}): "
                     f"schedule={j['schedule'] or '?'}, last run {age_h} "
                     f"[{j['last_run_evidence'] or 'no evidence'}], "
                     f"freshness={j['freshness']}, integrity={j['integrity']}{note}{hint}")
    return lines
