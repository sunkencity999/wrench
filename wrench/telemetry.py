"""Hub telemetry — one event feed for the security team's tools.

A hub already knows what every machine reports. This module turns that into
an append-only stream of events a SIEM can take in, two ways:

* **pull** — ``GET /api/v1/events?since=<cursor>`` on the hub, authenticated
  by an API key the hub's admin creates (``wrench telemetry key create``, or
  the fleet console). Resumable: each event has an ``id``; pass the last one
  back as ``since``.
* **push** — the hub forwards the same events to Splunk's HTTP Event
  Collector, to CrowdStrike Falcon Next-Gen SIEM / LogScale (also an HEC
  endpoint), or to any URL as JSON lines. At-least-once: a destination's
  cursor only moves after it answers 2xx.

Where the events come from
--------------------------
Each node adds a ``detail`` section to its report (``[telemetry] detail``,
on by default): every finding wrench holds for that machine, as items of
``{cat, key, severity, text, attrs}`` — security findings, listening ports,
local accounts, scheduled jobs, certificates, backup jobs, known
vulnerabilities, end-of-life software, failed hardening checks, forecast
incidents, drift (what changed) and wrench's own audit records. It is built
from scans wrench has already run; reporting never triggers one.

The hub compares each report with the one before and records the
*difference*: ``finding.opened``, ``finding.changed`` (severity moved),
``finding.cleared``; drift and audit items once each; plus ``node.*`` events
for registration, status changes, version changes, silence and recovery, and
a ``node.report`` heartbeat carrying the gauges and the health score.

A node is an authenticated peer, not a trusted one: everything it sends is
type-checked and size-bounded before it is stored or forwarded.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import platform
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_ID = "wrench.event.v1"
API_ROOT = "/api/v1"
EVENTS_PATH = API_ROOT + "/events"
NODES_PATH = API_ROOT + "/nodes"
KEY_PREFIX = "wrk_"

MAX_ITEMS = 400                 # per report, all categories together
MAX_PER_CATEGORY = 100
MAX_TEXT = 300
MAX_KEY = 200
MAX_ATTRS_BYTES = 900
NODE_DETAIL_BYTES = 384 * 1024  # a node trims its detail to fit under this
DEFAULT_RETENTION_DAYS = 30
MAX_PAGE = 5000
DEFAULT_PAGE = 1000
FORWARD_INTERVAL_S = 15
FORWARD_BATCH = 200
FORWARD_TIMEOUT_S = 15
LOCAL_KEY = "\x00local"         # fleet_detail row for the hub's own machine

#: items that describe a state (open until they go away) …
STATE_CATEGORIES = ("patrol", "security", "listener", "account", "scheduled_job", "certificate",
                    "backup", "vulnerability", "end_of_life", "compliance", "forecast", "update")
#: … and items that are events in themselves (reported once)
EVENT_CATEGORIES = ("drift", "audit")
EVENT_TYPE_OF = {"drift": "change.observed", "audit": "audit.recorded"}

SEVERITIES = ("info", "warning", "error", "critical")
_SEV_RANK = {"info": 0, "warning": 1, "error": 2, "critical": 3}
_SEV_ALIAS = {"ok": "info", "none": "info", "recommendation": "info", "low": "info",
              "medium": "warning", "moderate": "warning", "high": "warning", "attention": "warning"}
_CAT_RE = re.compile(r"^[a-z][a-z0-9_]{0,23}$")


def norm_severity(sev) -> str:
    s = str(sev or "info").strip().lower()
    s = _SEV_ALIAS.get(s, s)
    return s if s in _SEV_RANK else "info"


# ---------------------------------------------------------------- settings
@dataclass
class Settings:
    detail: bool = True                       # node: send the full item list to the hub
    retention_days: int = DEFAULT_RETENTION_DAYS   # hub: how long events are kept
    reports: bool = True                      # hub: record a node.report event per report


def _section(cfg_or_raw) -> dict:
    raw = cfg_or_raw if isinstance(cfg_or_raw, dict) else (getattr(cfg_or_raw, "raw", None) or {})
    sec = raw.get("telemetry", {}) if isinstance(raw, dict) else {}
    return sec if isinstance(sec, dict) else {}


def settings_from(cfg) -> Settings:
    sec = _section(cfg)
    try:
        days = int(sec.get("retention_days", DEFAULT_RETENTION_DAYS))
    except (TypeError, ValueError):
        days = DEFAULT_RETENTION_DAYS
    return Settings(detail=bool(sec.get("detail", True)),
                    retention_days=max(1, min(days, 3650)),
                    reports=bool(sec.get("reports", True)))


# ------------------------------------------------- node side: collect detail
def _scalar(v, n: int = 200):
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return v if v == v and abs(v) != float("inf") else None
    return str(v)[:n]


def clean_attrs(attrs, max_bytes: int = MAX_ATTRS_BYTES) -> dict:
    """A small, flat map of scalars (lists of scalars are kept, one level of
    dict is flattened as ``a.b``). Anything else is dropped; so is whatever
    would push the map past ``max_bytes``."""
    out: dict = {}
    if not isinstance(attrs, dict):
        return out
    size = 2

    def put(k: str, v) -> None:
        nonlocal size
        if v is None or v == "" or len(out) >= 40:
            return
        cost = len(json.dumps({k: v}, default=str))
        if size + cost > max_bytes:
            return
        out[k] = v
        size += cost

    for k, v in list(attrs.items())[:60]:
        k = str(k)[:40]
        if isinstance(v, dict):
            for k2, v2 in list(v.items())[:12]:
                if not isinstance(v2, (dict, list)):
                    put(f"{k}.{str(k2)[:40]}", _scalar(v2))
        elif isinstance(v, (list, tuple)):
            vals = [_scalar(x, 80) for x in list(v)[:12] if not isinstance(x, (dict, list))]
            put(k, [x for x in vals if x is not None])
        else:
            put(k, _scalar(v))
    return out


def make_item(cat: str, key, severity, text, attrs=None, ts=None) -> dict:
    item = {"cat": cat, "key": str(key)[:MAX_KEY], "severity": norm_severity(severity),
            "text": " ".join(str(text or "").split())[:MAX_TEXT]}
    a = clean_attrs(attrs)
    if a:
        item["attrs"] = a
    if ts is not None:
        try:
            item["ts"] = round(float(ts), 3)
        except (TypeError, ValueError):
            pass
    return item


def _digest(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()[:12]


def _audit_tail(data_dir, max_bytes: int = 256 * 1024) -> list[dict]:
    """The newest audit records, read from the end of the file (never the whole
    chain: a long-lived box has a long one)."""
    from . import audit
    p = audit.audit_path(data_dir)
    try:
        size = p.stat().st_size
        with open(p, "rb") as f:
            f.seek(max(0, size - max_bytes))
            raw = f.read()
    except OSError:
        return []
    lines = raw.decode("utf-8", "replace").splitlines()
    if size > max_bytes:
        lines = lines[1:]                     # the first line is probably cut in half
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("hash"):
            out.append(rec)
    return out


def collect_detail(cfg, store, now: float | None = None) -> list[dict]:
    """Everything wrench currently knows about this machine, as items.

    Reads cached scan results only. Each source is independent: one that is
    missing or malformed contributes nothing and breaks nothing."""
    now = now if now is not None else time.time()
    items: list[dict] = []

    def source(fn) -> None:
        try:
            got = list(fn() or [])
        except Exception:  # noqa: BLE001 — telemetry never breaks a report
            return
        got.sort(key=lambda i: -_SEV_RANK[i["severity"]])
        items.extend(got[:MAX_PER_CATEGORY])

    def patrol():
        p = (store.recent_patrols(1) or [None])[0]
        for f in (p or {}).get("findings") or []:
            sev = str(f.get("severity") or "info").lower()
            if sev != "recommendation" and f.get("text"):
                yield make_item("patrol", _digest(f["text"]), sev, f["text"],
                                {"patrol_status": p.get("status"), "model": p.get("model")},
                                ts=p.get("ts"))

    def security():
        from .security import LASTSCAN_KIND
        snap = store.last_snapshot(LASTSCAN_KIND)
        for f in (snap[1].get("findings") if snap else None) or []:
            title = f.get("title") or ""
            yield make_item("security", f"{f.get('category', '')}:{title}", f.get("severity"),
                            title, {"area": f.get("category"), "detail": f.get("detail"),
                                    **(f.get("meta") if isinstance(f.get("meta"), dict) else {})},
                            ts=snap[0])

    def inventory(kind: str, cat: str, label: str):
        def run():
            snap = store.last_snapshot(kind)
            data = snap[1] if snap else None
            if not isinstance(data, dict):
                return
            for k, v in data.items():
                attrs = {"value": v} if not isinstance(v, dict) else v
                if cat == "listener":
                    proto, _, port = str(k).partition("/")
                    attrs = {"proto": proto, "port": port, "process": v}
                    text = f"listening on {k}" + (f" ({v})" if v else "")
                else:
                    text = f"{label}: {k}"
                yield make_item(cat, k, "info", text, attrs, ts=snap[0])
        return run

    def certificates():
        for c in store.recent_certs():
            days = c.get("days_left")
            name = c.get("subject") or c.get("path") or "certificate"
            if c.get("error"):
                sev, text = "warning", f"certificate {name} could not be read: {c['error']}"
            elif days is None:
                continue
            else:
                sev = "critical" if days <= 7 else "warning" if days <= 14 else "info"
                text = (f"certificate {name} EXPIRED {abs(int(days))}d ago" if days < 0
                        else f"certificate {name} expires in {int(days)}d")
            yield make_item("certificate", c.get("path") or name, sev, text,
                            {k: c.get(k) for k in ("path", "source", "subject", "issuer", "serial",
                                                   "not_after", "days_left", "key_type", "key_bits",
                                                   "sig_algo", "self_signed", "sans")})

    def backups():
        from .backups import BACKUPS_KIND, job_severity_dict
        snap = store.last_snapshot(BACKUPS_KIND)
        rep = snap[1] if snap else {}
        if rep.get("no_jobs"):
            yield make_item("backup", "none", "warning", "backups: no backup jobs found", ts=snap[0])
        for j in rep.get("jobs") or []:
            sev = job_severity_dict(j)
            yield make_item("backup", j.get("name") or "job", sev,
                            f"backups: {j.get('name')} — {j.get('freshness', 'unknown')}, "
                            f"integrity {j.get('integrity', 'unknown')}",
                            {k: j.get(k) for k in ("tool", "origin", "schedule", "dest", "freshness",
                                                   "integrity", "integrity_note", "last_run_ts",
                                                   "age_s", "restore_test")}, ts=snap[0])

    def webintel():
        res = store.cache_get("webintel_scan", float("inf")) or {}
        for v in res.get("vulns") or []:
            vid = v.get("vuln_id") or (v.get("aliases") or ["?"])[0]
            yield make_item("vulnerability", f"{v.get('package')}:{vid}", v.get("severity"),
                            f"{v.get('package')} {v.get('version')}: {vid}"
                            + (f" — {v['summary']}" if v.get("summary") else ""),
                            {k: v.get(k) for k in ("package", "version", "vuln_id", "aliases",
                                                   "severity", "cvss", "fixed", "ecosystem")},
                            ts=res.get("ts"))
        for e in res.get("eol") or []:
            if e.get("is_eol"):
                yield make_item("end_of_life", e.get("label") or "?", "warning",
                                f"end of life: {e.get('label')}",
                                {k: e.get(k) for k in ("product", "cycle", "eol")}, ts=res.get("ts"))

    def compliance():
        from .comply import SCAN_KIND
        snap = store.last_snapshot(SCAN_KIND)
        for f in (snap[1].get("fails") if snap else None) or []:
            rule = str(f.get("severity") or "").lower()
            sev = "critical" if rule == "critical" else "info" if rule == "low" else "warning"
            yield make_item("compliance", f.get("id") or f.get("title"), sev,
                            f"compliance check failed — expected: {f.get('title')}",
                            {"rule_id": f.get("id"), "rule_severity": rule}, ts=snap[0])

    def forecast():
        from .forecast import FORECAST_KIND
        snap = store.last_snapshot(FORECAST_KIND)
        for i in (snap[1].get("incidents") if snap else None) or []:
            if norm_severity(i.get("severity")) == "info" and i.get("eta_days") is None:
                continue                      # a flat line is not an incident
            eta = i.get("eta_days")
            yield make_item("forecast", f"{i.get('kind')}:{i.get('resource')}", i.get("severity"),
                            i.get("detail") or (f"{i.get('kind')} {i.get('resource')} crosses its "
                                                f"limit in ~{eta:.0f}d" if eta is not None
                                                else f"{i.get('kind')} {i.get('resource')}"),
                            {k: i.get(k) for k in ("kind", "resource", "metric", "current", "unit",
                                                   "threshold", "growth_per_day", "eta_days",
                                                   "eta_date", "confidence")}, ts=snap[0])

    def drift():
        for d in store.recent_diffs(3 * 86400):
            changes = d.get("details")
            if isinstance(changes, str):
                try:
                    changes = json.loads(changes)
                except ValueError:
                    changes = None
            if not isinstance(changes, list) or not changes:
                changes = [d.get("summary") or ""]
            for c in changes[:40]:
                if c:
                    yield make_item("drift", f"{d.get('kind')}:{int(d.get('ts') or 0)}:{_digest(c)}",
                                    "info", f"drift [{d.get('kind')}]: {c}",
                                    {"area": d.get("kind")}, ts=d.get("ts"))

    def audit_records():
        for rec in _audit_tail(cfg.data_dir)[-60:]:
            ts = rec.get("ts")
            if not isinstance(ts, (int, float)) or ts < now - 3 * 86400:
                continue
            detail = rec.get("detail")
            yield make_item("audit", str(rec.get("hash"))[:16], "info",
                            f"audit: {rec.get('kind')}",
                            {"action": rec.get("kind"), "actor": rec.get("actor"),
                             **(detail if isinstance(detail, dict) else {"detail": detail})}, ts=ts)

    def update_state():
        from . import update
        res = update.cached(store) or {}
        if res.get("update_available"):
            yield make_item("update", "wrench", "info", update.summary_line(res),
                            {k: res.get(k) for k in ("current", "latest", "behind")})

    for fn in (patrol, security, inventory("ports", "listener", "port"),
               inventory("users", "account", "account"),
               inventory("cron", "scheduled_job", "scheduled job"),
               certificates, backups, webintel, compliance, forecast, drift, audit_records,
               update_state):
        source(fn)
    items.sort(key=lambda i: -_SEV_RANK[i["severity"]])
    return items[:MAX_ITEMS]


def attach_detail(cfg, store, report: dict, now: float | None = None,
                  max_bytes: int = NODE_DETAIL_BYTES) -> dict:
    """Add ``report["detail"]`` (unless switched off), trimmed to fit the hub's
    size limit: the least severe items go first."""
    if not settings_from(cfg).detail:
        return report
    items = collect_detail(cfg, store, now)
    while items and len(json.dumps(items, separators=(",", ":"))) > max_bytes:
        items = items[: max(0, len(items) * 3 // 4)]
    report["detail"] = {"v": 1, "items": items}
    return report


# ------------------------------------------------------ hub side: sanitize
def sanitize_detail(detail) -> list[dict] | None:
    """Items the hub will store and forward, or None when the node sent no
    ``detail`` section (an older wrench, or ``detail = false``)."""
    if not isinstance(detail, dict) or not isinstance(detail.get("items"), list):
        return None
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in detail["items"][: MAX_ITEMS * 2]:
        if not isinstance(raw, dict):
            continue
        cat = str(raw.get("cat") or "")
        key = str(raw.get("key") or "")[:MAX_KEY]
        if not _CAT_RE.match(cat) or not key or (cat, key) in seen:
            continue
        seen.add((cat, key))
        out.append(make_item(cat, key, raw.get("severity"), raw.get("text"),
                             raw.get("attrs"), raw.get("ts")))
        if len(out) >= MAX_ITEMS:
            break
    return out


def items_from_findings(findings) -> list[dict]:
    """The best a hub can do for a node that sends no detail."""
    return [make_item("patrol", _digest(f.get("text") or ""), f.get("severity"), f.get("text"))
            for f in (findings or []) if isinstance(f, dict) and f.get("text")]


# ------------------------------------------------------------- hub: events
def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + \
        f"{int((ts % 1) * 1000):03d}Z"


def node_ref(row: dict, local: bool = False) -> dict:
    meta = row.get("meta") or {}
    ref = {"id": row.get("node_id"), "hostname": row.get("hostname") or row.get("node_id"),
           "os": meta.get("os"), "os_label": meta.get("os_label"), "arch": meta.get("arch"),
           "tags": meta.get("tags") or [], "wrench_version": row.get("wrench_version"),
           "commit": meta.get("commit"), "policy_tier": meta.get("policy_tier")}
    if local:
        ref["local"] = True
    return {k: v for k, v in ref.items() if v not in (None, "")}


def emit(store, etype: str, node: dict, severity: str = "info", category: str = "",
         key: str = "", message: str = "", attrs: dict | None = None,
         observed_ts: float | None = None, initial: bool = False,
         now: float | None = None) -> None:
    now = now if now is not None else time.time()
    sev = norm_severity(severity)
    body: dict = {"schema": SCHEMA_ID, "time": _iso(now), "ts": round(now, 3), "type": etype,
                  "severity": sev, "severity_id": _SEV_RANK[sev], "message": message[:400],
                  "node": node}
    if category:
        body["category"] = category
    if key:
        body["key"] = key
    if attrs:
        body["attrs"] = attrs
    if observed_ts is not None:
        body["observed_ts"] = round(float(observed_ts), 3)
    if initial:
        body["initial"] = True                # part of a machine's first inventory, not a change
    store.db.execute(
        "INSERT INTO fleet_events (ts, node_id, type, category, severity, body) VALUES (?,?,?,?,?,?)",
        (now, str(node.get("id") or ""), etype, category, sev,
         json.dumps(body, separators=(",", ":"), ensure_ascii=False)))
    store.db.commit()


def _load_state(store, node_key: str) -> dict | None:
    row = store.db.execute("SELECT items FROM fleet_detail WHERE node_id=?", (node_key,)).fetchone()
    if not row:
        return None
    try:
        state = json.loads(row[0])
    except ValueError:
        return None
    return state if isinstance(state, dict) and isinstance(state.get("items"), dict) else None


def _save_state(store, node_key: str, state: dict, now: float) -> None:
    store.db.execute(
        "INSERT INTO fleet_detail (node_id, ts, items) VALUES (?,?,?) "
        "ON CONFLICT(node_id) DO UPDATE SET ts=excluded.ts, items=excluded.items",
        (node_key, now, json.dumps(state, separators=(",", ":"), ensure_ascii=False)))
    store.db.commit()


def _report_attrs(row: dict, items: list[dict]) -> dict:
    meta, g = row.get("meta") or {}, row.get("gauges") or {}
    attrs = {"status": row.get("status"), "worst_severity": row.get("worst_severity"),
             "summary": row.get("summary"), "score": meta.get("score"), "grade": meta.get("grade"),
             "pillars": meta.get("pillars"), "uptime_s": meta.get("uptime_s"),
             "mem_total_gb": meta.get("mem_total_gb"), "brain": meta.get("brain"),
             "cadence_s": row.get("cadence_s"), "gauges": g,
             "open": {s: sum(1 for i in items if i["severity"] == s
                             and i["cat"] not in EVENT_CATEGORIES) for s in SEVERITIES}}
    return {k: v for k, v in attrs.items() if v not in (None, "", {})}


def on_report(store, cfg, row: dict, items: list[dict] | None, registered: bool,
              now: float | None = None, local: bool = False) -> int:
    """Record what one accepted report changed. Returns the number of events.

    ``row`` is the node as the hub now holds it; ``items`` its sanitized detail
    (None when the node sent none). Never raises: telemetry must not be able
    to make the hub refuse a report."""
    try:
        return _on_report(store, cfg, row, items, registered, now, local)
    except Exception:  # noqa: BLE001
        return 0


def _on_report(store, cfg, row, items, registered, now, local) -> int:
    now = now if now is not None else time.time()
    st = settings_from(cfg)
    node = node_ref(row, local)
    node_key = LOCAL_KEY if local else str(row["node_id"])
    if items is None:
        items = items_from_findings(row.get("findings"))
    prev = _load_state(store, node_key)
    count = 0

    def ev(*a, **kw) -> None:
        nonlocal count
        emit(store, *a, now=now, observed_ts=row.get("report_ts"), **kw)
        count += 1

    meta = row.get("meta") or {}
    version = f"{row.get('wrench_version') or ''} {meta.get('commit') or ''}".strip()
    if registered and not local:
        ev("node.registered", node, "info", message=f"{node['id']} joined the fleet")
    if prev:
        if prev.get("status") != row.get("status"):
            worse = {"ok": 0, "attention": 1, "critical": 2}.get(row.get("status"), 1)
            ev("node.status", node, ("info", "warning", "critical")[worse],
               message=f"{node['id']} went from {prev.get('status') or '?'} to {row.get('status')}",
               attrs={"from": prev.get("status"), "to": row.get("status"),
                      "summary": row.get("summary")})
        if prev.get("version") and prev["version"] != version:
            ev("node.version", node, "info",
               message=f"{node['id']} now runs wrench {version}",
               attrs={"from": prev["version"], "to": version})
    if st.reports:
        ev("node.report", node, norm_severity(row.get("worst_severity")),
           message=row.get("summary") or "report", attrs=_report_attrs(row, items))

    old = prev["items"] if prev else {}
    new = {f"{i['cat']}\x1f{i['key']}": i for i in items}
    first = prev is None
    for ident, i in new.items():
        o = old.get(ident)
        common = {"category": i["cat"], "key": i["key"], "message": i["text"]}
        attrs = dict(i.get("attrs") or {})
        if i.get("ts") is not None:
            attrs["item_ts"] = i["ts"]
        if i["cat"] in EVENT_CATEGORIES:
            if o is None:
                ev(EVENT_TYPE_OF[i["cat"]], node, i["severity"], attrs=attrs or None,
                   initial=first, **common)
        elif o is None:
            ev("finding.opened", node, i["severity"], attrs=attrs or None, initial=first, **common)
        elif o.get("severity") != i["severity"]:
            attrs["previous_severity"] = o.get("severity")
            ev("finding.changed", node, i["severity"], attrs=attrs, **common)
    for ident, o in old.items():
        if ident not in new and o.get("cat") not in EVENT_CATEGORIES:
            ev("finding.cleared", node, "info", category=o.get("cat") or "", key=o.get("key") or "",
               message=o.get("text") or "",
               attrs={"previous_severity": o.get("severity"), **(o.get("attrs") or {})})
    _save_state(store, node_key, {"status": row.get("status"), "version": version,
                                  "items": new}, now)
    return count


def on_silent(store, state: dict, silent: bool, message: str, now: float | None = None) -> None:
    try:
        emit(store, "node.silent" if silent else "node.recovered", node_ref(state),
             "critical" if silent else "info", message=message,
             attrs={"age_s": state.get("age_s"),
                    "expected_every_s": state.get("effective_cadence_s")}, now=now)
    except Exception:  # noqa: BLE001
        pass


def on_forget(store, row: dict | None, node_id: str, now: float | None = None) -> None:
    try:
        store.db.execute("DELETE FROM fleet_detail WHERE node_id=?", (node_id,))
        emit(store, "node.forgotten", node_ref(row or {"node_id": node_id}), "info",
             message=f"{node_id} was retired from the fleet", now=now)
    except Exception:  # noqa: BLE001
        pass


def on_local_patrol(cfg, store, now: float | None = None) -> int:
    """The hub is a machine too: after its own patrol, record its events."""
    try:
        from . import fleet
        st = fleet.settings_from(cfg)
        now = now if now is not None else time.time()
        rep = fleet.build_report(cfg, store, st, now=now)
        if store.get_fleet_node(rep["node_id"]):
            return 0                          # it reports to itself: already covered
        row = {"node_id": rep["node_id"], "hostname": rep["hostname"], "status": rep["status"],
               "worst_severity": rep["worst_severity"], "summary": rep["summary"],
               "cadence_s": rep["cadence_s"], "wrench_version": rep["wrench_version"],
               "findings": rep["findings"], "gauges": fleet.sanitize_gauges(rep["gauges"]),
               "meta": fleet.sanitize_meta(rep["meta"]), "report_ts": rep["ts"]}
        return on_report(store, cfg, row, sanitize_detail(rep.get("detail")), False, now, local=True)
    except Exception:  # noqa: BLE001
        return 0


# ---------------------------------------------------------- hub: reading
def read_events(store, since: int = 0, limit: int = DEFAULT_PAGE, node: str = "",
                types: list[str] | None = None, category: str = "",
                min_severity: str = "") -> tuple[list[dict], int, bool]:
    """(events, cursor, more). ``cursor`` is what to pass as ``since`` next time."""
    limit = max(1, min(int(limit or DEFAULT_PAGE), MAX_PAGE))
    where, args = ["id > ?"], [int(since)]
    if node:
        where.append("node_id = ?")
        args.append(node)
    if category:
        where.append("category = ?")
        args.append(category)
    if types:
        parts = []
        for t in types[:12]:
            if t.endswith("*"):
                parts.append("type LIKE ? ESCAPE '\\'")
                args.append(t[:-1].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
            else:
                parts.append("type = ?")
                args.append(t)
        where.append("(" + " OR ".join(parts) + ")")
    if min_severity:
        floor = _SEV_RANK[norm_severity(min_severity)]
        keep = [s for s in SEVERITIES if _SEV_RANK[s] >= floor]
        where.append("severity IN (" + ",".join("?" * len(keep)) + ")")
        args += keep
    rows = store.db.execute(
        f"SELECT id, body FROM fleet_events WHERE {' AND '.join(where)} ORDER BY id LIMIT ?",
        (*args, limit + 1)).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    events = []
    for rid, body in rows:
        try:
            ev = json.loads(body)
        except ValueError:
            continue
        events.append({"id": rid, **ev})
    if more:
        cursor = rows[-1][0]
    else:                                     # nothing left: skip past what the filters hid
        top = store.db.execute("SELECT MAX(id) FROM fleet_events").fetchone()[0]
        cursor = max(int(since), int(top or 0))
    return events, cursor, more


def stats(store) -> dict:
    n, lo, hi, oldest, newest = store.db.execute(
        "SELECT COUNT(*), MIN(id), MAX(id), MIN(ts), MAX(ts) FROM fleet_events").fetchone()
    return {"count": n or 0, "first_id": lo, "last_id": hi or 0, "oldest_ts": oldest,
            "newest_ts": newest}


def prune(store, retention_days: int, now: float | None = None) -> int:
    now = now if now is not None else time.time()
    cur = store.db.execute("DELETE FROM fleet_events WHERE ts < ?",
                           (now - retention_days * 86400,))
    store.db.commit()
    return cur.rowcount or 0


def node_inventory(store, cfg) -> list[dict]:
    """Every machine as it stands now, with its open items: a snapshot to pair
    with the event feed."""
    from . import fleet
    out = []
    for n in fleet.node_states(store, fleet.settings_from(cfg)):
        state = _load_state(store, n["node_id"]) or {"items": {}}
        out.append({"node": node_ref(n), "status": "silent" if n.get("silent") else n.get("status"),
                    "last_seen": n.get("last_seen"), "summary": n.get("summary"),
                    "score": (n.get("meta") or {}).get("score"), "gauges": n.get("gauges") or {},
                    "items": [i for i in state["items"].values()
                              if i.get("cat") not in EVENT_CATEGORIES]})
    return out


# ------------------------------------------------------------- API keys
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def create_key(store, label: str = "", now: float | None = None) -> dict:
    """Mint a read-only API key. The token is returned once and never stored."""
    key_id = secrets.token_hex(4)
    token = f"{KEY_PREFIX}{key_id}_{secrets.token_urlsafe(32)}"
    now = now if now is not None else time.time()
    label = " ".join(str(label or "").split())[:60]
    store.db.execute("INSERT INTO api_keys (key_id, label, secret_hash, created) VALUES (?,?,?,?)",
                     (key_id, label, _hash_token(token), now))
    store.db.commit()
    return {"key_id": key_id, "label": label, "created": now, "token": token}


def list_keys(store) -> list[dict]:
    rows = store.db.execute("SELECT key_id, label, created, last_used, revoked FROM api_keys "
                            "ORDER BY created DESC").fetchall()
    return [{"key_id": r[0], "label": r[1] or "", "created": r[2], "last_used": r[3],
             "revoked": r[4]} for r in rows]


def revoke_key(store, key_id: str, now: float | None = None) -> bool:
    cur = store.db.execute("UPDATE api_keys SET revoked=? WHERE key_id=? AND revoked IS NULL",
                           (now if now is not None else time.time(), str(key_id)))
    store.db.commit()
    return bool(cur.rowcount)


def token_from_headers(headers) -> str:
    auth = str(headers.get("Authorization") or "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return str(headers.get("X-API-Key") or "").strip()


def check_key(store, token: str, now: float | None = None) -> dict | None:
    """The key a token belongs to, or None. Constant-time on the secret."""
    if not token.startswith(KEY_PREFIX) or len(token) > 200:
        return None
    key_id = token[len(KEY_PREFIX):].split("_", 1)[0]
    row = store.db.execute("SELECT key_id, label, secret_hash, last_used, revoked FROM api_keys "
                           "WHERE key_id=?", (key_id,)).fetchone()
    if not row or row[4] is not None or not hmac.compare_digest(row[2], _hash_token(token)):
        return None
    now = now if now is not None else time.time()
    if not row[3] or now - row[3] > 60:       # at most one write a minute per key
        try:
            store.db.execute("UPDATE api_keys SET last_used=? WHERE key_id=?", (now, key_id))
            store.db.commit()
        except Exception:  # noqa: BLE001
            pass
    return {"key_id": row[0], "label": row[1] or ""}


# ---------------------------------------------------------- push: forward
FORMATS = ("splunk", "crowdstrike", "ndjson")
_DEFAULT_PATH = {"splunk": "/services/collector/event", "crowdstrike": "/services/collector"}
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,31}$")


@dataclass
class Forwarder:
    name: str
    format: str = "splunk"
    url: str = ""
    token: str = ""
    index: str = ""
    sourcetype: str = "wrench:event"
    source: str = "wrench"
    min_severity: str = ""
    reports: bool = True          # include node.report heartbeats
    ca_file: str = ""
    verify_tls: bool = True
    enabled: bool = True

    @property
    def endpoint(self) -> str:
        """The URL posted to: a bare host gets the collector path for its format."""
        from urllib.parse import urlsplit, urlunsplit
        u = urlsplit(self.url)
        if u.path in ("", "/") and self.format in _DEFAULT_PATH:
            u = u._replace(path=_DEFAULT_PATH[self.format])
        return urlunsplit(u)

    def problem(self) -> str:
        if self.format not in FORMATS:
            return f"format must be one of {', '.join(FORMATS)}"
        if not self.url.lower().startswith(("https://", "http://")):
            return "url must start with https:// or http://"
        if self.format != "ndjson" and not self.token:
            return "no token (set token, token_env or token_file)"
        return ""


def _resolve_token(sec: dict) -> str:
    import os
    if sec.get("token"):
        return str(sec["token"]).strip()
    if sec.get("token_env"):
        return os.environ.get(str(sec["token_env"]), "").strip()
    if sec.get("token_file"):
        try:
            return Path(str(sec["token_file"])).expanduser().read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    return ""


def forwarders_from(cfg_or_raw) -> list[Forwarder]:
    """``[telemetry.forward.<name>]`` tables, in file order."""
    fwd = _section(cfg_or_raw).get("forward", {})
    out: list[Forwarder] = []
    if not isinstance(fwd, dict):
        return out
    for name, sec in fwd.items():
        if not isinstance(sec, dict) or not _NAME_RE.match(str(name)):
            continue
        out.append(Forwarder(
            name=str(name), format=str(sec.get("format", "splunk") or "splunk").lower(),
            url=str(sec.get("url", "") or "").strip(), token=_resolve_token(sec),
            index=str(sec.get("index", "") or ""),
            sourcetype=str(sec.get("sourcetype", "") or "wrench:event"),
            source=str(sec.get("source", "") or "wrench"),
            min_severity=str(sec.get("min_severity", "") or "").lower(),
            reports=bool(sec.get("reports", True)), ca_file=str(sec.get("ca_file", "") or ""),
            verify_tls=bool(sec.get("verify_tls", True)), enabled=bool(sec.get("enabled", True))))
    return out


def encode(fw: Forwarder, events: list[dict]) -> tuple[bytes, dict]:
    """Request body and headers for one batch, in the destination's format."""
    if fw.format == "ndjson":
        headers = {"Content-Type": "application/x-ndjson"}
        if fw.token:
            headers["Authorization"] = f"Bearer {fw.token}"
        return ("\n".join(json.dumps(e, separators=(",", ":"), ensure_ascii=False)
                          for e in events) + "\n").encode(), headers
    lines = []
    for e in events:
        node = e.get("node") or {}
        event = dict(e)
        if fw.format == "splunk":             # names Splunk's common information model expects
            event.update(vendor_product="wrench", dest=node.get("hostname") or node.get("id"),
                         signature=e.get("message"))
        else:
            event["@timestamp"] = e.get("time")
        env: dict = {"time": e.get("ts"), "host": node.get("hostname") or node.get("id") or "wrench",
                     "source": fw.source, "sourcetype": fw.sourcetype, "event": event}
        if fw.index:
            env["index"] = fw.index
        lines.append(json.dumps(env, separators=(",", ":"), ensure_ascii=False))
    scheme = "Splunk" if fw.format == "splunk" else "Bearer"
    return ("\n".join(lines)).encode(), {"Content-Type": "application/json",
                                         "Authorization": f"{scheme} {fw.token}"}


def _post(url: str, body: bytes, headers: dict, ctx, timeout: float) -> tuple[int, bytes]:
    """The one place this module talks to the network (tests replace it)."""
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read(4096)
    except urllib.error.HTTPError as e:
        return e.code, e.read(4096)


def send(cfg, fw: Forwarder, events: list[dict], timeout: float = FORWARD_TIMEOUT_S) -> tuple[bool, str]:
    """Deliver one batch. (ok, detail); never raises."""
    bad = fw.problem()
    if bad:
        return False, bad
    try:
        from . import offline
        g = offline.guard(cfg, fw.endpoint, f"telemetry forward '{fw.name}'")
        if not g:
            return False, g.reason
    except Exception:  # noqa: BLE001
        pass
    ctx = None
    if fw.endpoint.lower().startswith("https://"):
        try:
            ctx = ssl.create_default_context(cafile=fw.ca_file or None)
        except (OSError, ssl.SSLError) as e:
            return False, f"ca_file could not be loaded: {e}"
        if not fw.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    body, headers = encode(fw, events)
    headers["User-Agent"] = "wrench-telemetry"
    try:
        code, raw = _post(fw.endpoint, body, headers, ctx, timeout)
    except Exception as e:  # noqa: BLE001 — DNS, refused, TLS, timeout …
        return False, f"{e.__class__.__name__}: {str(e)[:160]}"
    text = raw.decode("utf-8", "replace")[:200]
    if not 200 <= code < 300:
        return False, f"HTTP {code} {text}".strip()
    try:                                       # HEC answers 200 with a code of its own
        reply = json.loads(text)
        if isinstance(reply, dict) and reply.get("code") not in (None, 0):
            return False, f"collector refused: {text}"
    except ValueError:
        pass
    return True, f"HTTP {code}"


def _fwd_key(name: str) -> str:
    return f"_telemetry_fwd:{name}"


def forward_state(store, name: str) -> dict:
    st = store.cache_get(_fwd_key(name), float("inf"))
    return st if isinstance(st, dict) else {}


def set_forward_cursor(store, name: str, cursor: int) -> None:
    store.cache_put(_fwd_key(name), {**forward_state(store, name), "cursor": int(cursor),
                                     "fails": 0, "last_error": ""})


def forward_once(cfg, store, fw: Forwarder, now: float | None = None) -> dict:
    """Send what a destination has not seen yet. Its cursor moves only on 2xx,
    so a destination that is down gets everything when it is back."""
    now = now if now is not None else time.time()
    st = forward_state(store, fw.name)
    if "cursor" not in st:                     # a new destination starts from now, not from history
        st = {"cursor": stats(store)["last_id"], "sent": 0, "fails": 0}
        store.cache_put(_fwd_key(fw.name), st)
    if not fw.enabled:
        return st
    fails = int(st.get("fails") or 0)
    if fails and now < float(st.get("error_ts") or 0) + min(600, FORWARD_INTERVAL_S * 2 ** fails):
        return st                              # backing off
    for _ in range(25):                        # at most 5000 events a pass
        events, cursor, more = read_events(store, st["cursor"], FORWARD_BATCH,
                                           min_severity=fw.min_severity)
        if not fw.reports:
            events = [e for e in events if e.get("type") != "node.report"]
        if events:
            ok, detail = send(cfg, fw, events)
            if not ok:
                st.update(fails=fails + 1, error_ts=now, last_error=detail)
                store.cache_put(_fwd_key(fw.name), st)
                return st
            st["sent"] = int(st.get("sent") or 0) + len(events)
            st["last_ok"] = now
        st.update(cursor=cursor, fails=0, last_error="")
        fails = 0
        store.cache_put(_fwd_key(fw.name), st)
        if not more:
            break
    return st


def forward_status(cfg_or_raw, store) -> list[dict]:
    """Each destination and how it is doing — never its token."""
    last = stats(store)["last_id"]
    out = []
    for fw in forwarders_from(cfg_or_raw):
        st = forward_state(store, fw.name)
        out.append({"name": fw.name, "format": fw.format, "url": fw.endpoint,
                    "enabled": fw.enabled, "problem": fw.problem(),
                    "min_severity": fw.min_severity or "info", "sent": int(st.get("sent") or 0),
                    "last_ok": st.get("last_ok"), "last_error": st.get("last_error") or "",
                    "behind": max(0, last - int(st.get("cursor", last)))})
    return out


def test_event(name: str = "") -> dict:
    now = time.time()
    return {"id": 0, "schema": SCHEMA_ID, "time": _iso(now), "ts": round(now, 3),
            "type": "telemetry.test", "severity": "info", "severity_id": 0,
            "message": "wrench telemetry test event" + (f" for {name}" if name else ""),
            "node": {"id": platform.node() or "hub", "hostname": platform.node() or "hub"}}


def fresh_raw(cfg) -> dict:
    """The config file as it is now, so a destination added since the hub
    started is picked up without a restart. Falls back to what was loaded."""
    loaded = getattr(cfg, "raw", None) or {}
    try:
        from .config import Config, _read_toml
        if isinstance(cfg, Config):
            return _read_toml() or loaded
    except Exception:  # noqa: BLE001
        pass
    return loaded


def start_forwarder(cfg, db_path, interval_s: float = FORWARD_INTERVAL_S,
                    stop: threading.Event | None = None) -> threading.Thread:
    """Forward and prune inside the hub process. The ``[telemetry]`` section is
    read again every pass, so a destination added with ``wrench telemetry
    forward add`` starts flowing without restarting the hub."""
    from .store import Store
    stop = stop or threading.Event()
    last_prune = 0.0

    def loop():
        nonlocal last_prune
        while not stop.wait(interval_s):
            try:
                raw = fresh_raw(cfg)
                store = Store(db_path)
                try:
                    for fw in forwarders_from(raw):
                        forward_once(cfg, store, fw)
                    if time.time() - last_prune > 3600:
                        last_prune = time.time()
                        prune(store, settings_from(raw if raw else cfg).retention_days)
                finally:
                    store.close()
            except Exception:  # noqa: BLE001 — the forwarder must outlive any one error
                pass

    t = threading.Thread(target=loop, name="wrench-telemetry", daemon=True)
    t.stop_event = stop  # type: ignore[attr-defined]
    t.start()
    return t


# ---------------------------------------------------------------- URLs
LISTEN_KEY = "_hub_listen"


def note_listening(store, scheme: str, bind: str, port: int) -> None:
    """A hub records how it is actually being served (flags can differ from
    the config file), so the CLI can print the address people should use."""
    try:
        store.cache_put(LISTEN_KEY, {"scheme": scheme, "bind": bind, "port": int(port),
                                     "host": platform.node() or ""})
    except Exception:  # noqa: BLE001
        pass


def hub_base_url(cfg, store=None) -> str:
    """Where other machines reach this hub, as best this machine can tell: how
    the running hub is served if one has started, else what the config says."""
    from . import fleet
    st = fleet.settings_from(cfg)
    host, port, scheme = st.listen_host, st.listen_port, "https" if st.tls_cert else "http"
    try:
        live = store.cache_get(LISTEN_KEY, float("inf")) if store is not None else None
    except Exception:  # noqa: BLE001
        live = None
    if isinstance(live, dict) and live.get("port"):
        host, port, scheme = live.get("bind") or host, live["port"], live.get("scheme") or scheme
    if host in ("0.0.0.0", "::", "", "127.0.0.1", "localhost", "::1"):
        host = platform.node() or "localhost"
    return f"{scheme}://{host}:{port}"


def api_index(base: str = "") -> dict:
    return {"schema": SCHEMA_ID, "service": "wrench hub telemetry",
            "auth": "Authorization: Bearer <api key>",
            "endpoints": {
                "events": {"url": base + EVENTS_PATH, "method": "GET",
                           "query": {"since": "cursor: the id of the last event you have "
                                              "(0 = oldest kept, latest = only new ones)",
                                     "limit": f"1-{MAX_PAGE}, default {DEFAULT_PAGE}",
                                     "format": "ndjson (default) or json",
                                     "node": "one machine", "type": "comma list; finding.* works",
                                     "category": "one item category",
                                     "min_severity": "info | warning | error | critical"}},
                "nodes": {"url": base + NODES_PATH, "method": "GET"}},
            "event_types": ["finding.opened", "finding.changed", "finding.cleared",
                            "change.observed", "audit.recorded", "node.report", "node.status",
                            "node.version", "node.registered", "node.silent", "node.recovered",
                            "node.forgotten"],
            "categories": [*STATE_CATEGORIES, *EVENT_CATEGORIES]}
