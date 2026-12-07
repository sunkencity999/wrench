"""Hub telemetry: detail items, the event feed, API keys, pull and push."""

from __future__ import annotations

import json
import time

import pytest
from test_web_security import Cfg, _push, _report, _req, _serve

from wrench import fleet, telemetry, webauth
from wrench.store import Store


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "w.db")
    yield s
    s.close()


def _item(cat="security", key="k", sev="warning", text="something", **attrs):
    return telemetry.make_item(cat, key, sev, text, attrs or None)


def _row(node="web-01", status="ok", version="3.2.0", commit="abc1234", **kw):
    return {"node_id": node, "hostname": node + ".example", "status": status,
            "worst_severity": "ok", "summary": "all clear", "wrench_version": version,
            "cadence_s": 900, "findings": [], "gauges": {"mem_pct": 40.0},
            "meta": {"os": "linux", "commit": commit, "score": 90.0, "tags": ["prod"]},
            "report_ts": time.time(), **kw}


def _types(store, **kw):
    return [e["type"] for e in telemetry.read_events(store, **kw)[0]]


# ------------------------------------------------------------------ items
def test_items_are_normalised_and_bounded():
    i = telemetry.make_item("security", "k" * 500, "HIGH", "a\n  b " + "x" * 900,
                            {"n": 1, "ok": True, "none": None, "list": [1, "a", {"no": 1}],
                             "nested": {"a": 1, "deep": {"x": 1}}, "big": "y" * 5000})
    assert i["severity"] == "warning" and len(i["key"]) == 200
    assert i["text"].startswith("a b ") and len(i["text"]) == 300
    assert i["attrs"]["list"] == [1, "a"] and i["attrs"]["nested.a"] == 1
    assert "none" not in i["attrs"] and "nested.deep" not in i["attrs"]
    assert len(json.dumps(i["attrs"])) <= telemetry.MAX_ATTRS_BYTES


def test_sanitize_detail_trusts_nothing_a_node_sends():
    assert telemetry.sanitize_detail(None) is None
    assert telemetry.sanitize_detail({"items": "nope"}) is None
    got = telemetry.sanitize_detail({"items": [
        {"cat": "security", "key": "a", "severity": "critical", "text": "real"},
        {"cat": "security", "key": "a", "severity": "info", "text": "duplicate key"},
        {"cat": "Bad Cat!", "key": "b", "text": "bad category"},
        {"cat": "drift", "key": "", "text": "no key"},
        "not a dict",
        {"cat": "listener", "key": "tcp/22", "severity": {"x": 1}, "text": 7, "attrs": [1]},
    ] + [{"cat": "listener", "key": f"tcp/{n}", "text": "p"} for n in range(2000)]})
    assert [(i["cat"], i["key"]) for i in got[:2]] == [("security", "a"), ("listener", "tcp/22")]
    assert got[1]["severity"] == "info" and got[1]["text"] == "7" and "attrs" not in got[1]
    assert len(got) == telemetry.MAX_ITEMS


def test_collect_detail_reads_cached_scans_and_survives_bad_ones(tmp_path, store):
    cfg = Cfg(tmp_path)
    from wrench.backups import BACKUPS_KIND
    from wrench.comply import SCAN_KIND
    from wrench.security import LASTSCAN_KIND
    store.add_snapshot(LASTSCAN_KIND, {"findings": [
        {"severity": "warning", "category": "listeners", "title": "NEW listener tcp/8081 (python3)",
         "detail": "not in the accepted baseline", "meta": {"port": 8081}}]})
    store.add_snapshot("ports", {"tcp/22": "sshd", "tcp/8081": "python3"})
    store.add_snapshot("users", {"root": "uid 0", "deploy": "uid 1001"})
    store.add_snapshot(BACKUPS_KIND, {"jobs": [{"name": "restic:nightly", "freshness": "stale",
                                                "integrity": "ok"}]})
    store.add_snapshot(SCAN_KIND, {"fails": "garbage"})          # malformed: contributes nothing
    store.upsert_cert({"path": "/etc/ssl/shop.pem", "source": "nginx",
                       "subject": "CN=shop.example.com", "days_left": 5})
    store.cache_put("webintel_scan", {"ts": time.time(), "vulns": [
        {"package": "aiohttp", "version": "3.9.1", "vuln_id": "GHSA-x", "severity": "high",
         "fixed": "3.9.4"}], "eol": [{"label": "nodejs 18", "is_eol": True},
                                     {"label": "ubuntu 24.04", "is_eol": False}]})
    store.add_diff("ports", "1 ports change(s)", ["port opened: tcp/8081 (python3)"])
    items = telemetry.collect_detail(cfg, store)
    by = {(i["cat"], i["key"]): i for i in items}
    assert by[("security", "listeners:NEW listener tcp/8081 (python3)")]["attrs"]["port"] == 8081
    assert by[("listener", "tcp/8081")]["attrs"] == {"proto": "tcp", "port": "8081",
                                                     "process": "python3"}
    assert ("account", "deploy") in by
    assert by[("backup", "restic:nightly")]["severity"] == "warning"
    assert by[("certificate", "/etc/ssl/shop.pem")]["severity"] == "critical"
    assert by[("vulnerability", "aiohttp:GHSA-x")]["attrs"]["fixed"] == "3.9.4"
    assert ("end_of_life", "nodejs 18") in by and ("end_of_life", "ubuntu 24.04") not in by
    assert any(c == "drift" and "tcp/8081" in i["text"] for (c, _), i in by.items())
    assert not any(c == "compliance" for c, _ in by)
    assert items[0]["severity"] == "critical"                    # most severe first


def test_report_carries_detail_unless_switched_off(tmp_path, store):
    store.add_snapshot("ports", {"tcp/22": "sshd"})
    on = fleet.build_report(Cfg(tmp_path), store)
    assert on["detail"]["items"][0]["cat"] == "listener"
    assert len(fleet.report_bytes(on)) < fleet.MAX_REPORT_BYTES
    off = fleet.build_report(Cfg(tmp_path, {"telemetry": {"detail": False}}), store)
    assert "detail" not in off
    assert "detail" not in fleet.build_report(Cfg(tmp_path), store, detail=False)


def test_oversized_detail_is_trimmed_least_severe_first(tmp_path, store):
    store.add_snapshot("cron", {f"job-{n}": "x" * 180 for n in range(90)})
    store.add_snapshot("ports", {f"tcp/{n}": "p" * 60 for n in range(90)})
    rep = telemetry.attach_detail(Cfg(tmp_path), store, {}, max_bytes=4000)
    assert 0 < len(rep["detail"]["items"]) < 180
    assert len(json.dumps(rep["detail"]["items"], separators=(",", ":"))) <= 4000


# ------------------------------------------------------------- the diff
def test_first_report_opens_everything_and_marks_it_initial(store):
    n = telemetry.on_report(store, None, _row(), [_item(key="a"), _item("listener", "tcp/22", "info")],
                            registered=True)
    events = telemetry.read_events(store)[0]
    assert n == len(events) == 4
    assert [e["type"] for e in events] == ["node.registered", "node.report", "finding.opened",
                                           "finding.opened"]
    assert all(e.get("initial") for e in events[2:]) and "initial" not in events[0]
    e = events[2]
    assert e["schema"] == telemetry.SCHEMA_ID and e["id"] > 0 and e["time"].endswith("Z")
    assert e["node"] == {"id": "web-01", "hostname": "web-01.example", "os": "linux",
                         "tags": ["prod"], "wrench_version": "3.2.0", "commit": "abc1234"}
    assert e["category"] == "security" and e["severity_id"] == 1 and e["message"] == "something"


def test_only_what_changed_becomes_an_event(store):
    cfg = Cfg("/nowhere", {"telemetry": {"reports": False}})
    a, b = _item(key="a"), _item(key="b", sev="info")
    telemetry.on_report(store, cfg, _row(), [a, b], registered=True)
    cur = telemetry.read_events(store)[1]
    assert telemetry.on_report(store, cfg, _row(), [a, b], registered=False) == 0   # same again
    worse = _item(key="b", sev="critical")
    telemetry.on_report(store, cfg, _row(status="critical"), [worse, _item(key="c")], False)
    ev = telemetry.read_events(store, since=cur)[0]
    assert [(e["type"], e.get("key")) for e in ev] == [
        ("node.status", None), ("finding.changed", "b"), ("finding.opened", "c"),
        ("finding.cleared", "a")]
    assert ev[0]["severity"] == "critical" and ev[0]["attrs"]["from"] == "ok"
    assert ev[1]["attrs"]["previous_severity"] == "info" and "initial" not in ev[2]
    assert ev[3]["message"] == "something" and ev[3]["severity"] == "info"


def test_drift_and_audit_items_are_reported_once_and_never_cleared(store):
    cfg = Cfg("/nowhere", {"telemetry": {"reports": False}})
    d = telemetry.make_item("drift", "ports:1:x", "info", "drift [ports]: port opened: tcp/8081")
    a = telemetry.make_item("audit", "deadbeef", "info", "audit: fixxer.apply", {"actor": "cli"})
    telemetry.on_report(store, cfg, _row(), [], True)
    telemetry.on_report(store, cfg, _row(), [d, a], False)
    telemetry.on_report(store, cfg, _row(), [d, a], False)
    telemetry.on_report(store, cfg, _row(), [], False)             # aged out of the node's window
    assert _types(store) == ["node.registered", "change.observed", "audit.recorded"]


def test_version_change_and_reports_are_events(store):
    telemetry.on_report(store, None, _row(), None, True)
    telemetry.on_report(store, None, _row(commit="def5678"), None, False)
    ev = telemetry.read_events(store)[0]
    assert [e["type"] for e in ev] == ["node.registered", "node.report", "node.version",
                                       "node.report"]
    assert ev[2]["attrs"] == {"from": "3.2.0 abc1234", "to": "3.2.0 def5678"}
    assert ev[1]["attrs"]["gauges"] == {"mem_pct": 40.0} and ev[1]["attrs"]["score"] == 90.0


def test_a_node_without_detail_still_yields_its_findings(store):
    row = _row(findings=[{"severity": "warning", "text": "/var is at 88%"}])
    telemetry.on_report(store, None, row, None, True)
    opened = [e for e in telemetry.read_events(store)[0] if e["type"] == "finding.opened"]
    assert [(e["category"], e["message"]) for e in opened] == [("patrol", "/var is at 88%")]


def test_telemetry_can_never_fail_a_report(store):
    store.db.execute("DROP TABLE fleet_events")
    assert telemetry.on_report(store, None, _row(), [_item()], True) == 0


# ----------------------------------------------------------- reading
def test_read_events_pages_filters_and_always_advances(store):
    cfg = Cfg("/nowhere", {"telemetry": {"reports": False}})
    telemetry.on_report(store, cfg, _row("a"), [_item(key=str(n), sev="info") for n in range(5)], True)
    telemetry.on_report(store, cfg, _row("b"), [_item("listener", "tcp/1", "critical")], True)
    page, cur, more = telemetry.read_events(store, limit=3)
    assert len(page) == 3 and more and cur == page[-1]["id"]
    rest, cur2, more2 = telemetry.read_events(store, since=cur, limit=100)
    assert len(rest) == 5 and not more2 and cur2 == rest[-1]["id"]
    assert telemetry.read_events(store, since=cur2) == ([], cur2, False)
    assert {e["node"]["id"] for e in telemetry.read_events(store, node="b")[0]} == {"b"}
    assert _types(store, types=["finding.*"], category="listener") == ["finding.opened"]
    assert _types(store, types=["node.registered"]) == ["node.registered"] * 2
    crit, cur3, _ = telemetry.read_events(store, min_severity="critical")
    assert len(crit) == 1 and cur3 == cur2          # the cursor skips what the filter hid
    assert _types(store, types=["finding%"]) == []  # a wildcard in the value is just a character


def test_prune_and_stats(store):
    telemetry.emit(store, "node.report", {"id": "a"}, now=time.time() - 40 * 86400)
    telemetry.emit(store, "node.report", {"id": "a"})
    assert telemetry.stats(store)["count"] == 2
    assert telemetry.prune(store, 30) == 1
    st = telemetry.stats(store)
    assert st["count"] == 1 and st["first_id"] == st["last_id"] == 2


# ------------------------------------------------------------ API keys
def test_api_keys_are_hashed_checked_and_revocable(store):
    key = telemetry.create_key(store, "  splunk\n team ")
    assert key["token"].startswith("wrk_" + key["key_id"] + "_") and key["label"] == "splunk team"
    assert key["token"] not in json.dumps(store.db.execute("SELECT * FROM api_keys").fetchall())
    assert telemetry.check_key(store, key["token"])["key_id"] == key["key_id"]
    assert telemetry.check_key(store, key["token"][:-1] + "x") is None
    assert telemetry.check_key(store, "wrk_nope_x") is None
    assert telemetry.check_key(store, "not-a-key") is None
    assert telemetry.list_keys(store)[0]["last_used"] is not None
    assert telemetry.revoke_key(store, key["key_id"]) and not telemetry.revoke_key(store, key["key_id"])
    assert telemetry.check_key(store, key["token"]) is None


# ------------------------------------------------------------ the API
@pytest.fixture
def hub(tmp_path, monkeypatch):
    monkeypatch.setattr(webauth, "_SCRYPT_N", 2 ** 12)
    webauth.set_password(tmp_path, "correct horse battery")
    httpd, url = _serve(tmp_path, fleet_hub=True)
    store = Store(tmp_path / "w.db")
    yield url, store
    store.close()
    httpd.shutdown()


def _get(url, token=None):
    code, headers, body = _req(url, headers={"Authorization": f"Bearer {token}"} if token else {})
    return code, headers, body


def test_events_api_needs_a_key_and_returns_a_resumable_feed(hub):
    url, store = hub
    node_key = fleet.enroll(store, label="nodes")
    rep = {**_report(), "detail": {"v": 1, "items": [
        {"cat": "security", "key": "x", "severity": "warning", "text": "NEW listener tcp/8081"}]}}
    ok, detail = _push(url, node_key["token"], rep)
    assert ok, detail
    api = url + telemetry.EVENTS_PATH
    assert _get(api)[0] == 401
    assert _get(api, "wrk_00000000_wrong")[0] == 401
    assert _get(api, node_key["token"])[0] == 401               # a node's key is not an API key
    key = telemetry.create_key(store, "splunk")
    code, headers, body = _get(api, key["token"])
    assert code == 200 and headers["Content-Type"] == "application/x-ndjson"
    events = [json.loads(line) for line in body.decode().splitlines()]
    assert [e["type"] for e in events] == ["node.registered", "node.report", "finding.opened"]
    assert events[2]["message"] == "NEW listener tcp/8081" and events[0]["hub"]
    cursor = headers["X-Wrench-Cursor"]
    assert int(cursor) == events[-1]["id"] and headers["X-Wrench-More"] == "0"
    code, headers, body = _get(f"{api}?since={cursor}", key["token"])
    assert code == 200 and body == b"" and headers["X-Wrench-Cursor"] == cursor
    code, _, body = _get(f"{api}?format=json&type=finding.*&limit=1", key["token"])
    d = json.loads(body)
    assert [e["type"] for e in d["events"]] == ["finding.opened"] and d["more"] is False
    assert json.loads(_get(f"{api}?since=latest&format=json", key["token"])[2])["events"] == []
    assert _get(f"{api}?since=abc", key["token"])[0] == 400
    code, _, body = _get(url + telemetry.NODES_PATH, key["token"])
    nodes = json.loads(body)["nodes"]
    assert nodes[0]["node"]["id"] == "web-01" and nodes[0]["items"][0]["key"] == "x"
    assert "url" in json.loads(_get(url + telemetry.API_ROOT, key["token"])[2])["endpoints"]["events"]
    # the key reads the feed and nothing else
    assert _req(url + "/api/overview", headers={"Authorization": f"Bearer {key['token']}"})[0] == 401
    telemetry.revoke_key(store, key["key_id"])
    assert _get(api, key["token"])[0] == 401


def test_wrong_keys_are_rate_limited(hub):
    url, _ = hub
    codes = [_get(url + telemetry.EVENTS_PATH, "wrk_00000000_bad")[0] for _ in range(14)]
    assert codes[0] == 401 and codes[-1] == 429


def _login(url):
    code, headers, _ = _req(url + "/login", "POST", json.dumps({"password": "correct horse battery"}).encode(),
                            {"Content-Type": "application/json"})
    assert code == 200
    return {"Cookie": headers["Set-Cookie"].split(";")[0], "Content-Type": "application/json"}


def test_admin_creates_and_revokes_keys_in_the_console(hub, tmp_path):
    url, store = hub
    assert _req(url + "/api/telemetry")[0] == 401
    h = _login(url)
    code, _, body = _req(url + "/api/telemetry/keys", "POST",
                         json.dumps({"action": "create", "label": "security team"}).encode(), h)
    made = json.loads(body)
    assert code == 200 and made["token"].startswith("wrk_")
    assert _get(url + telemetry.EVENTS_PATH, made["token"])[0] == 200
    d = json.loads(_req(url + "/api/telemetry", headers=h)[2])
    assert d["events_path"] == "/api/v1/events" and d["keys"][0]["label"] == "security team"
    assert "token" not in d["keys"][0] and "secret_hash" not in d["keys"][0] and d["forward"] == []
    code, _, _ = _req(url + "/api/telemetry/keys", "POST",
                      json.dumps({"action": "revoke", "key_id": made["key_id"]}).encode(), h)
    assert code == 200 and _get(url + telemetry.EVENTS_PATH, made["token"])[0] == 401
    assert _req(url + "/api/telemetry/keys", "POST", b'{"action":"nope"}', h)[0] == 400
    from wrench import audit
    kinds = [r.get("kind") for r in audit.read_records(tmp_path)]
    assert "telemetry.key.create" in kinds and "telemetry.key.revoke" in kinds


def test_silence_recovery_and_forgetting_are_events(hub, tmp_path):
    url, store = hub
    key = fleet.enroll(store)
    st = fleet.FleetSettings(max_skew_s=0)
    fleet.ingest(store, st, _report("db-01", ts=time.time() - 9000),
                 fleet.AuthResult(True, credential="key:" + key["key_id"], key_id=key["key_id"],
                                  version=2), now=time.time() - 9000)
    fleet.check_silent_nodes(Cfg(tmp_path), store, st)
    silent = [e for e in telemetry.read_events(store, types=["node.silent"])[0]]
    assert silent and silent[0]["severity"] == "critical" and "SILENT" in silent[0]["message"]
    h = _login(url)
    assert _req(url + "/api/fleet/forget", "POST", b'{"node_id":"db-01"}', h)[0] == 200
    assert _types(store, types=["node.forgotten"]) == ["node.forgotten"]
    assert telemetry._load_state(store, "db-01") is None


def test_the_hubs_own_machine_feeds_the_stream(tmp_path, store):
    cfg = Cfg(tmp_path, {"fleet": {"hub": True, "node_id": "hub-01"}})
    store.add_snapshot("ports", {"tcp/8788": "wrench"})
    assert telemetry.on_local_patrol(cfg, store) >= 2
    ev = telemetry.read_events(store)[0]
    assert ev[0]["node"]["id"] == "hub-01" and ev[0]["node"]["local"] is True
    assert "node.registered" not in [e["type"] for e in ev]
    assert ("finding.opened", "tcp/8788") in [(e["type"], e.get("key")) for e in ev]


# --------------------------------------------------------------- push
def _fw(**kw):
    raw = {"telemetry": {"forward": {"dest": {"format": "splunk", "url": "https://siem.example:8088",
                                              "token": "tok", **kw}}}}
    return telemetry.forwarders_from(raw)[0]


EVENT = {"id": 7, "schema": telemetry.SCHEMA_ID, "time": "2026-12-02T10:00:00.000Z", "ts": 1796205600.0,
         "type": "finding.opened", "severity": "warning", "message": "NEW listener tcp/8081",
         "node": {"id": "web-01", "hostname": "web-01.example"}}


def test_splunk_hec_envelope():
    fw = _fw(index="infra", sourcetype="wrench:fleet")
    assert fw.endpoint == "https://siem.example:8088/services/collector/event"
    body, headers = telemetry.encode(fw, [EVENT, EVENT])
    assert headers["Authorization"] == "Splunk tok"
    envs = [json.loads(line) for line in body.decode().split("\n")]
    assert len(envs) == 2
    assert envs[0]["time"] == 1796205600.0 and envs[0]["host"] == "web-01.example"
    assert envs[0]["index"] == "infra" and envs[0]["sourcetype"] == "wrench:fleet"
    assert envs[0]["source"] == "wrench"
    assert envs[0]["event"]["type"] == "finding.opened" and envs[0]["event"]["dest"] == "web-01.example"
    assert envs[0]["event"]["signature"] == "NEW listener tcp/8081"


def test_crowdstrike_hec_envelope_and_ndjson():
    cs = _fw(format="crowdstrike", url="https://abc.ingest.us-1.crowdstrike.com")
    assert cs.endpoint == "https://abc.ingest.us-1.crowdstrike.com/services/collector"
    full = _fw(format="crowdstrike", url="https://abc.ingest.us-1.crowdstrike.com/services/collector")
    assert full.endpoint == full.url
    body, headers = telemetry.encode(cs, [EVENT])
    env = json.loads(body)
    assert headers["Authorization"] == "Bearer tok" and "index" not in env
    assert env["event"]["@timestamp"] == EVENT["time"] and env["host"] == "web-01.example"
    nd = _fw(format="ndjson", url="https://logs.example/in", token="")
    body, headers = telemetry.encode(nd, [EVENT, EVENT])
    assert body.count(b"\n") == 2 and json.loads(body.splitlines()[0]) == EVENT
    assert "Authorization" not in headers and nd.problem() == ""


def test_forwarder_config_problems_and_token_sources(tmp_path, monkeypatch):
    assert _fw(format="kafka").problem().startswith("format must be")
    assert _fw(url="siem.example").problem().startswith("url must start")
    assert "no token" in _fw(token="").problem()
    monkeypatch.setenv("HEC_TOKEN", "from-env")
    assert _fw(token="", token_env="HEC_TOKEN").token == "from-env"
    f = tmp_path / "t"
    f.write_text("from-file\n")
    assert _fw(token="", token_file=str(f)).token == "from-file"
    assert telemetry.forwarders_from({"telemetry": {"forward": {"bad name!": {"url": "x"}}}}) == []


def test_forwarding_is_at_least_once_and_backs_off(tmp_path, store, monkeypatch):
    cfg, fw = Cfg(tmp_path), _fw(min_severity="warning")
    sent, answer = [], [(200, b'{"text":"Success","code":0}')]
    monkeypatch.setattr(telemetry, "_post", lambda url, body, headers, ctx, timeout:
                        (sent.append((url, body, headers)), answer[0])[1])
    telemetry.emit(store, "finding.opened", {"id": "a", "hostname": "a"}, "critical", message="old")
    assert telemetry.forward_once(cfg, store, fw)["cursor"] == 1 and sent == []   # starts from now
    telemetry.emit(store, "finding.opened", {"id": "a", "hostname": "a"}, "critical", message="one")
    telemetry.emit(store, "node.report", {"id": "a", "hostname": "a"}, "info", message="quiet")
    answer[0] = (503, b"busy")
    st = telemetry.forward_once(cfg, store, fw, now=1000.0)
    assert st["cursor"] == 1 and st["fails"] == 1 and "503" in st["last_error"] and len(sent) == 1
    telemetry.forward_once(cfg, store, fw, now=1010.0)             # still backing off
    assert len(sent) == 1
    answer[0] = (200, b'{"text":"Invalid token","code":4}')        # HEC says no with a 200
    assert telemetry.forward_once(cfg, store, fw, now=2000.0)["fails"] == 2
    answer[0] = (200, b'{"text":"Success","code":0}')
    st = telemetry.forward_once(cfg, store, fw, now=9000.0)
    assert st["cursor"] == 3 and st["fails"] == 0 and st["sent"] == 1 and st["last_error"] == ""
    env = json.loads(sent[-1][1])
    assert env["event"]["message"] == "one" and sent[-1][0].endswith("/services/collector/event")
    assert len(sent) == 3
    telemetry.forward_once(cfg, store, fw, now=9100.0)
    assert len(sent) == 3                                          # nothing new, nothing sent
    status = telemetry.forward_status({"telemetry": {"forward": {"dest": {
        "format": "splunk", "url": "https://siem.example:8088", "token": "tok"}}}}, store)[0]
    assert status["sent"] == 1 and status["behind"] == 0 and "tok" not in json.dumps(status)


def test_backfill_and_offline_mode(tmp_path, store, monkeypatch):
    sent = []
    monkeypatch.setattr(telemetry, "_post", lambda *a: (sent.append(a), (200, b""))[1])
    telemetry.emit(store, "finding.opened", {"id": "a"}, "critical", message="held")
    telemetry.set_forward_cursor(store, "dest", 0)                 # --backfill
    assert telemetry.forward_once(Cfg(tmp_path), store, _fw())["sent"] == 1
    cfg = Cfg(tmp_path, {"offline": True})
    cfg.offline = True
    ok, why = telemetry.send(cfg, _fw(), [EVENT])
    assert not ok and "offline" in why and len(sent) == 1
    assert telemetry.send(cfg, _fw(url="https://10.0.0.9:8088"), [EVENT])[0]   # a private collector is fine
