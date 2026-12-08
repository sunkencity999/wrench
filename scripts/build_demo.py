#!/usr/bin/env python3
"""Build the live demo on the website: the real dashboard, served as static files.

    python scripts/build_demo.py            # writes docs/demo/
    python scripts/build_demo.py out/dir    # writes somewhere else

It seeds the fictional machine and fleet from ``scripts/demo_seed.py``, starts
the real web server on a loopback port, and saves what it serves: the two
pages and every API answer the pages ask for. ``scripts/demo_shim.js`` then
answers those API calls in the browser, so the result runs on GitHub Pages
with no server. Nothing in it comes from a real machine.

Run it again whenever ``wrench/web`` changes; ``tests/test_demo_site.py``
fails when the published demo is older than the dashboard it shows.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "wrench" / "web"
SHIM = ROOT / "scripts" / "demo_shim.js"
SOURCES = [WEB / "base.css", WEB / "base.js", WEB / "engine.js", WEB / "dashboard.html", WEB / "fleet.html", SHIM,
           ROOT / "scripts" / "demo_seed.py", Path(__file__).resolve()]

BANNER = """<style>
.demo-bar { display:flex; gap:6px 16px; flex-wrap:wrap; align-items:center; justify-content:center;
  padding:8px 16px; font-size:13px; line-height:1.4; text-align:center;
  background:var(--accent-soft); border-bottom:1px solid var(--line); color:var(--text-2, inherit); }
.demo-bar b { color:var(--text, inherit); }
.demo-bar a { color:var(--accent); font-weight:600; text-decoration:none; white-space:nowrap; }
.demo-bar a:hover { text-decoration:underline; }
html.embedded .demo-bar { display:none; }
</style>
<script>if (window.self !== window.top) document.documentElement.classList.add('embedded');</script>
<div class="demo-bar" role="note"><span><b>Live demo.</b> The real wrench dashboard, showing a
fictional machine and fleet. Click anything; nothing is saved.</span>
<a href="../">← About wrench</a><a href="../#install">Install it</a></div>
"""


def source_hash() -> str:
    """One hash over everything the demo is built from."""
    h = hashlib.sha256()
    for p in SOURCES:
        h.update(p.name.encode())
        h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:16]


def _sub(html: str, old: str, new: str, count: int | None = None) -> str:
    """Replace, and fail loudly when the dashboard no longer has that text."""
    n = html.count(old)
    if n == 0 or (count is not None and n != count):
        raise SystemExit(f"build_demo: expected {count or 'some'} of {old!r} in the page, found {n}")
    return html.replace(old, new)


def rewrite(html: str, page: str) -> str:
    """Point a served page at static files and load the shim before its scripts."""
    html = re.sub(r' nonce="[^"]*"', "", html)
    html = _sub(html, '<body>', '<body>\n' + BANNER, 1)
    html = html.replace(
        "<script>", '<script src="data.js"></script>\n<script src="demo.js"></script>\n<script>', 1)
    html = re.sub(r'href="/fleet"', 'href="fleet.html"', html)
    html = re.sub(r'href="/"', 'href="./"', html)
    html, n = re.subn(r"location\.href = ([^;}]+)([;}])", r"location.href = __demoUrl(\1)\2", html)
    if n < 3:
        raise SystemExit(f"build_demo: expected the {page} page to navigate with location.href")
    html = re.sub(r"<title>([^<]*)</title>", r"<title>wrench live demo — \1</title>", html, count=1)
    if page == "fleet":
        html = _sub(html, "replaceState(null, '', '/fleet", "replaceState(null, '', 'fleet.html", 2)
        html = _sub(html, 'href="/api/fleet/export.csv"', 'href="fleet-export.csv" download', 1)
        # the "connect a machine" hint names the hub; here that would be the website
        html = _sub(html, "location.hostname) ? \"<this machine's address>\" : location.hostname",
                    "location.hostname) ? \"<this machine's address>\" : 'hub.example'", 1)
        html = _sub(html, "location.port && location.port !== '8788'", "false", 1)
        # the Telemetry API drawer shows the hub's address: not the website's
        html = _sub(html, "const apiBase = () => location.origin;",
                    "const apiBase = () => 'https://hub.example:8788';", 1)
    if 'href="/' in html or re.search(r"location\.href = (?!__demoUrl)", html):
        raise SystemExit(f"build_demo: the {page} page still links to a server path")
    return html


def _no_leaks(out: Path) -> None:
    """The demo is published: refuse to write anything that names the build machine."""
    import getpass
    import socket
    needles = {getpass.getuser(), socket.gethostname(), socket.gethostname().split(".")[0],
               str(Path.home())}
    needles = {n.lower() for n in needles if len(n) >= 4}
    for f in out.iterdir():
        text = f.read_text(encoding="utf-8", errors="replace").lower()
        for n in needles:
            if n in text:
                raise SystemExit(f"build_demo: {f.name} mentions this machine ({n!r}); not publishing")


@contextlib.contextmanager
def _isolated(root: Path):
    """Make wrench use ``root`` for its data and config while the demo is built.

    wrench.config fixes its directories when it is first imported, so setting
    the environment is not enough when something (a test run, say) imported it
    earlier: the seed would be written into the real data directory. This sets
    the module's own paths as well, and puts everything back afterwards."""
    import os

    from wrench import config
    saved_env = {k: os.environ.get(k) for k in ("WRENCH_DATA_DIR", "WRENCH_CONFIG_DIR")}
    saved = (config.DATA_DIR, config.CONFIG_DIR, config.CONFIG_PATH)
    os.environ["WRENCH_DATA_DIR"] = str(root / "data")
    os.environ["WRENCH_CONFIG_DIR"] = str(root / "config")
    config.DATA_DIR, config.CONFIG_DIR = root / "data", root / "config"
    config.CONFIG_PATH = config.CONFIG_DIR / "config.toml"
    try:
        yield
    finally:
        config.DATA_DIR, config.CONFIG_DIR, config.CONFIG_PATH = saved
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def build(out: Path) -> dict:
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "scripts"))
    import demo_seed

    with tempfile.TemporaryDirectory() as tmp, _isolated(Path(tmp).resolve()):
        argv, sys.argv = sys.argv, ["demo_seed.py", tmp, "--no-serve"]
        try:
            demo_seed.main()
        finally:
            sys.argv = argv
        from wrench import webapp
        from wrench.config import load_config

        cfg = load_config(provider_override="ollama", model_override="qwen2.5:14b")
        httpd = webapp.serve(cfg.db_path, port=0, host_label="app-prod-01", bind="127.0.0.1",
                             sample_thread=False, cfg=cfg, fleet_hub=True,
                             os_label="Ubuntu 24.04.1 LTS")
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        def get(path: str) -> bytes:
            req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                         headers={"Host": f"127.0.0.1:{port}"})
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.read()

        try:
            api: dict[str, object] = {}

            def grab(path: str):
                api[path] = json.loads(get(path))
                return api[path]

            overview = grab("/api/overview")
            for h in (1, 6, 24, 168):
                grab(f"/api/timeline?hours={h}")
            for p in ("/api/drift", "/api/patrols", "/api/actions", "/api/webintel",
                      "/api/notifications?all=1", "/api/memory", "/api/jobs"):
                grab(p)
            pillars = [p["key"] for p in (overview.get("posture") or {}).get("pillars", [])]
            if not pillars:
                raise SystemExit("build_demo: the overview lists no pillars")
            for key in pillars:
                grab(f"/api/pillar?key={key}")
            nodes = grab("/api/fleet/nodes")
            nodes["latest_commit"] = demo_seed.HEAD_COMMIT
            for n in nodes["nodes"]:
                if n.get("local"):
                    # the hub's own row describes the machine this was built on: make it
                    # the fictional server instead
                    n["meta"].update(os="linux", arch="x86_64", commit=demo_seed.HEAD_COMMIT)
                else:
                    grab(f"/api/fleet/node?id={n['node_id']}")
            # the Telemetry API drawer: one key, and two destinations for illustration
            tel = grab("/api/telemetry")
            tel["keys"] = [{"key_id": "5f1c09ab", "label": "security team (Splunk)",
                            "created": time.time() - 9 * 86400, "last_used": time.time() - 40,
                            "revoked": None}]
            tel["forward"] = [
                {"name": "splunk", "format": "splunk", "enabled": True, "problem": "",
                 "url": "https://splunk.corp.example:8088/services/collector/event",
                 "min_severity": "info", "sent": 18342, "last_ok": time.time() - 12,
                 "last_error": "", "behind": 0},
                {"name": "falcon", "format": "crowdstrike", "enabled": True, "problem": "",
                 "url": "https://4f2a.ingest.us-1.crowdstrike.com/services/collector",
                 "min_severity": "warning", "sent": 2107, "last_ok": time.time() - 12,
                 "last_error": "", "behind": 0}]
            # the demo machine has a model, whatever is installed where this is built
            brain = overview.get("brain")
            if isinstance(brain, dict):
                brain.update(usable=True, provider="ollama", model="qwen2.5:14b")
            pages = {"index.html": rewrite(get("/").decode(), "dashboard"),
                     "fleet.html": rewrite(get("/fleet").decode(), "fleet")}
            csv = b"\n".join(
                re.sub(rb",(arm64|aarch64|AMD64|x86_64),", b",x86_64,", line, count=1)
                if b",app-prod-01," in line else line
                for line in get("/api/fleet/export.csv").split(b"\n"))
        finally:
            httpd.shutdown()
            httpd.server_close()

    out.mkdir(parents=True, exist_ok=True)
    for name, html in pages.items():
        (out / name).write_text(html, encoding="utf-8")
    (out / "fleet-export.csv").write_bytes(csv)
    (out / "demo.js").write_text(SHIM.read_text(encoding="utf-8"), encoding="utf-8")
    # "captured" is a little in the future so nothing claims to be 0 seconds old
    data = {"captured": round(time.time()) + 75, "api": api}
    (out / "data.js").write_text(
        "/* a fictional machine and fleet: scripts/demo_seed.py */\nwindow.__DEMO = "
        + json.dumps(data, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")
        + ";\n", encoding="utf-8")
    _no_leaks(out)
    info = {"sources": source_hash(), "endpoints": len(api), "pillars": pillars}
    (out / "build.json").write_text(json.dumps(info, indent=1) + "\n", encoding="utf-8")
    return info


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "docs" / "demo"
    result = build(dest)
    print(f"wrote {dest}: 2 pages, {result['endpoints']} API answers, sources {result['sources']}")
