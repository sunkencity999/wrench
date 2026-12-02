"""The live demo on the website: built from the real dashboard, and kept current."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_demo  # noqa: E402

DEMO = ROOT / "docs" / "demo"


def _data(path: Path) -> dict:
    text = (path / "data.js").read_text(encoding="utf-8")
    return json.loads(text[text.index("{"):text.rindex(";")])


def test_published_demo_matches_the_dashboard_it_shows():
    """Fails when wrench/web changed and scripts/build_demo.py was not run again."""
    info = json.loads((DEMO / "build.json").read_text(encoding="utf-8"))
    assert info["sources"] == build_demo.source_hash(), (
        "docs/demo is out of date: run `python scripts/build_demo.py` and commit the result")


def test_published_demo_answers_every_call_the_pages_make():
    api = _data(DEMO)["api"]
    for page in ("index.html", "fleet.html"):
        html = (DEMO / page).read_text(encoding="utf-8")
        assert 'src="demo.js"' in html and 'href="/' not in html
        for path in re.findall(r"api\('(/api/[^'?]+)'\)", html):
            assert path in api or any(k.startswith(path + "?") for k in api), path
    assert all(f"/api/pillar?key={k}" in api
               for k in json.loads((DEMO / "build.json").read_text())["pillars"])


def test_website_and_readme_link_to_the_demo():
    site = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert 'href="demo/"' in site and 'src="demo/fleet.html"' in site
    head = (ROOT / "README.md").read_text(encoding="utf-8")[:400]
    assert "https://sunkencity999.github.io/wrench/demo/" in head


@pytest.mark.skipif(sys.platform == "win32", reason="the demo is built on Linux or macOS")
def test_build_writes_a_working_fictional_demo(tmp_path, monkeypatch):
    for var in ("WRENCH_DATA_DIR", "WRENCH_CONFIG_DIR"):   # demo_seed sets these: restore after
        monkeypatch.setenv(var, str(tmp_path / "unused"))
    monkeypatch.setattr(sys, "path", list(sys.path))
    out = tmp_path / "demo"
    info = build_demo.build(out)
    assert info["sources"] == build_demo.source_hash()
    data = _data(out)
    nodes = data["api"]["/api/fleet/nodes"]
    assert nodes["latest_commit"] and len(nodes["nodes"]) == 11
    local = next(n for n in nodes["nodes"] if n.get("local"))
    assert local["meta"]["arch"] == "x86_64"          # never the build machine's own details
    assert any(n["meta"].get("commit") not in (None, nodes["latest_commit"]) for n in nodes["nodes"])
    assert data["api"]["/api/overview"]["brain"]["usable"] is True
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Live demo." in html and "__demoUrl(" in html and "nonce=" not in html
    assert (out / "fleet-export.csv").read_text().count("\n") >= 11
