"""MCP server: JSON-RPC handshake, tool listing, read-only tool calls.

Unit tests drive ``mcp.handle``/``mcp.serve`` in-process against an isolated
store; one subprocess test pipes a real initialize + tools/list + tools/call
session through ``python -m wrench.cli mcp`` and asserts valid JSON-RPC comes
back on stdout and nothing else does.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest

from wrench import mcp


@pytest.fixture()
def tmp_env(tmp_path, monkeypatch):
    from wrench import config
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.toml")
    return tmp_path


def _req(method, req_id=None, **params):
    msg = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        msg["id"] = req_id
    if params:
        msg["params"] = params
    return msg


def test_initialize_handshake():
    resp = mcp.handle(_req("initialize", 1, protocolVersion="2024-11-05",
                           capabilities={}, clientInfo={"name": "t", "version": "0"}))
    assert resp["id"] == 1 and "error" not in resp
    r = resp["result"]
    assert r["protocolVersion"] == mcp.PROTOCOL_VERSION
    assert r["serverInfo"]["name"] == "wrench" and r["serverInfo"]["version"]
    assert "tools" in r["capabilities"]


def test_initialized_notification_gets_no_response():
    assert mcp.handle(_req("notifications/initialized")) is None


def test_tools_list_all_read_only():
    resp = mcp.handle(_req("tools/list", 2))
    tools = resp["result"]["tools"]
    names = {t["name"] for t in tools}
    assert names == {"wrench_status", "wrench_health_score", "wrench_latest_report",
                     "wrench_doctor", "wrench_notifications", "wrench_fleet_summary"}
    for t in tools:
        assert t["annotations"]["readOnlyHint"] is True
        assert t["annotations"]["destructiveHint"] is False
        assert t["inputSchema"]["type"] == "object"
        assert t["description"]


def test_unknown_method_and_tool():
    resp = mcp.handle(_req("resources/list", 3))
    assert resp["error"]["code"] == -32601
    resp = mcp.handle(_req("tools/call", 4, name="wrench_rm_rf", arguments={}))
    assert resp["error"]["code"] == -32602


def test_ping():
    assert mcp.handle(_req("ping", 5))["result"] == {}


def test_tools_call_report_and_notifications(tmp_env):
    from wrench.config import load_config
    from wrench.store import Store
    cfg = load_config()
    s = Store(cfg.db_path)
    s.add_patrol("m", "ok", "all quiet", [], "# report", 0)
    s.close()
    resp = mcp.handle(_req("tools/call", 6, name="wrench_latest_report", arguments={}))
    body = resp["result"]
    assert body["isError"] is False
    doc = json.loads(body["content"][0]["text"])
    assert doc["count"] == 1 and doc["patrols"][0]["summary"] == "all quiet"
    # notifications: empty inbox is a valid, non-error answer
    resp = mcp.handle(_req("tools/call", 7, name="wrench_notifications", arguments={}))
    doc = json.loads(resp["result"]["content"][0]["text"])
    assert doc["count"] == 0 and doc["notifications"] == []
    # fleet: not configured on a fresh box
    resp = mcp.handle(_req("tools/call", 8, name="wrench_fleet_summary", arguments={}))
    doc = json.loads(resp["result"]["content"][0]["text"])
    assert doc["configured"] is False


def test_tool_exception_becomes_is_error(monkeypatch):
    def boom(args):
        raise RuntimeError("nope")
    monkeypatch.setitem(mcp.TOOLS, "wrench_status",
                        (boom,) + mcp.TOOLS["wrench_status"][1:])
    resp = mcp.handle(_req("tools/call", 9, name="wrench_status", arguments={}))
    assert resp["result"]["isError"] is True
    assert "nope" in resp["result"]["content"][0]["text"]


def test_serve_loop_parse_error_and_eof():
    stdin = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\nnot json\n\n')
    out = io.StringIO()
    mcp.serve(stdin=stdin, stdout=out)
    lines = [json.loads(ln) for ln in out.getvalue().splitlines()]
    assert lines[0]["result"] == {}
    assert lines[1]["error"]["code"] == -32700


def test_subprocess_handshake(tmp_path):
    """The real thing: pipe a session into `wrench mcp` and read JSON-RPC back."""
    session = "\n".join(json.dumps(m) for m in [
        _req("initialize", 1, protocolVersion="2024-11-05", capabilities={},
             clientInfo={"name": "pytest", "version": "0"}),
        _req("notifications/initialized"),
        _req("tools/list", 2),
        _req("tools/call", 3, name="wrench_latest_report", arguments={"last": 1}),
    ]) + "\n"
    env = {**os.environ, "WRENCH_DATA_DIR": str(tmp_path / "data"),
           "WRENCH_CONFIG_DIR": str(tmp_path / "cfg")}
    proc = subprocess.run([sys.executable, "-m", "wrench.cli", "mcp"],
                          input=session, capture_output=True, text=True,
                          timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(lines) == 3  # the notification gets no response
    by_id = {m["id"]: m for m in lines}
    assert by_id[1]["result"]["serverInfo"]["name"] == "wrench"
    assert {t["name"] for t in by_id[2]["result"]["tools"]} >= {"wrench_status"}
    call = by_id[3]["result"]
    assert call["isError"] is False
    assert json.loads(call["content"][0]["text"])["count"] == 0
