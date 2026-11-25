"""MCP server — wrench as a tool source for AI assistants (read-only).

A minimal Model Context Protocol server (protocol 2024-11-05) over stdio:
newline-delimited JSON-RPC 2.0, stdlib only. Any MCP client (Claude Desktop,
OpenClaw, Cursor, ...) can point at ``wrench mcp`` and ask this box how it is
doing — the tools reuse the exact data shapes the ``--json`` commands emit.

Deliberately read-only: every tool observes, none mutates — no patrol runs,
no notification mark-read, no pruning, no fixes. ``readOnlyHint`` is set on
each tool so clients can skip confirmation prompts. Running patrols or fixes
stays with the operator (CLI) and the scheduler.

Transport notes: requests arrive one JSON object per line on stdin; responses
leave the same way on stdout. Anything that is not valid JSON-RPC gets a
protocol error; a tool that raises returns an ``isError`` tool result (the
server never dies on a bad call). Logs would corrupt the stream, so there are
none — diagnostics go to stderr.
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Callable

from . import __version__

PROTOCOL_VERSION = "2024-11-05"

_NO_PARAMS = {"type": "object", "properties": {}, "additionalProperties": False}


def _ctx():
    from .config import load_config
    from .store import Store
    cfg = load_config()
    return cfg, Store(cfg.db_path)


# ---------------- tools (all read-only) ----------------

def _tool_status(args: dict) -> dict:
    """Same shape as ``wrench status --json``."""
    from . import sensors
    from .cli import _posture_brief, _unread_count
    cfg, store = _ctx()
    try:
        data = sensors.status_snapshot(store)
        return {
            "os": data.get("os", {}),
            "docker": data.get("docker"),
            "gpu": data.get("gpu"),
            "anomalies_24h": data.get("anomalies_24h", []),
            "unread_notifications": _unread_count(cfg),
            "posture": _posture_brief(cfg, store),
        }
    finally:
        store.close()


def _tool_score(args: dict) -> dict:
    """Same shape as ``wrench score --json`` (health posture, 0-100)."""
    from . import posture
    cfg, store = _ctx()
    try:
        return posture.compute(cfg, store)
    finally:
        store.close()


def _tool_report(args: dict) -> dict:
    """Latest patrol report(s) — the ``wrench report --json`` shape. Viewing
    through MCP never marks notifications read (read-only contract)."""
    last = int(args.get("last", 1) or 1)
    last = max(1, min(50, last))
    _cfg, store = _ctx()
    try:
        patrols = store.recent_patrols(last)
        return {"count": len(patrols), "patrols": [{
            "ts": p["ts"], "status": p["status"], "summary": p["summary"],
            "model": p.get("model"), "tokens": p.get("tokens"),
            "findings": p.get("findings", []),
        } for p in patrols]}
    finally:
        store.close()


def _tool_doctor(args: dict) -> dict:
    """Environment/config health — a compact ``wrench doctor --json``."""
    from . import agent as agent_mod, platforms
    from .cli import _doctor_facts
    from .config import CONFIG_PATH
    cfg, store = _ctx()
    try:
        caps = platforms.capabilities()
        usable, why = agent_mod.brain_status(cfg)
        checks: dict = {
            "platform": caps["platform"],
            "scheduler": caps["service_manager"],
            "config_path": str(CONFIG_PATH) if CONFIG_PATH.exists() else None,
            "provider": cfg.provider,
            "model": cfg.model,
            "policy_tier": cfg.policy_tier,
            "db_path": str(cfg.db_path),
            "brain": {"configured": usable, "reason": why},
        }
        checks.update(_doctor_facts(cfg, store))
        return {"healthy": checks["audit"]["intact"], "checks": checks}
    finally:
        store.close()


def _tool_notifications(args: dict) -> dict:
    """Notification inbox (unread by default; ``all`` for history). Never
    marks anything read."""
    from . import notifications
    cfg, _store = _ctx()
    _store.close()
    rows = (notifications.read_all(cfg.data_dir) if args.get("all")
            else notifications.unread(cfg.data_dir))
    limit = max(1, min(200, int(args.get("limit", 50) or 50)))
    return {"count": len(rows), "notifications": rows[-limit:]}


def _tool_fleet(args: dict) -> dict:
    """Fleet rollup when this box is a hub; nodes with status colors."""
    from . import fleet
    cfg, store = _ctx()
    try:
        st = fleet.settings_from(cfg)
        if not fleet.hub_active(store, st):
            return {"configured": False,
                    "detail": "this machine is not an active fleet hub"}
        states = fleet.node_states(store, st)
        return {"configured": True, "summary": fleet.fleet_summary(states),
                "nodes": states}
    finally:
        store.close()


TOOLS: dict[str, tuple[Callable[[dict], dict], str, dict]] = {
    "wrench_status": (_tool_status,
                      "Current machine health: CPU/memory/disk gauges, docker and GPU "
                      "if present, anomalies from the last 24h, unread notification "
                      "count and the health-score brief.", _NO_PARAMS),
    "wrench_health_score": (_tool_score,
                            "The 0-100 health score with grade, per-pillar breakdown "
                            "and top issues.", _NO_PARAMS),
    "wrench_latest_report": (_tool_report,
                             "The most recent patrol report(s): status, summary and "
                             "findings. Does not mark notifications read.",
                             {"type": "object", "properties": {
                                 "last": {"type": "integer", "minimum": 1, "maximum": 50,
                                          "description": "how many patrols (default 1)"}},
                              "additionalProperties": False}),
    "wrench_doctor": (_tool_doctor,
                      "Config and environment health: provider/model, policy tier, "
                      "audit-chain integrity, data-store size and retention, fleet "
                      "roles.", _NO_PARAMS),
    "wrench_notifications": (_tool_notifications,
                             "Notification inbox (unread by default). Read-only: "
                             "never marks anything read.",
                             {"type": "object", "properties": {
                                 "all": {"type": "boolean",
                                         "description": "include read history"},
                                 "limit": {"type": "integer", "minimum": 1, "maximum": 200,
                                           "description": "max rows (default 50)"}},
                              "additionalProperties": False}),
    "wrench_fleet_summary": (_tool_fleet,
                             "Fleet rollup when this machine is a hub: node count by "
                             "status color and per-node state.", _NO_PARAMS),
}


# ---------------- JSON-RPC plumbing ----------------

def _result(req_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle(msg: dict) -> dict | None:
    """One request → one response dict (None for notifications)."""
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        return _result(req_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "wrench", "version": __version__},
            "instructions": "Read-only observability for this machine. Tools report "
                            "health, patrol findings, notifications and fleet state; "
                            "none of them change anything.",
        })
    if method.startswith("notifications/"):
        return None                      # notifications never get a response
    if req_id is None:
        return None                      # unknown notification — ignore
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": [{
            "name": name,
            "description": desc,
            "inputSchema": schema,
            "annotations": {"readOnlyHint": True, "destructiveHint": False,
                            "openWorldHint": False},
        } for name, (_fn, desc, schema) in TOOLS.items()]})
    if method == "tools/call":
        name = (params.get("name") or "")
        if name not in TOOLS:
            return _error(req_id, -32602, f"unknown tool: {name}")
        fn = TOOLS[name][0]
        try:
            data = fn(params.get("arguments") or {})
            data.setdefault("generated_at", round(time.time(), 3))
            text = json.dumps(data, ensure_ascii=False, default=str)
            return _result(req_id, {"content": [{"type": "text", "text": text}],
                                    "isError": False})
        except Exception as e:  # noqa: BLE001 — a bad call must not kill the server
            return _result(req_id, {"content": [{"type": "text",
                                                 "text": f"{type(e).__name__}: {e}"}],
                                    "isError": True})
    return _error(req_id, -32601, f"method not found: {method}")


def serve(stdin=None, stdout=None) -> None:
    """Read newline-delimited JSON-RPC from stdin until EOF."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            stdout.write(json.dumps(_error(None, -32700, "parse error")) + "\n")
            stdout.flush()
            continue
        resp = handle(msg) if isinstance(msg, dict) else _error(None, -32600,
                                                                "invalid request")
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
