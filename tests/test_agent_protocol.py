"""Agent protocol normalization — tolerate small-model JSON flubs."""

from wrench.agent import _normalize_action


def test_canonical_tool_shape_untouched():
    obj = {"action": "tool", "tool": "run_diag", "args": {"command": "df -h"}}
    assert _normalize_action(obj) == obj


def test_final_untouched():
    obj = {"action": "final", "answer": "all good"}
    assert _normalize_action(obj) == obj


def test_tool_name_in_action_field():
    # seen live from qwen2.5:3b during the ollama guided-setup smoke test
    obj = {"action": "run_diag", "tool": "run_diag", "args": {"command": "date +%s"}}
    n = _normalize_action(obj)
    assert n["action"] == "tool" and n["tool"] == "run_diag"
    assert n["args"] == {"command": "date +%s"}


def test_tool_key_without_action():
    n = _normalize_action({"tool": "read_logs", "args": {"unit": "sshd"}})
    assert n["action"] == "tool" and n["tool"] == "read_logs"


def test_unknown_action_left_alone():
    obj = {"action": "think", "note": "hmm"}
    assert _normalize_action(obj) == obj


# ---- extract_json: only an object is an action ----

def test_extract_json_takes_the_first_object_from_a_list():
    # seen live from Qwen on vLLM: several actions in one reply, as a JSON list.
    # A list reached the agent loop and crashed the patrol ('list' has no 'get').
    from wrench.providers import extract_json
    raw = '[{"action": "tool", "tool": "run_diag", "args": {"command": "df -h"}}, {"action": "final"}]'
    assert extract_json(raw) == {"action": "tool", "tool": "run_diag",
                                 "args": {"command": "df -h"}}


def test_extract_json_ignores_json_that_is_not_an_object():
    from wrench.providers import extract_json
    assert extract_json("[]") is None
    assert extract_json("[1, 2, 3]") is None
    assert extract_json('"all good"') is None
    assert extract_json("42") is None
    assert extract_json("null") is None
    assert extract_json('{"action": "final", "answer": "ok"}') == {"action": "final",
                                                                   "answer": "ok"}
