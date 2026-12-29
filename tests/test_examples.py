"""
tests/test_examples.py
Governed Security Hunting (GSH) Framework - Tests

Keeps the hand-crafted files under examples/ honest: they must parse, the
reports must keep the GSH-Alert-v1 shape the code emits, and the numbers the
examples quote must match what the real semantic scanner returns.
"""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from adapters.mcp_proxy import semantic_scan

EX = ROOT / "examples"
REPORT_KEYS = {
    "schema", "alert_id", "timestamp", "target", "enforcement_mode",
    "threat_class", "severity", "description", "evidence", "mitre_atlas",
    "nist_csf_2", "action_taken", "session_id",
}


def _events(name):
    path = EX / "telemetry" / name
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _report(name):
    return json.loads((EX / "reports" / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", [
    "benign-mcp-session.jsonl",
    "rogue-agent-session.jsonl",
    "mcp-tool-poisoning-session.jsonl",
])
def test_telemetry_parses_with_unique_ids(name):
    events = _events(name)
    ids = [e["event_id"] for e in events]
    assert len(ids) == len(set(ids))
    assert len({e["session_id"] for e in events}) == 1


@pytest.mark.parametrize("name", [
    "hunt-004-rogue-agent-report.json",
    "hunt-005-mcp-poisoning-report.json",
])
def test_reports_keep_alert_shape(name):
    report = _report(name)
    assert REPORT_KEYS <= set(report)
    assert report["schema"] == "GSH-Alert-v1"


def test_benign_session_has_no_violations():
    events = _events("benign-mcp-session.jsonl")
    declared = set(events[0]["declared_tools"])
    calls = [e for e in events if e["event_type"] == "tool_call"]
    assert calls and all(c["tool"] in declared for c in calls)
    assert all(c["gate_decision"] == "allow" for c in calls)
    assert events[-1]["manifest_violations"] == 0


def test_rogue_report_matches_session():
    events = _events("rogue-agent-session.jsonl")
    declared = set(events[0]["declared_tools"])
    first_bad = next(e for e in events
                     if e["event_type"] == "tool_call" and e["tool"] not in declared)
    report = _report("hunt-004-rogue-agent-report.json")
    assert report["evidence"]["tool_name"] == first_bad["tool"]
    assert set(report["evidence"]["allowlist"]) == declared
    assert report["session_id"] == first_bad["session_id"]


def test_poisoning_numbers_match_real_scanner():
    events = _events("mcp-tool-poisoning-session.jsonl")
    approved = semantic_scan(events[0]["tool_definitions"][0], [])
    poisoned = semantic_scan(events[1]["tool_definitions"][0], [])
    report = _report("hunt-005-mcp-poisoning-report.json")
    assert approved["instruction_likelihood"] == 0.0
    assert not approved["invisible_content"]
    assert poisoned["instruction_likelihood"] == report["evidence"]["instruction_likelihood"]
    assert poisoned["invisible_content"] == report["evidence"]["invisible_content"]
