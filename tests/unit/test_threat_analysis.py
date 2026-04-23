"""Unit tests for threat_analysis handler helpers (S2-B1).

Only tests pure functions — no Azure SDK, no OpenAI, no Cosmos DB.
"""
import json

import jsonschema
import pytest

from backend.threat_analysis.handler import (
    _build_search_query,
    _build_user_message,
    _extract_technique_hints,
    _format_rag_context,
    _resolve_vertex_label,
    _stamp_timestamp,
    _validate_output,
)

# ── Fixtures ──────────────────────────────────────────────────────────────────

VALID_CLASSIFICATION = {
    "incident_id": "INC-TEST001",
    "classification_timestamp": "2026-04-23T10:00:00+00:00",
    "overall_confidence": 0.92,
    "steps": [
        {
            "step_id": 1,
            "tactic": "initial-access",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "confidence": 0.95,
            "evidence_event_ids": ["evt-001", "evt-002"],
            "missing_evidence": [],
            "rationale": "External RDP login from Tor exit node using service account.",
        },
        {
            "step_id": 2,
            "tactic": "execution",
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "confidence": 0.90,
            "evidence_event_ids": ["evt-003"],
            "missing_evidence": ["Parent process visibility"],
            "rationale": "PowerShell launched with -EncodedCommand from explorer.exe.",
        },
    ],
    "sigma_rule_matches": [
        {
            "rule_id": "sigma-001",
            "title": "Suspicious PowerShell Encoded Command",
            "matched_event_ids": ["evt-003"],
        }
    ],
}

HIGH_SEVERITY_EVENT = {
    "event_id": "evt-001",
    "timestamp": "2026-04-23T09:00:00Z",
    "source_system": "Sysmon",
    "event_type": "process_creation",
    "severity": "high",
    "entities": {"process": "powershell.exe", "host": "WS-042"},
    "raw_data": {"CommandLine": "powershell.exe -EncodedCommand abc123"},
    "tags": ["T1059.001"],
}

LOW_SEVERITY_EVENT = {
    "event_id": "evt-noise",
    "timestamp": "2026-04-23T09:01:00Z",
    "source_system": "WindowsSecurity",
    "event_type": "authentication",
    "severity": "low",
    "entities": {"user": "alice", "host": "DC-01"},
    "tags": [],
}

# ── _extract_technique_hints ───────────────────────────────────────────────────

def test_extract_technique_hints_returns_t_tags():
    events = [
        {"tags": ["T1078", "some_other_tag"]},
        {"tags": ["T1059.001"]},
        {"tags": []},
    ]
    hints = _extract_technique_hints(events)
    assert set(hints) == {"T1078", "T1059.001"}


def test_extract_technique_hints_deduplicates():
    events = [{"tags": ["T1078"]}, {"tags": ["T1078"]}]
    hints = _extract_technique_hints(events)
    assert hints.count("T1078") == 1


def test_extract_technique_hints_ignores_non_t_tags():
    events = [{"tags": ["sigma-123", "noise", "alert"]}]
    hints = _extract_technique_hints(events)
    assert hints == []


def test_extract_technique_hints_empty_events():
    assert _extract_technique_hints([]) == []


def test_extract_technique_hints_missing_tags_field():
    assert _extract_technique_hints([{"event_id": "x"}]) == []


# ── _build_search_query ───────────────────────────────────────────────────────

def test_build_search_query_uses_command_line_for_high_severity():
    query = _build_search_query([HIGH_SEVERITY_EVENT])
    assert "powershell.exe -EncodedCommand abc123" in query


def test_build_search_query_falls_back_to_process_name():
    ev = {**HIGH_SEVERITY_EVENT, "raw_data": {}}
    query = _build_search_query([ev])
    assert "powershell.exe" in query


def test_build_search_query_skips_low_severity():
    query = _build_search_query([LOW_SEVERITY_EVENT])
    assert "lateral movement" in query  # default fallback


def test_build_search_query_default_when_no_high_severity():
    query = _build_search_query([])
    assert query == "lateral movement credential dumping exfiltration"


def test_build_search_query_caps_at_500_chars():
    long_cmd = "x" * 600
    ev = {**HIGH_SEVERITY_EVENT, "raw_data": {"CommandLine": long_cmd}}
    assert len(_build_search_query([ev])) <= 500


# ── _format_rag_context ───────────────────────────────────────────────────────

def test_format_rag_context_returns_empty_when_no_hits():
    assert _format_rag_context([], []) == ""


def test_format_rag_context_includes_technique_id():
    mitre_hits = [
        {
            "technique_id": "T1078",
            "name": "Valid Accounts",
            "tactic": ["initial-access"],
            "detection": "Monitor for unusual logins",
        }
    ]
    context = _format_rag_context(mitre_hits, [])
    assert "T1078" in context
    assert "Valid Accounts" in context
    assert "Monitor for unusual logins" in context


def test_format_rag_context_includes_sigma_rule():
    sigma_hits = [
        {
            "rule_id": "sigma-001",
            "title": "Suspicious PS Command",
            "level": "high",
            "detection_logic": "EventID: 1 | powershell -enc",
        }
    ]
    context = _format_rag_context([], sigma_hits)
    assert "sigma-001" in context
    assert "Suspicious PS Command" in context


def test_format_rag_context_both_sections():
    mitre_hits = [{"technique_id": "T1003.001", "name": "LSASS Memory", "tactic": ["credential-access"], "detection": ""}]
    sigma_hits = [{"rule_id": "r1", "title": "LSASS Dump", "level": "critical", "detection_logic": "procdump"}]
    context = _format_rag_context(mitre_hits, sigma_hits)
    assert "MITRE ATT&CK Context" in context
    assert "Sigma Rule Context" in context


# ── _build_user_message ───────────────────────────────────────────────────────

def test_build_user_message_structure():
    msg = _build_user_message("INC-001", [HIGH_SEVERITY_EVENT], "some rag context")
    parsed = json.loads(msg)
    assert parsed["incident_id"] == "INC-001"
    assert len(parsed["events"]) == 1
    assert parsed["rag_context"] == "some rag context"


def test_build_user_message_omits_rag_context_when_empty():
    msg = _build_user_message("INC-001", [], "")
    parsed = json.loads(msg)
    assert "rag_context" not in parsed


# ── _validate_output ──────────────────────────────────────────────────────────

def test_validate_output_passes_for_valid():
    _validate_output(VALID_CLASSIFICATION)


def test_validate_output_raises_for_missing_required_field():
    bad = {k: v for k, v in VALID_CLASSIFICATION.items() if k != "overall_confidence"}
    with pytest.raises(jsonschema.ValidationError):
        _validate_output(bad)


def test_validate_output_raises_for_bad_technique_id():
    bad = {
        **VALID_CLASSIFICATION,
        "steps": [
            {
                **VALID_CLASSIFICATION["steps"][0],
                "technique_id": "NOT_VALID",
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        _validate_output(bad)


def test_validate_output_raises_for_out_of_range_confidence():
    bad = {**VALID_CLASSIFICATION, "overall_confidence": 1.5}
    with pytest.raises(jsonschema.ValidationError):
        _validate_output(bad)


def test_validate_output_accepts_sub_technique():
    classification = {
        **VALID_CLASSIFICATION,
        "steps": [
            {
                **VALID_CLASSIFICATION["steps"][0],
                "technique_id": "T1059.001",
            }
        ],
    }
    _validate_output(classification)


# ── _stamp_timestamp ──────────────────────────────────────────────────────────

def test_stamp_timestamp_sets_incident_id_and_timestamp():
    result = _stamp_timestamp({}, "INC-TEST")
    assert result["incident_id"] == "INC-TEST"
    assert "classification_timestamp" in result
    assert result["classification_timestamp"].endswith("+00:00")


# ── _resolve_vertex_label ─────────────────────────────────────────────────────

def test_resolve_vertex_label_string_key():
    vertex = {"id": "chain-abc", "label": "Chain", "incident_id": "INC-001"}
    assert _resolve_vertex_label(vertex) == "Chain"


def test_resolve_vertex_label_t_enum_like_key():
    class FakeT:
        def __str__(self):
            return "T.label"

    vertex = {FakeT(): "Chain", "id": "chain-abc"}
    assert _resolve_vertex_label(vertex) == "Chain"


def test_resolve_vertex_label_returns_empty_when_absent():
    vertex = {"id": "chain-abc", "incident_id": "INC-001"}
    assert _resolve_vertex_label(vertex) == ""


def test_resolve_vertex_label_case_insensitive_key_match():
    vertex = {"id": "v1", "LABEL": "User"}
    assert _resolve_vertex_label(vertex) == "User"
