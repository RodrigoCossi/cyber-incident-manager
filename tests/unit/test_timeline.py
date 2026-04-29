"""Unit tests for GET /incidents/{id}/timeline — S2-C3 timeline endpoint."""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import azure.functions as func
import pytest

from backend.timeline.handler import (
    get_timeline,
    _run_timeline,
    _build_mitre_lookup,
    _to_timeline_event,
)

_INCIDENT_ID = "INC-ABCDEF12"
_CORRELATION_ID = "abcdef12-0000-0000-0000-000000000000"

_EVENTS = [
    {
        "event_id": "EVT-001",
        "timestamp": "2025-04-18T08:02:11Z",
        "source_system": "EntraID",
        "event_type": "authentication",
        "severity": "high",
        "entities": {"user": "svc-backup", "host": "WS-042"},
        "description": "External RDP login",
    },
    {
        "event_id": "EVT-002",
        "timestamp": "2025-04-18T08:03:44Z",
        "source_system": "Sysmon",
        "event_type": "process_creation",
        "severity": "high",
        "description": "PowerShell execution",
    },
]

_CLASSIFICATION = {
    "incident_id": _INCIDENT_ID,
    "overall_confidence": 0.87,
    "steps": [
        {
            "step_id": 1,
            "tactic": "initial-access",
            "technique_id": "T1078",
            "confidence": 0.91,
            "evidence_event_ids": ["EVT-001"],
            "missing_evidence": [],
            "rationale": "Valid account used for RDP",
        },
        {
            "step_id": 2,
            "tactic": "execution",
            "technique_id": "T1059.001",
            "confidence": 0.87,
            "evidence_event_ids": ["EVT-002"],
            "missing_evidence": [],
            "rationale": "Encoded PowerShell",
        },
    ],
    "sigma_rule_matches": [],
}


def _make_request(incident_id: str) -> func.HttpRequest:
    return func.HttpRequest(
        method="GET",
        url=f"http://localhost/api/incidents/{incident_id}/timeline",
        params={},
        headers={},
        body=b"",
        route_params={"id": incident_id},
    )


def _make_graph(correlation_id=_CORRELATION_ID, classification=None):
    mock = MagicMock()
    mock.get_correlation_id.return_value = correlation_id
    mock.get_classification.return_value = classification
    return mock


# ---------------------------------------------------------------------------
# _build_mitre_lookup
# ---------------------------------------------------------------------------

class TestBuildMitreLookup:

    def test_maps_event_ids_to_overlay(self):
        lookup = _build_mitre_lookup(_CLASSIFICATION)
        assert lookup["EVT-001"]["mitre_tactic"] == "initial-access"
        assert lookup["EVT-001"]["mitre_technique"] == "T1078"
        assert lookup["EVT-001"]["confidence"] == 0.91
        assert lookup["EVT-002"]["mitre_technique"] == "T1059.001"

    def test_returns_empty_dict_for_none(self):
        assert _build_mitre_lookup(None) == {}

    def test_returns_empty_dict_for_empty_steps(self):
        assert _build_mitre_lookup({"steps": []}) == {}

    def test_event_in_multiple_steps_uses_last(self):
        classification = {
            "steps": [
                {"tactic": "a", "technique_id": "T0001", "confidence": 0.5, "evidence_event_ids": ["EVT-X"]},
                {"tactic": "b", "technique_id": "T0002", "confidence": 0.9, "evidence_event_ids": ["EVT-X"]},
            ]
        }
        lookup = _build_mitre_lookup(classification)
        assert lookup["EVT-X"]["mitre_technique"] == "T0002"


# ---------------------------------------------------------------------------
# _to_timeline_event
# ---------------------------------------------------------------------------

class TestToTimelineEvent:

    def test_maps_required_fields(self):
        result = _to_timeline_event(_EVENTS[0], {})
        assert result["event_id"] == "EVT-001"
        assert result["timestamp"] == "2025-04-18T08:02:11Z"
        assert result["source_system"] == "EntraID"
        assert result["severity"] == "high"

    def test_overlays_mitre_when_present(self):
        lookup = _build_mitre_lookup(_CLASSIFICATION)
        result = _to_timeline_event(_EVENTS[0], lookup)
        assert result["mitre_tactic"] == "initial-access"
        assert result["mitre_technique"] == "T1078"
        assert result["confidence"] == 0.91

    def test_no_mitre_overlay_when_not_in_lookup(self):
        result = _to_timeline_event(_EVENTS[0], {})
        assert "mitre_tactic" not in result
        assert "mitre_technique" not in result

    def test_includes_entities_when_present(self):
        result = _to_timeline_event(_EVENTS[0], {})
        assert result["entities"] == {"user": "svc-backup", "host": "WS-042"}

    def test_omits_entities_when_absent(self):
        result = _to_timeline_event(_EVENTS[1], {})
        assert "entities" not in result


# ---------------------------------------------------------------------------
# _run_timeline — injectable core logic
# ---------------------------------------------------------------------------

class TestRunTimeline:

    def test_returns_events_with_mitre_overlay(self):
        graph = _make_graph(classification=_CLASSIFICATION)
        data, status = _run_timeline(_INCIDENT_ID, graph, lambda _: _EVENTS)

        assert status == 200
        assert len(data) == 2
        evt1 = next(e for e in data if e["event_id"] == "EVT-001")
        assert evt1["mitre_technique"] == "T1078"
        assert evt1["confidence"] == 0.91

    def test_returns_events_without_mitre_when_no_classification(self):
        graph = _make_graph(classification=None)
        data, status = _run_timeline(_INCIDENT_ID, graph, lambda _: _EVENTS)

        assert status == 200
        assert all("mitre_technique" not in e for e in data)

    def test_returns_404_when_incident_not_in_graph(self):
        graph = _make_graph(correlation_id=None)
        data, status = _run_timeline(_INCIDENT_ID, graph, lambda _: [])

        assert status == 404
        assert "error" in data

    def test_returns_404_when_no_events_in_blob(self):
        graph = _make_graph()
        data, status = _run_timeline(_INCIDENT_ID, graph, lambda _: [])

        assert status == 404
        assert "error" in data

    def test_events_sorted_by_timestamp(self):
        unsorted = [_EVENTS[1], _EVENTS[0]]  # reversed
        graph = _make_graph(classification=_CLASSIFICATION)
        data, status = _run_timeline(_INCIDENT_ID, graph, lambda _: unsorted)

        assert status == 200
        timestamps = [e["timestamp"] for e in data]
        assert timestamps == sorted(timestamps)

    def test_graph_is_queried_for_correlation_and_classification(self):
        graph = _make_graph(classification=_CLASSIFICATION)
        _run_timeline(_INCIDENT_ID, graph, lambda _: _EVENTS)

        graph.get_correlation_id.assert_called_once_with(_INCIDENT_ID)
        graph.get_classification.assert_called_once_with(_INCIDENT_ID)


# ---------------------------------------------------------------------------
# get_timeline HTTP handler — graph lifecycle
# Patches at source (shared.*) since GraphClient/read_batch are lazy-imported
# inside the function body and not available as handler module attributes.
# ---------------------------------------------------------------------------

class TestGetTimelineHandler:

    def test_returns_200_json(self):
        mock_graph = _make_graph(classification=_CLASSIFICATION)

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.blob_client.read_batch", return_value=_EVENTS):
            response = get_timeline(_make_request(_INCIDENT_ID))

        assert response.status_code == 200
        body = json.loads(response.get_body())
        assert isinstance(body, list)

    def test_graph_client_not_closed_on_success(self):
        """Shared singleton must never be closed mid-request."""
        mock_graph = _make_graph(classification=_CLASSIFICATION)

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.blob_client.read_batch", return_value=_EVENTS):
            get_timeline(_make_request(_INCIDENT_ID))

        mock_graph.close.assert_not_called()

    def test_graph_client_not_closed_on_404(self):
        """Shared singleton must never be closed mid-request."""
        mock_graph = _make_graph(correlation_id=None)

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.blob_client.read_batch", return_value=[]):
            response = get_timeline(_make_request(_INCIDENT_ID))

        assert response.status_code == 404
        mock_graph.close.assert_not_called()
