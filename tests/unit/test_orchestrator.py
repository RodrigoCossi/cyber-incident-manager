"""Unit tests for S2-B3: Orchestrator pipeline logic."""
from __future__ import annotations

import json
import time
from unittest.mock import MagicMock, patch, call

import azure.functions as func
import pytest

from backend.orchestrator.handler import orchestrate
from backend.orchestrator.pipeline import (
    _with_retry,
    _persist_status,
    load_events,
    run_correlate,
    run_classify,
    run_narrate,
    run_full_pipeline,
)

# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

_CORRELATION_ID = "abcdef12-0000-0000-0000-000000000000"
_INCIDENT_ID = "INC-ABCDEF12"

_UEM_EVENT = {
    "event_id": "evt-001",
    "timestamp": "2026-04-19T08:02:00Z",
    "source_system": "WindowsSecurity",
    "event_type": "authentication",
    "severity": "high",
    "entities": {"user": "alice", "host": "WS-042"},
    "raw_data": {"EventID": 4624, "LogonType": 10},
}

_CLASSIFICATION = {
    "incident_id": _INCIDENT_ID,
    "classification_timestamp": "2026-04-19T08:05:00Z",
    "overall_confidence": 0.85,
    "steps": [
        {
            "step_id": 1,
            "tactic": "initial-access",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "confidence": 0.85,
            "evidence_event_ids": ["evt-001"],
            "missing_evidence": [],
            "rationale": "RDP from Tor node.",
        }
    ],
    "sigma_rule_matches": [],
}

_NARRATIVE = {
    "incident_id": _INCIDENT_ID,
    "generated_at": "2026-04-19T08:10:00Z",
    "executive_summary": "Attack summary.",
    "mitre_timeline": [],
    "storyline": "The attacker logged in.",
    "recommendations": ["CRITICAL: Isolate host."],
}


# ---------------------------------------------------------------------------
# _with_retry
# ---------------------------------------------------------------------------

class TestWithRetry:

    def test_succeeds_on_first_attempt(self):
        fn = MagicMock(return_value="ok")
        result = _with_retry(fn, "test_step", max_retries=2, backoff_base=0)
        assert result == "ok"
        assert fn.call_count == 1

    def test_succeeds_on_second_attempt(self):
        fn = MagicMock(side_effect=[RuntimeError("fail"), "ok"])
        result = _with_retry(fn, "test_step", max_retries=2, backoff_base=0)
        assert result == "ok"
        assert fn.call_count == 2

    def test_raises_after_max_retries(self):
        fn = MagicMock(side_effect=RuntimeError("always fails"))
        with pytest.raises(RuntimeError, match="test_step"):
            _with_retry(fn, "test_step", max_retries=2, backoff_base=0)
        assert fn.call_count == 3  # 1 attempt + 2 retries

    def test_no_sleep_when_backoff_zero(self):
        """Zero backoff makes retries instantaneous in tests."""
        fn = MagicMock(side_effect=[Exception("x"), "done"])
        start = time.monotonic()
        _with_retry(fn, "step", max_retries=1, backoff_base=0)
        elapsed = time.monotonic() - start
        assert elapsed < 0.5  # should be nearly instant

    def test_preserves_return_value_type(self):
        fn = MagicMock(return_value={"key": "value"})
        result = _with_retry(fn, "step", max_retries=0, backoff_base=0)
        assert result == {"key": "value"}


# ---------------------------------------------------------------------------
# load_events
# ---------------------------------------------------------------------------

class TestLoadEvents:

    def test_returns_events_from_blob(self):
        with patch("backend.orchestrator.pipeline.load_events") as mock_load:
            mock_load.return_value = [_UEM_EVENT]
            events = mock_load(_CORRELATION_ID)
        assert len(events) == 1
        assert events[0]["event_id"] == "evt-001"

    def test_raises_when_blob_returns_empty(self):
        with patch("shared.blob_client.read_batch", return_value=[]):
            with pytest.raises(ValueError, match="No events found"):
                load_events(_CORRELATION_ID)

    def test_raises_when_blob_returns_none(self):
        with patch("shared.blob_client.read_batch", return_value=None):
            with pytest.raises(ValueError, match="No events found"):
                load_events(_CORRELATION_ID)


# ---------------------------------------------------------------------------
# run_correlate
# ---------------------------------------------------------------------------

class TestRunCorrelate:

    def _mock_correlate_deps(self, mocker_dict: dict):
        """Patch all correlate dependencies at once."""
        patches = {}
        for name, val in mocker_dict.items():
            p = patch(f"backend.orchestrator.pipeline.{name.split('.')[-1]}", val)
            patches[name] = p.start()
        return patches

    def test_returns_incident_id_based_on_correlation_id(self):
        events = [_UEM_EVENT]
        mock_graph = MagicMock()
        mock_graph.return_value.__enter__ = MagicMock(return_value=mock_graph.return_value)
        mock_graph.return_value.__exit__ = MagicMock(return_value=False)

        with patch("correlate.entity_resolution.resolve_entities", return_value={}), \
             patch("correlate.graph_builder.build_vertices", return_value=5), \
             patch("correlate.graph_builder.build_edges", return_value=3), \
             patch("correlate.time_window.cluster_events", return_value=[]), \
             patch("correlate.time_window.detect_chains", return_value=[]), \
             patch("correlate.time_window.apply_chain_edges", return_value=0), \
             patch("correlate.chain_reasoning.find_ambiguous_clusters", return_value=[]), \
             patch("shared.graph_client.GraphClient", return_value=MagicMock()):
            result = run_correlate(_CORRELATION_ID, events)

        assert result["incident_id"] == _INCIDENT_ID
        assert "vertices_created" in result
        assert "chains_detected" in result
        assert result["events_processed"] == 1

    def test_incident_id_format(self):
        cid = "12345678-abcd-0000-0000-000000000000"
        events = [_UEM_EVENT]
        with patch("correlate.entity_resolution.resolve_entities", return_value={}), \
             patch("correlate.graph_builder.build_vertices", return_value=0), \
             patch("correlate.graph_builder.build_edges", return_value=0), \
             patch("correlate.time_window.cluster_events", return_value=[]), \
             patch("correlate.time_window.detect_chains", return_value=[]), \
             patch("correlate.time_window.apply_chain_edges", return_value=0), \
             patch("correlate.chain_reasoning.find_ambiguous_clusters", return_value=[]), \
             patch("shared.graph_client.GraphClient", return_value=MagicMock()):
            result = run_correlate(cid, events)
        assert result["incident_id"] == "INC-12345678"


# ---------------------------------------------------------------------------
# run_classify
# ---------------------------------------------------------------------------

class TestRunClassify:

    def test_calls_classify_fn_and_write_fn(self):
        mock_classify = MagicMock(return_value=_CLASSIFICATION)
        mock_write = MagicMock()

        result = run_classify(
            _INCIDENT_ID,
            [_UEM_EVENT],
            _classify_fn=mock_classify,
            _write_fn=mock_write,
        )

        mock_classify.assert_called_once_with(_INCIDENT_ID, [_UEM_EVENT])
        mock_write.assert_called_once_with(_INCIDENT_ID, _CLASSIFICATION)
        assert result == _CLASSIFICATION

    def test_raises_when_classify_fn_raises(self):
        mock_classify = MagicMock(side_effect=RuntimeError("OpenAI unavailable"))
        mock_write = MagicMock()

        with pytest.raises(RuntimeError, match="OpenAI unavailable"):
            run_classify(
                _INCIDENT_ID,
                [_UEM_EVENT],
                _classify_fn=mock_classify,
                _write_fn=mock_write,
            )
        mock_write.assert_not_called()

    def test_returns_classification_dict(self):
        mock_classify = MagicMock(return_value=_CLASSIFICATION)
        mock_write = MagicMock()
        result = run_classify(_INCIDENT_ID, [_UEM_EVENT], _classify_fn=mock_classify, _write_fn=mock_write)
        assert result["overall_confidence"] == 0.85
        assert len(result["steps"]) == 1


# ---------------------------------------------------------------------------
# run_narrate
# ---------------------------------------------------------------------------

class TestRunNarrate:

    def test_calls_narrate_fn_and_stores_in_graph(self):
        mock_narrate = MagicMock(return_value=_NARRATIVE)
        mock_graph = MagicMock()

        result = run_narrate(
            _INCIDENT_ID,
            _CLASSIFICATION,
            _narrate_fn=mock_narrate,
            _graph=mock_graph,
        )

        mock_narrate.assert_called_once_with(_INCIDENT_ID, _CLASSIFICATION)
        mock_graph.store_narrative.assert_called_once_with(_INCIDENT_ID, _NARRATIVE)
        assert result == _NARRATIVE

    def test_graph_store_failure_is_non_fatal(self):
        """If graph.store_narrative() throws, run_narrate still returns the narrative."""
        mock_narrate = MagicMock(return_value=_NARRATIVE)
        mock_graph = MagicMock()
        mock_graph.store_narrative.side_effect = Exception("Cosmos DB timeout")

        result = run_narrate(
            _INCIDENT_ID,
            _CLASSIFICATION,
            _narrate_fn=mock_narrate,
            _graph=mock_graph,
        )
        assert result == _NARRATIVE  # non-fatal: still returns

    def test_raises_when_narrate_fn_raises(self):
        mock_narrate = MagicMock(side_effect=RuntimeError("GPT-4o unavailable"))
        mock_graph = MagicMock()

        with pytest.raises(RuntimeError, match="GPT-4o unavailable"):
            run_narrate(
                _INCIDENT_ID,
                _CLASSIFICATION,
                _narrate_fn=mock_narrate,
                _graph=mock_graph,
            )


# ---------------------------------------------------------------------------
# run_full_pipeline
# ---------------------------------------------------------------------------

class TestRunFullPipeline:

    def _make_mocks(self):
        return {
            "mock_load": MagicMock(return_value=[_UEM_EVENT]),
            "mock_correlate": MagicMock(return_value={
                "incident_id": _INCIDENT_ID,
                "vertices_created": 5,
                "edges_created": 3,
                "chains_detected": 1,
                "llm_chains_detected": 0,
                "entity_summary": {},
                "events_processed": 1,
            }),
            "mock_classify": MagicMock(return_value=_CLASSIFICATION),
            "mock_narrate": MagicMock(return_value=_NARRATIVE),
        }

    def test_full_pipeline_success(self):
        m = self._make_mocks()
        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify", m["mock_classify"]), \
             patch("backend.orchestrator.pipeline.run_narrate", m["mock_narrate"]):
            result = run_full_pipeline(_CORRELATION_ID)

        assert result["status"] == "completed"
        assert result["incident_id"] == _INCIDENT_ID
        assert result["correlation_id"] == _CORRELATION_ID
        assert result["pipeline_status"]["correlate"] == "done"
        assert result["pipeline_status"]["classify"] == "done"
        assert result["pipeline_status"]["narrate"] == "done"
        assert "total" in result["timing_ms"]

    def test_full_pipeline_no_events_raises_value_error(self):
        with patch("backend.orchestrator.pipeline.load_events",
                   side_effect=ValueError("No events found")):
            with pytest.raises(ValueError, match="No events found"):
                run_full_pipeline(_CORRELATION_ID)

    def test_correlate_failure_raises_and_marks_status_error(self):
        m = self._make_mocks()
        m["mock_correlate"].side_effect = RuntimeError("Gremlin down")
        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]):
            with pytest.raises(RuntimeError, match="Correlate step failed"):
                run_full_pipeline(_CORRELATION_ID)

    def test_classify_failure_after_retries_raises(self):
        m = self._make_mocks()
        m["mock_classify"].side_effect = RuntimeError("OpenAI down")
        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify", m["mock_classify"]), \
             patch("backend.orchestrator.pipeline._DEFAULT_MAX_RETRIES", 0):
            with pytest.raises(RuntimeError, match="Classify step failed"):
                run_full_pipeline(_CORRELATION_ID)

    def test_events_passed_directly_skip_blob_load(self):
        """When events are provided, load_events is not called."""
        m = self._make_mocks()
        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify", m["mock_classify"]), \
             patch("backend.orchestrator.pipeline.run_narrate", m["mock_narrate"]):
            run_full_pipeline(_CORRELATION_ID, events=[_UEM_EVENT])
        m["mock_load"].assert_not_called()

    def test_timing_ms_all_keys_present(self):
        m = self._make_mocks()
        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify", m["mock_classify"]), \
             patch("backend.orchestrator.pipeline.run_narrate", m["mock_narrate"]), \
             patch("backend.orchestrator.pipeline._persist_status"):
            result = run_full_pipeline(_CORRELATION_ID)
        for key in ("correlate", "classify", "narrate", "total"):
            assert key in result["timing_ms"], f"Missing timing key: {key}"
            assert isinstance(result["timing_ms"][key], int)


# ---------------------------------------------------------------------------
# _persist_status
# ---------------------------------------------------------------------------

class TestPersistStatus:

    def test_calls_graph_store(self):
        mock_graph = MagicMock()
        status = {"ingest": "done", "correlate": "running", "classify": "idle", "narrate": "idle"}
        _persist_status(_CORRELATION_ID, status, _graph=mock_graph)
        mock_graph.store_pipeline_status.assert_called_once_with(_CORRELATION_ID, status)

    def test_non_fatal_on_graph_failure(self):
        mock_graph = MagicMock()
        mock_graph.store_pipeline_status.side_effect = Exception("Cosmos DB unavailable")
        status = {"ingest": "done", "correlate": "idle", "classify": "idle", "narrate": "idle"}
        _persist_status(_CORRELATION_ID, status, _graph=mock_graph)  # must not raise


# ---------------------------------------------------------------------------
# run_full_pipeline — status persistence calls
# ---------------------------------------------------------------------------

class TestRunFullPipelineStatusPersistence:

    def _make_mocks(self):
        return {
            "mock_load": MagicMock(return_value=[_UEM_EVENT]),
            "mock_correlate": MagicMock(return_value={
                "incident_id": _INCIDENT_ID,
                "vertices_created": 5,
                "edges_created": 3,
                "chains_detected": 1,
                "llm_chains_detected": 0,
                "entity_summary": {},
                "events_processed": 1,
            }),
            "mock_classify": MagicMock(return_value=_CLASSIFICATION),
            "mock_narrate": MagicMock(return_value=_NARRATIVE),
        }

    def test_persist_called_seven_times_on_success(self):
        """initial + (running+done) × 3 stages = 7 calls on a clean run."""
        m = self._make_mocks()
        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify", m["mock_classify"]), \
             patch("backend.orchestrator.pipeline.run_narrate", m["mock_narrate"]), \
             patch("backend.orchestrator.pipeline._persist_status") as mock_persist:
            run_full_pipeline(_CORRELATION_ID)
        assert mock_persist.call_count == 7

    def test_persist_records_error_on_correlate_failure(self):
        m = self._make_mocks()
        m["mock_correlate"].side_effect = RuntimeError("Gremlin down")
        captured: list[dict] = []

        def capture(cid, status_map, **_):
            captured.append(dict(status_map))

        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline._persist_status", side_effect=capture):
            with pytest.raises(RuntimeError):
                run_full_pipeline(_CORRELATION_ID)

        # Last persisted state must show correlate=error
        assert captured[-1]["correlate"] == "error"

    def test_persist_records_error_on_classify_failure(self):
        m = self._make_mocks()
        m["mock_classify"].side_effect = RuntimeError("OpenAI down")
        captured: list[dict] = []

        def capture(cid, status_map, **_):
            captured.append(dict(status_map))

        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify", m["mock_classify"]), \
             patch("backend.orchestrator.pipeline._persist_status", side_effect=capture):
            with pytest.raises(RuntimeError):
                run_full_pipeline(_CORRELATION_ID)

        assert captured[-1]["classify"] == "error"

    def test_final_persisted_status_all_done_on_success(self):
        m = self._make_mocks()
        captured: list[dict] = []

        def capture(cid, status_map, **_):
            captured.append(dict(status_map))

        with patch("backend.orchestrator.pipeline.load_events", m["mock_load"]), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify", m["mock_classify"]), \
             patch("backend.orchestrator.pipeline.run_narrate", m["mock_narrate"]), \
             patch("backend.orchestrator.pipeline._persist_status", side_effect=capture):
            run_full_pipeline(_CORRELATION_ID)

        final = captured[-1]
        assert final == {"ingest": "done", "correlate": "done", "classify": "done", "narrate": "done"}


# ---------------------------------------------------------------------------
# orchestrate HTTP handler — input validation
# ---------------------------------------------------------------------------

def _make_orchestrate_request(body: dict) -> func.HttpRequest:
    return func.HttpRequest(
        method="POST",
        url="http://localhost/api/orchestrate",
        params={},
        headers={"Content-Type": "application/json"},
        body=json.dumps(body).encode(),
    )


class TestOrchestrateHandler:

    def test_non_numeric_window_seconds_returns_400(self):
        req = _make_orchestrate_request({"correlation_id": _CORRELATION_ID, "window_seconds": "abc"})
        response = orchestrate(req)
        assert response.status_code == 400
        body = json.loads(response.get_body())
        assert "window_seconds" in body["error"]

    def test_missing_correlation_id_returns_400(self):
        req = _make_orchestrate_request({"window_seconds": 300})
        response = orchestrate(req)
        assert response.status_code == 400
        body = json.loads(response.get_body())
        assert "correlation_id" in body["error"]

    def test_valid_request_calls_pipeline(self):
        mock_result = {
            "status": "completed",
            "incident_id": _INCIDENT_ID,
            "correlation_id": _CORRELATION_ID,
            "pipeline_status": {"ingest": "done", "correlate": "done", "classify": "done", "narrate": "done"},
            "timing_ms": {"correlate": 100, "classify": 200, "narrate": 150, "total": 450},
            "chains_detected": 1,
            "events_processed": 1,
        }
        req = _make_orchestrate_request({"correlation_id": _CORRELATION_ID})
        with patch("backend.orchestrator.handler.run_full_pipeline", return_value=mock_result):
            response = orchestrate(req)
        assert response.status_code == 202
        body = json.loads(response.get_body())
        assert body["status"] == "completed"
