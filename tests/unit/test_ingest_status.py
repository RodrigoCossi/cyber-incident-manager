"""Unit tests for GET /ingest/status/{correlationId} — S2-B3 status endpoint."""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import azure.functions as func
import pytest

from backend.ingest.handler import ingest_status

_CORRELATION_ID = "abcdef12-0000-0000-0000-000000000000"

_STATUS_ALL_DONE = {
    "ingest": "done",
    "correlate": "done",
    "classify": "done",
    "narrate": "done",
}

_STATUS_IN_PROGRESS = {
    "ingest": "done",
    "correlate": "running",
    "classify": "idle",
    "narrate": "idle",
}


def _make_request(correlation_id: str) -> func.HttpRequest:
    return func.HttpRequest(
        method="GET",
        url=f"http://localhost/api/ingest/status/{correlation_id}",
        params={},
        headers={},
        body=b"",
        route_params={"correlationId": correlation_id},
    )


class TestIngestStatusEndpoint:

    def test_returns_200_with_status_map(self):
        mock_graph = MagicMock()
        mock_graph.get_pipeline_status.return_value = _STATUS_ALL_DONE

        with patch("backend.ingest.handler.GraphClient", return_value=mock_graph):
            response = ingest_status(_make_request(_CORRELATION_ID))

        assert response.status_code == 200
        body = json.loads(response.get_body())
        assert body == _STATUS_ALL_DONE

    def test_returns_404_when_no_status_found(self):
        mock_graph = MagicMock()
        mock_graph.get_pipeline_status.return_value = None

        with patch("backend.ingest.handler.GraphClient", return_value=mock_graph):
            response = ingest_status(_make_request(_CORRELATION_ID))

        assert response.status_code == 404
        body = json.loads(response.get_body())
        assert "error" in body

    def test_returns_in_progress_status(self):
        mock_graph = MagicMock()
        mock_graph.get_pipeline_status.return_value = _STATUS_IN_PROGRESS

        with patch("backend.ingest.handler.GraphClient", return_value=mock_graph):
            response = ingest_status(_make_request(_CORRELATION_ID))

        assert response.status_code == 200
        body = json.loads(response.get_body())
        assert body["correlate"] == "running"
        assert body["classify"] == "idle"

    def test_graph_client_is_closed_after_call(self):
        mock_graph = MagicMock()
        mock_graph.get_pipeline_status.return_value = _STATUS_ALL_DONE

        with patch("backend.ingest.handler.GraphClient", return_value=mock_graph):
            ingest_status(_make_request(_CORRELATION_ID))

        mock_graph.close.assert_called_once()

    def test_graph_client_closed_even_on_exception(self):
        mock_graph = MagicMock()
        mock_graph.get_pipeline_status.side_effect = Exception("Cosmos DB timeout")

        with patch("backend.ingest.handler.GraphClient", return_value=mock_graph):
            with pytest.raises(Exception, match="Cosmos DB timeout"):
                ingest_status(_make_request(_CORRELATION_ID))

        mock_graph.close.assert_called_once()
