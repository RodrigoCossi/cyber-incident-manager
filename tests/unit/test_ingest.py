"""Unit tests for POST /ingest handler — S3-A4 edge-case coverage."""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import azure.functions as func
import pytest

from backend.ingest.handler import ingest

_VALID_EVENT = {
    "event_id": "evt-001",
    "timestamp": "2026-04-19T08:00:00Z",
    "source_system": "WindowsSecurity",
    "event_type": "authentication",
    "severity": "high",
    "entities": {"user": "alice"},
    "raw_data": {},
}


def _make_request(body: object) -> func.HttpRequest:
    return func.HttpRequest(
        method="POST",
        url="http://localhost/api/ingest",
        params={},
        headers={"Content-Type": "application/json"},
        body=json.dumps(body).encode(),
    )


class TestIngestHandler:

    def test_oversized_batch_returns_400(self):
        body = {"events": [_VALID_EVENT] * 10_001}
        req = _make_request(body)
        response = ingest(req)
        assert response.status_code == 400
        error = json.loads(response.get_body())["error"]
        assert "10000" in error or "10_000" in error or "maximum" in error.lower()

    def test_exactly_10000_events_accepted(self):
        body = {"events": [_VALID_EVENT] * 10_000}
        req = _make_request(body)
        with patch("ingest.parsers.parse_event", return_value=_VALID_EVENT), \
             patch("shared.uem.assign_correlation_id", return_value="cid-test"), \
             patch("shared.uem.validate_batch", return_value=[]), \
             patch("shared.adx_client.write_events", return_value=10_000), \
             patch("shared.blob_client.write_batch", return_value="https://blob/url"):
            response = ingest(req)
        assert response.status_code == 202

    def test_missing_events_key_returns_400(self):
        req = _make_request({"not_events": []})
        response = ingest(req)
        assert response.status_code == 400

    def test_invalid_json_returns_400(self):
        req = func.HttpRequest(
            method="POST",
            url="http://localhost/api/ingest",
            params={},
            headers={},
            body=b"not json",
        )
        response = ingest(req)
        assert response.status_code == 400
