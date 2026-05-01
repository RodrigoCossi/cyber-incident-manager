"""Timeline handler — S2-C3.

GET /incidents/{id}/timeline

Loads raw UEM events from Blob Storage for the incident's correlation_id,
overlays MITRE ATT&CK classification data from the graph, and returns a
sorted TimelineEvent array matching the OpenAPI contract.
"""
from __future__ import annotations

import json
import logging
from typing import Any

import azure.functions as func

logger = logging.getLogger(__name__)

bp = func.Blueprint()


def _build_mitre_lookup(classification: dict | None) -> dict[str, dict]:
    """Build event_id → {mitre_tactic, mitre_technique, confidence} from classification steps."""
    if not classification:
        return {}
    lookup: dict[str, dict] = {}
    for step in classification.get("steps", []):
        overlay = {
            "mitre_tactic": step.get("tactic", ""),
            "mitre_technique": step.get("technique_id", ""),
            "confidence": step.get("confidence"),
        }
        for event_id in step.get("evidence_event_ids", []):
            lookup[event_id] = overlay
    return lookup


def _to_timeline_event(raw: dict, mitre_lookup: dict[str, dict]) -> dict:
    """Map a UEM event dict to a TimelineEvent-shaped dict."""
    event_id = raw.get("event_id", "")
    event: dict[str, Any] = {
        "event_id": event_id,
        "timestamp": raw.get("timestamp", ""),
        "source_system": raw.get("source_system", ""),
        "event_type": raw.get("event_type", ""),
        "severity": raw.get("severity", "low"),
    }
    if raw.get("entities"):
        event["entities"] = raw["entities"]
    if raw.get("tags"):
        event["tags"] = raw["tags"]
    if raw.get("description"):
        event["description"] = raw["description"]

    overlay = mitre_lookup.get(event_id)
    if overlay:
        event.update(overlay)

    return event


def _run_timeline(
    incident_id: str,
    graph: Any,
    blob_read: Any,
) -> tuple[Any, int]:
    """Core timeline logic with injectable dependencies.

    Returns (data, status_code) where data is either a list[dict] (200)
    or an error dict (404). Caller manages the graph lifecycle.
    """
    correlation_id = graph.get_correlation_id(incident_id)
    if not correlation_id:
        return (
            {"error": f"Incident {incident_id!r} not found in graph. "
             "Ensure the pipeline has completed the correlate step."},
            404,
        )

    classification = graph.get_classification(incident_id)
    events = blob_read(correlation_id)

    if not events:
        return (
            {"error": f"No events found in Blob Storage for incident {incident_id!r} "
             f"(correlation_id={correlation_id!r}). "
             "Ensure the ingest step completed successfully."},
            404,
        )

    mitre_lookup = _build_mitre_lookup(classification)
    timeline = [_to_timeline_event(e, mitre_lookup) for e in events]
    timeline.sort(key=lambda e: e.get("timestamp", ""))

    logger.info(
        "Timeline for %s: %d events, %d with MITRE overlay",
        incident_id,
        len(timeline),
        len(mitre_lookup),
    )
    return timeline, 200


@bp.function_name("timeline")
@bp.route(route="incidents/{id}/timeline", methods=["GET"])
def get_timeline(req: func.HttpRequest) -> func.HttpResponse:
    """GET /incidents/{id}/timeline — Return classified event timeline for an incident."""
    from shared.validation import validate_incident_id
    err = validate_incident_id(req.route_params.get("id"))
    if err:
        return err
    incident_id = req.route_params.get("id")

    from shared.graph_client import GraphClient
    from shared.blob_client import read_batch

    graph = GraphClient()
    try:
        data, status_code = _run_timeline(incident_id, graph, read_batch)
    finally:
        graph.close()

    return func.HttpResponse(
        json.dumps(data),
        status_code=status_code,
        mimetype="application/json",
        headers={"Cache-Control": "private, max-age=300"} if status_code == 200 else {},
    )
