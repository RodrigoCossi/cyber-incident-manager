"""Correlation Agent — HTTP endpoint (S2-A1).

POST /correlate
  Body:
    correlation_id  string  required  — UUID from the Ingestion Agent
    events          array   optional  — UEM events (skip Blob lookup; useful for testing)

  Response 200:
    correlation_id   string
    incident_id      string   "INC-{first-8-chars-of-UUID-uppercase}"
    vertices_created integer
    edges_created    integer
    chains_detected  integer  (0 until S2-A2 is implemented)
    entity_summary   object   {label: count, ...}
    status           string   "correlated"
"""
from __future__ import annotations

import json
import logging

import azure.functions as func

from shared.blob_client import read_batch
from shared.graph_client import GraphClient
from .entity_resolution import resolve_entities
from .graph_builder import build_vertices, build_edges

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)
logger = logging.getLogger(__name__)


@app.function_name("correlate")
@app.route(route="correlate", methods=["POST"])
def correlate(req: func.HttpRequest) -> func.HttpResponse:
    """POST /correlate — Entity resolution, graph building, and chain detection."""
    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse(
            json.dumps({"error": "Request body must be valid JSON"}),
            status_code=400,
            mimetype="application/json",
        )

    correlation_id = body.get("correlation_id")
    if not correlation_id:
        return func.HttpResponse(
            json.dumps({"error": "correlation_id is required"}),
            status_code=400,
            mimetype="application/json",
        )

    incident_id = f"INC-{correlation_id[:8].upper()}"

    # --- Fetch events: request body takes priority, else Blob Storage ---
    events: list[dict] = body.get("events") or read_batch(correlation_id)
    if not events:
        logger.warning("No events found for correlation_id=%s", correlation_id)
        return func.HttpResponse(
            json.dumps({"error": f"No events found for correlation_id={correlation_id}"}),
            status_code=404,
            mimetype="application/json",
        )

    logger.info(
        "Correlating %d events for correlation_id=%s → %s",
        len(events), correlation_id, incident_id,
    )

    # --- S2-A1: Entity resolution (exact + fuzzy matching) ---
    entity_map = resolve_entities(events)
    entity_summary = {label: len(ents) for label, ents in entity_map.items()}
    total_entities = sum(entity_summary.values())
    logger.info(
        "Entity resolution: %d unique entities resolved — %s",
        total_entities, entity_summary,
    )

    # --- S2-A1: Build Cosmos DB Gremlin graph ---
    graph = GraphClient()
    try:
        vertices_created = build_vertices(entity_map, incident_id, correlation_id, graph)
        edges_created = build_edges(events, entity_map, graph)
    finally:
        graph.close()

    # TODO: S2-A2 — Time-window clustering, rule-based chain detection
    # TODO: S2-A3 — LLM chain-reasoning call via AI Foundry for ambiguous clusters
    chains_detected = 0

    response = {
        "correlation_id": correlation_id,
        "incident_id": incident_id,
        "vertices_created": vertices_created,
        "edges_created": edges_created,
        "chains_detected": chains_detected,
        "entity_summary": entity_summary,
        "status": "correlated",
    }

    logger.info("Correlation complete: %s", response)
    return func.HttpResponse(
        json.dumps(response),
        status_code=200,
        mimetype="application/json",
    )
