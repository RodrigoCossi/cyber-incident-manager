"""Correlation Agent — HTTP endpoint (S2-A1 + S2-A2 + S2-A3).

POST /correlate
  Body:
    correlation_id  string  required  — UUID from the Ingestion Agent
    events          array   optional  — UEM events (skip Blob lookup; useful for testing)
    window_seconds  number  optional  — override clustering window (default 300 s)

  Response 200:
    correlation_id        string
    incident_id           string    "INC-{first-8-chars-of-UUID-uppercase}"
    vertices_created      integer
    edges_created         integer
    chains_detected       integer   total (rule-based + LLM)
    llm_chains_detected   integer   chains found by GPT-4o reasoning
    entity_summary        object    {label: count, ...}
    chains                array     chain summaries (chain_id, chain_type, confidence, mitre_tags, …)
    status                string    "correlated"
"""
from __future__ import annotations

import json
import logging

import azure.functions as func

from shared.blob_client import read_batch
from .chain_reasoning import find_ambiguous_clusters, reason_ambiguous_clusters
from .entity_resolution import resolve_entities
from .graph_builder import build_vertices, build_edges
from .time_window import cluster_events, detect_chains, apply_chain_edges

bp = func.Blueprint()
logger = logging.getLogger(__name__)


@bp.function_name("correlate")
@bp.route(route="correlate", methods=["POST"])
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
    window_seconds: float = float(body.get("window_seconds") or 300)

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

    # --- S2-A2: Time-window clustering + rule-based chain detection ---
    clusters = cluster_events(events, window_seconds=window_seconds)
    chains = detect_chains(clusters)
    logger.info(
        "Chain detection: %d clusters → %d rule-based chains",
        len(clusters), len(chains),
    )

    # --- S2-A1 + S2-A2: Build Cosmos DB Gremlin graph ---
    from shared.graph_client import GraphClient  # lazy — avoids SDK at load time
    graph = GraphClient()
    try:
        # Dedicated index vertex written first so timeline handler can always
        # resolve incident_id → correlation_id without scanning entity vertices.
        graph.upsert_vertex("IncidentIndex", {
            "id": f"incident-index-{incident_id}",
            "incident_id": incident_id,
            "correlation_id": correlation_id,
        })
        vertices_created = build_vertices(entity_map, incident_id, correlation_id, graph)
        edges_created = build_edges(events, entity_map, graph)
        # Write Chain vertices + PART_OF_CHAIN edges (S2-A2 rule-based chains)
        edges_created += apply_chain_edges(chains, graph, incident_id, correlation_id)
    finally:
        graph.close()

    # --- S2-A3: LLM chain-reasoning for ambiguous clusters ---
    ambiguous = find_ambiguous_clusters(clusters, chains)
    llm_chains: list = []
    if ambiguous:
        logger.info(
            "S2-A3: %d ambiguous cluster(s) sent to GPT-4o for reasoning",
            len(ambiguous),
        )
        try:
            from shared.openai_client import OpenAIClient  # lazy — avoids azure SDK at load time
            llm_client = OpenAIClient()
            llm_chains = reason_ambiguous_clusters(ambiguous, client=llm_client)
        except Exception as exc:
            logger.warning("S2-A3 OpenAI client init failed: %s", exc)

        if llm_chains:
            from shared.graph_client import GraphClient  # noqa: F811 — rebind for LLM chains
            graph = GraphClient()
            try:
                edges_created += apply_chain_edges(llm_chains, graph, incident_id, correlation_id)
            finally:
                graph.close()

        chains = chains + llm_chains
        logger.info(
            "S2-A3: %d LLM chain(s) detected; total chains=%d",
            len(llm_chains), len(chains),
        )

    response = {
        "correlation_id": correlation_id,
        "incident_id": incident_id,
        "vertices_created": vertices_created,
        "edges_created": edges_created,
        "chains_detected": len(chains),
        "llm_chains_detected": len(llm_chains),
        "entity_summary": entity_summary,
        "chains": [
            {
                "chain_id": c.chain_id,
                "chain_type": c.chain_type,
                "confidence": c.confidence,
                "rationale": c.rationale,
                "mitre_tags": c.mitre_tags,
                "event_ids": c.event_ids,
            }
            for c in chains
        ],
        "status": "correlated",
    }

    logger.info("Correlation complete: %s", response)
    return func.HttpResponse(
        json.dumps(response),
        status_code=200,
        mimetype="application/json",
    )
