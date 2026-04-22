"""Graph builder for the Correlation Agent (S2-A1).

Translates the entity map produced by entity_resolution into Cosmos DB
Gremlin vertices and edges.

Vertex creation
---------------
One vertex per unique resolved entity (User, Host, IP, Process, File, Alert).
Each vertex is stamped with incident_id and correlation_id.

Edge creation rules (rule-based, deterministic)
------------------------------------------------
event_type          src entity field  edge label      tgt entity field
authentication      user              LOGGED_INTO     host
network_connection  host              CONNECTED_TO    ip_destination
file_operation      process           ACCESSED        file
alert               alert vertex      TRIGGERED       host
process_creation    parent process    SPAWNED         child process
"""
from __future__ import annotations

import logging
from typing import Any

from shared.graph_client import GraphClient
from .entity_resolution import EntityMap, vertex_id_for

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# (src_event_type, src_entity_field, edge_label, tgt_entity_field)
# ---------------------------------------------------------------------------
_EDGE_RULES: list[tuple[str, str, str, str]] = [
    ("authentication",    "user",    "LOGGED_INTO",   "host"),
    ("network_connection","host",    "CONNECTED_TO",  "ip_destination"),
    ("file_operation",    "process", "ACCESSED",      "file"),
]


def _edge_props(event: dict[str, Any]) -> dict[str, str]:
    return {
        "event_id":      event.get("event_id", ""),
        "timestamp":     event.get("timestamp", ""),
        "source_system": event.get("source_system", ""),
    }


# ---------------------------------------------------------------------------
# Vertex creation
# ---------------------------------------------------------------------------

def build_vertices(
    entity_map: dict[str, EntityMap],
    incident_id: str,
    correlation_id: str,
    graph: GraphClient,
) -> int:
    """Upsert all resolved entities as Gremlin vertices.

    Stamps every vertex with incident_id and correlation_id so they can be
    retrieved as a group by get_incident_chain().

    Returns the number of vertices successfully upserted.
    """
    count = 0
    for label, entities in entity_map.items():
        for vertex_id, props in entities.items():
            enriched = {**props, "incident_id": incident_id, "correlation_id": correlation_id}
            try:
                graph.upsert_vertex(label, enriched)
                count += 1
            except Exception as exc:
                logger.warning("Vertex upsert failed %s (%s): %s", vertex_id, label, exc)
    logger.info("build_vertices: %d vertices upserted", count)
    return count


# ---------------------------------------------------------------------------
# Edge creation
# ---------------------------------------------------------------------------

def build_edges(
    events: list[dict[str, Any]],
    entity_map: dict[str, EntityMap],
    graph: GraphClient,
) -> int:
    """Create directed Gremlin edges from UEM events.

    Applies the declarative edge rules table plus special-case handlers
    for alert→host (TRIGGERED) and process→process (SPAWNED).

    Returns the total number of edges created.
    """
    count = 0

    for event in events:
        ents = event.get("entities") or {}
        event_type = event.get("event_type", "")
        props = _edge_props(event)

        # --- Declarative rule-based edges ---
        for rule_type, src_field, edge_label, tgt_field in _EDGE_RULES:
            if event_type != rule_type:
                continue
            src_raw = ents.get(src_field)
            tgt_raw = ents.get(tgt_field)
            if not src_raw or not tgt_raw:
                continue

            # For process edges: look up by event_id (process vertices are per-event)
            if src_field == "process":
                src_vid = _find_process_vertex(event, entity_map)
            else:
                src_vid = vertex_id_for(src_field, src_raw)

            tgt_vid = vertex_id_for(tgt_field, tgt_raw)

            if src_vid and tgt_vid:
                if _create_edge(graph, edge_label, src_vid, tgt_vid, props):
                    count += 1

        # --- Alert TRIGGERED Host ---
        if event_type == "alert":
            alert_vid = f"alert-{event.get('event_id', '')}"
            host_raw = ents.get("host")
            if alert_vid in (entity_map.get("Alert") or {}) and host_raw:
                host_vid = vertex_id_for("host", host_raw)
                if host_vid and _create_edge(graph, "TRIGGERED", alert_vid, host_vid, props):
                    count += 1

        # --- Process SPAWNED Process ---
        if event_type == "process_creation":
            spawned = _try_spawn_edge(event, ents, props, entity_map, graph)
            count += spawned

    logger.info("build_edges: %d edges created", count)
    return count


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _create_edge(
    graph: GraphClient,
    label: str,
    from_id: str,
    to_id: str,
    props: dict[str, str],
) -> bool:
    """Attempt to create an edge; returns True on success."""
    try:
        graph.upsert_edge(label, from_id, to_id, props)
        logger.debug("Edge %s -[%s]-> %s", from_id, label, to_id)
        return True
    except Exception as exc:
        logger.warning("Edge creation failed %s→%s (%s): %s", from_id, to_id, label, exc)
        return False


def _find_process_vertex(
    event: dict[str, Any],
    entity_map: dict[str, EntityMap],
) -> str | None:
    """Return the vertex_id of the Process vertex created for this event."""
    event_id = event.get("event_id")
    if not event_id:
        return None
    for vid, props in (entity_map.get("Process") or {}).items():
        if props.get("event_id") == event_id:
            return vid
    return None


def _try_spawn_edge(
    event: dict[str, Any],
    ents: dict[str, str],
    props: dict[str, str],
    entity_map: dict[str, EntityMap],
    graph: GraphClient,
) -> int:
    """Create a SPAWNED edge from a parent process vertex to the child.

    Matches the parent by name + host across the resolved Process entity map.
    Returns 1 if the edge was created, 0 otherwise.
    """
    raw = event.get("raw_data") or {}
    parent_name_raw = raw.get("ParentProcessName") or raw.get("parent_process")
    if not parent_name_raw:
        return 0

    child_vid = _find_process_vertex(event, entity_map)
    if not child_vid:
        return 0

    host_norm = (ents.get("host") or "unknown").strip().lower().split(".")[0]
    parent_name_norm = str(parent_name_raw).strip().lower()

    parent_vid = next(
        (
            vid
            for vid, p in (entity_map.get("Process") or {}).items()
            if p.get("host") == host_norm
            and p.get("name", "").lower() == parent_name_norm
            and vid != child_vid
        ),
        None,
    )

    if parent_vid and _create_edge(graph, "SPAWNED", parent_vid, child_vid, props):
        return 1
    return 0
