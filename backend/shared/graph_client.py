"""Cosmos DB Gremlin API client (S2-A1).

Implements vertex/edge CRUD for the Unified Incident Graph (UIG).
Uses lazy initialisation and falls back to no-op mode when
COSMOS_GREMLIN_ENDPOINT is not set, so the pipeline runs against
mock data without live Azure resources.
"""
from __future__ import annotations

import logging
from typing import Any

from .config import settings

logger = logging.getLogger(__name__)


def _esc(value: Any) -> str:
    """Escape a value for embedding as a string literal in a Gremlin query."""
    return str(value).replace("\\", "\\\\").replace("'", "\\'")


class GraphClient:
    """Thin wrapper around the Cosmos DB Gremlin endpoint.

    All public methods are non-fatal: if the Gremlin endpoint is
    unavailable they log a warning and return empty results / dicts.
    """

    def __init__(self) -> None:
        self._endpoint = settings.cosmos_gremlin_endpoint
        self._database = settings.cosmos_database
        self._graph = settings.cosmos_graph
        self._client = None

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _get_client(self):
        """Lazy-init the gremlinpython Client. Returns None when not configured."""
        if self._client is not None:
            return self._client
        if not self._endpoint:
            logger.warning(
                "COSMOS_GREMLIN_ENDPOINT not set — GraphClient running in no-op mode"
            )
            return None
        try:
            from gremlin_python.driver import client as gremlin_client, serializer

            username = f"/dbs/{self._database}/colls/{self._graph}"
            self._client = gremlin_client.Client(
                self._endpoint,
                "g",
                username=username,
                password=settings.cosmos_key,
                message_serializer=serializer.GraphSONSerializersV2d0(),
            )
            logger.info("GraphClient connected to %s", self._endpoint)
            return self._client
        except Exception as exc:
            logger.warning("GraphClient init failed (no-op mode): %s", exc)
            return None

    def _submit(self, query: str) -> list[Any]:
        """Submit a Gremlin query string and return all results."""
        client = self._get_client()
        if client is None:
            return []
        try:
            callback = client.submitAsync(query)
            return callback.result().all().result()
        except Exception as exc:
            logger.warning("Gremlin query failed: %s | query: %.300s", exc, query)
            return []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def upsert_vertex(self, label: str, properties: dict[str, Any]) -> dict[str, Any]:
        """Create or update a graph vertex.

        Uses the fold/coalesce pattern for idempotent upsert keyed on the
        vertex 'id' property. Sets 'pk' equal to 'id' (Cosmos DB partition key).
        All property values are cast to str for Gremlin string-query compatibility.
        """
        vertex_id = properties.get("id")
        if not vertex_id:
            raise ValueError("properties dict must contain an 'id' key")

        eid = _esc(vertex_id)
        elabel = _esc(label)

        # Upsert base: create if absent, otherwise return existing
        query = (
            f"g.V('{eid}').fold().coalesce("
            f"unfold(),"
            f"addV('{elabel}').property('id','{eid}').property('pk','{eid}')"
            f")"
        )

        # Append a .property() clause for every additional field
        for key, value in properties.items():
            if key in ("id", "pk") or value is None:
                continue
            query += f".property('{_esc(key)}','{_esc(value)}')"

        self._submit(query)
        return {"id": vertex_id, "label": label, **properties}

    def upsert_edge(
        self,
        label: str,
        from_id: str,
        to_id: str,
        properties: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Add a directed edge from from_id to to_id.

        For the MVP each event creates its own edge (one per event occurrence),
        so we use addE directly rather than a fold/coalesce dedup pattern.
        """
        efrom = _esc(from_id)
        eto = _esc(to_id)
        elabel = _esc(label)

        query = f"g.V('{efrom}').addE('{elabel}').to(g.V('{eto}'))"

        for key, value in (properties or {}).items():
            if value is None:
                continue
            query += f".property('{_esc(key)}','{_esc(value)}')"

        self._submit(query)
        return {
            "label": label,
            "from": from_id,
            "to": to_id,
            **(properties or {}),
        }

    def get_incident_chain(self, incident_id: str) -> list[dict[str, Any]]:
        """Return all vertices tagged with incident_id as elementMap dicts.

        Used by the Threat Analysis Agent (S2-B1) and IR Assistant (S3-B1).
        """
        eid = _esc(incident_id)
        query = f"g.V().has('incident_id','{eid}').elementMap()"
        results = self._submit(query)
        return [dict(r) for r in results]

    def close(self) -> None:
        """Close the Gremlin WebSocket connection."""
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
