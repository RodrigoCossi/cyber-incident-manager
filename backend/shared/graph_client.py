"""Cosmos DB Gremlin API client (S2-A1).

Implements vertex/edge CRUD for the Unified Incident Graph (UIG).
Uses lazy initialisation and falls back to no-op mode when
COSMOS_GREMLIN_ENDPOINT is not set, so the pipeline runs against
mock data without live Azure resources.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from .config import settings

logger = logging.getLogger(__name__)


def _esc(value: Any) -> str:
    """Escape a value for embedding as a string literal in a Gremlin query."""
    return str(value).replace("\\", "\\\\").replace("'", "\\'")


def _unwrap(val: Any) -> Any:
    """Unwrap single-item lists returned by Gremlin valueMap(true).

    Cosmos DB Gremlin returns each property value wrapped in a list even when
    there is only one value.  elementMap() (TinkerPop 3.4+) skips the wrapping
    but is not yet supported by every Cosmos DB tier.  valueMap(true) is fully
    supported — this helper normalises both representations to a plain scalar.
    """
    if isinstance(val, (list, tuple)) and len(val) == 1:
        return val[0]
    return val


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
        """Submit a Gremlin query string and return all results.

        A 30-second timeout is applied to both the connection future and the
        result-set future so a slow/throttled Cosmos DB endpoint never blocks
        the pipeline indefinitely.
        """
        client = self._get_client()
        if client is None:
            return []
        try:
            callback = client.submitAsync(query)
            result_set = callback.result(timeout=30.0)
            return result_set.all().result(timeout=30.0)
        except Exception as exc:
            logger.warning("Gremlin query failed: %s | query: %.300s", exc, query)
            return []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def upsert_vertex(self, label: str, properties: dict[str, Any]) -> dict[str, Any]:
        """Create or update a graph vertex.

        Cosmos DB Gremlin partition key for this container is '/incident_id'.
        Rules:
        - The partition key ('incident_id') must be set during addV and cannot be changed.
        - We use a two-step upsert:
            1. Create the vertex (with id + partition key) only when absent.
            2. Update all mutable (non-partition-key) properties on the existing vertex.
        """
        vertex_id = properties.get("id")
        if not vertex_id:
            raise ValueError("properties dict must contain an 'id' key")

        eid = _esc(vertex_id)
        elabel = _esc(label)

        # The partition key property is 'incident_id'; fall back to vertex id when absent.
        partition_val = _esc(str(properties.get("incident_id") or vertex_id))

        # Step 1 — Create vertex (with id + partition key) only if absent.
        # Do NOT chain extra .property() here — the coalesce unfold() branch would also
        # execute them, causing "partition key is readonly" errors on existing vertices.
        create_query = (
            f"g.V('{eid}').fold().coalesce("
            f"unfold(),"
            f"addV('{elabel}').property('id','{eid}').property('incident_id','{partition_val}')"
            f")"
        )
        self._submit(create_query)

        # Step 2 — Update every mutable property on the now-existing vertex.
        # 'id' and 'incident_id' (partition key) are immutable after creation.
        readonly = {"id", "incident_id"}
        mutable = {k: v for k, v in properties.items()
                   if k not in readonly and v is not None}
        if mutable:
            update_query = f"g.V('{eid}')"
            for key, value in mutable.items():
                update_query += f".property('{_esc(key)}','{_esc(value)}')"
            self._submit(update_query)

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
        """Return all vertices tagged with incident_id as property dicts.

        Used by the Threat Analysis Agent (S2-B1) and IR Assistant (S3-B1).
        """
        eid = _esc(incident_id)
        query = f"g.V().has('incident_id','{eid}').valueMap(true)"
        results = self._submit(query)
        return [{k: (_unwrap(v) if isinstance(v, (list, tuple)) else v)
                 for k, v in dict(r).items()}
                for r in results]

    def store_classification(self, incident_id: str, result: dict[str, Any]) -> None:
        """Upsert a Classification vertex with the full result JSON.

        Stores the MITRE classification output so downstream agents (Narrative Builder,
        IR Assistant, Orchestrator) can retrieve it without re-running the LLM pipeline.
        """
        vertex_id = f"classification-{incident_id}"
        result_json = json.dumps(result, default=str)
        self.upsert_vertex("Classification", {
            "id": vertex_id,
            "incident_id": incident_id,
            "overall_confidence": str(result.get("overall_confidence", 0.0)),
            "classification_timestamp": str(result.get("classification_timestamp", "")),
            "steps_count": str(len(result.get("steps", []))),
            "result_json": result_json,
        })
        logger.info(
            "Stored classification for %s (%d steps, confidence=%.2f)",
            incident_id,
            len(result.get("steps", [])),
            result.get("overall_confidence", 0.0),
        )

    def get_classification(self, incident_id: str) -> dict[str, Any] | None:
        """Retrieve the stored Classification result for an incident.

        Returns the full MitreClassificationOutput dict, or None if not found.
        Used by the Narrative Builder (S2-B2), IR Assistant (S3-B1), and GET handler.
        """
        vertex_id = f"classification-{incident_id}"
        eid = _esc(vertex_id)
        query = f"g.V('{eid}').values('result_json')"
        results = self._submit(query)
        if not results:
            return None
        raw_json = str(results[0])
        if not raw_json:
            return None
        try:
            return json.loads(raw_json)
        except (json.JSONDecodeError, ValueError) as exc:
            logger.warning("Failed to decode classification JSON for %s: %s", incident_id, exc)
            return None

    def store_narrative(self, incident_id: str, narrative: dict[str, Any]) -> None:
        """Upsert a Narrative vertex with the full generated report JSON.

        Caches the result so repeated GET calls return instantly without re-invoking the LLM.
        """
        vertex_id = f"narrative-{incident_id}"
        self.upsert_vertex("Narrative", {
            "id": vertex_id,
            "incident_id": incident_id,
            "generated_at": str(narrative.get("generated_at", "")),
            "result_json": json.dumps(narrative, default=str),
        })
        logger.info("Stored narrative for %s", incident_id)

    def get_narrative(self, incident_id: str) -> dict[str, Any] | None:
        """Retrieve the cached Narrative for an incident.

        Returns the full NarrativeResponse dict, or None if not yet generated.
        """
        eid = _esc(f"narrative-{incident_id}")
        query = f"g.V('{eid}').values('result_json')"
        results = self._submit(query)
        if not results:
            return None
        raw_json = str(results[0])
        if not raw_json:
            return None
        try:
            return json.loads(raw_json)
        except (json.JSONDecodeError, ValueError) as exc:
            logger.warning("Failed to decode narrative JSON for %s: %s", incident_id, exc)
            return None

    def store_pipeline_status(self, correlation_id: str, status_map: dict[str, str]) -> None:
        """Upsert a PipelineStatus vertex keyed on correlation_id.

        Called by the Orchestrator after each stage transition so the
        GET /ingest/status/{correlationId} endpoint can return live progress.
        """
        vertex_id = f"pipeline-status-{correlation_id}"
        self.upsert_vertex("PipelineStatus", {
            "id": vertex_id,
            "correlation_id": correlation_id,
            "status_json": json.dumps(status_map),
        })
        logger.info("Stored pipeline status for %s: %s", correlation_id, status_map)

    def get_pipeline_status(self, correlation_id: str) -> dict[str, str] | None:
        """Retrieve the current pipeline status for a correlation_id.

        Returns a PipelineStatusMap dict, or None if no status record exists yet.
        Used by GET /ingest/status/{correlationId}.
        """
        vertex_id = f"pipeline-status-{correlation_id}"
        eid = _esc(vertex_id)
        query = f"g.V('{eid}').values('status_json')"
        results = self._submit(query)
        if not results:
            return None
        raw_json = str(results[0])
        if not raw_json:
            return None
        try:
            return json.loads(raw_json)
        except (json.JSONDecodeError, ValueError) as exc:
            logger.warning("Failed to decode pipeline status JSON for %s: %s", correlation_id, exc)
            return None


    def store_containment(self, incident_id: str, plan: dict[str, Any]) -> None:
        """Upsert a ContainmentPlan vertex with the full generated plan JSON.

        Caches the result so repeated GET calls return instantly without re-invoking the LLM.
        Action approval decisions are persisted by update_containment_action().
        """
        vertex_id = f"containment-{incident_id}"
        self.upsert_vertex("ContainmentPlan", {
            "id": vertex_id,
            "incident_id": incident_id,
            "generated_at": str(plan.get("generated_at", "")),
            "result_json": json.dumps(plan, default=str),
        })
        logger.info("Stored containment plan for %s (%d actions)", incident_id, len(plan.get("actions", [])))

    def get_containment(self, incident_id: str) -> dict[str, Any] | None:
        """Retrieve the cached ContainmentPlan for an incident.

        Returns the full containment plan dict, or None if not yet generated.
        """
        eid = _esc(f"containment-{incident_id}")
        query = f"g.V('{eid}').values('result_json')"
        results = self._submit(query)
        if not results:
            return None
        raw_json = str(results[0])
        if not raw_json:
            return None
        try:
            return json.loads(raw_json)
        except (json.JSONDecodeError, ValueError) as exc:
            logger.warning("Failed to decode containment JSON for %s: %s", incident_id, exc)
            return None

    def update_containment_action(
        self,
        incident_id: str,
        action_id: str,
        decision: str,
        approved_by: str = "analyst",
        approved_at: str = "",
    ) -> dict[str, Any] | None:
        """Update the status of a single containment action in the stored plan.

        Loads the full plan, mutates the matching action, re-stores the plan, and returns
        the updated action dict. Returns None if the plan or action_id is not found.
        """
        plan = self.get_containment(incident_id)
        if plan is None:
            return None
        for action in plan.get("actions", []):
            if action.get("action_id") == action_id:
                action["status"] = decision
                action["approved_by"] = approved_by
                action["approved_at"] = approved_at
                self.store_containment(incident_id, plan)
                return action
        return None


    def get_correlation_id(self, incident_id: str) -> str | None:
        """Return the correlation_id for an incident.

        Fast path: look up the dedicated IncidentIndex vertex written by the
        correlate step.  This is an O(1) point-read and avoids a potentially
        expensive partition scan over entity vertices.

        Legacy fallback: scan entity vertices for 'correlation_id' (supports
        incidents processed before the IncidentIndex vertex was introduced).
        """
        # Fast path — dedicated index vertex
        vertex_id = f"incident-index-{incident_id}"
        eid = _esc(vertex_id)
        results = self._submit(f"g.V('{eid}').values('correlation_id')")
        if results:
            return str(results[0])

        # Legacy fallback — scan entity vertices
        eid2 = _esc(incident_id)
        results = self._submit(
            f"g.V().has('incident_id','{eid2}').values('correlation_id').limit(1)"
        )
        return str(results[0]) if results else None

    def close(self) -> None:
        """Close the Gremlin WebSocket connection."""
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                logger.error("GraphClient.close() failed — connection may leak", exc_info=True)
            finally:
                self._client = None
