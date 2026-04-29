"""Orchestrator pipeline logic — S2-B3.

Sequential supervisor that drives the full incident-analysis pipeline:

  Step 1  LOAD      — fetch UEM events from Blob Storage for the correlation_id
  Step 2  CORRELATE — entity resolution + Cosmos DB graph build + chain detection
  Step 3  CLASSIFY  — MITRE ATT&CK classification via GPT-4o + RAG + graph write
  Step 4  NARRATE   — incident narrative generation via GPT-4o + graph cache

Steps 3 and 4 call external LLMs and are wrapped with exponential-backoff retry
(max 2 retries → 3 total attempts). Step 2 is deterministic and not retried.

After every stage transition, _persist_status() writes the current PipelineStatusMap
to Cosmos DB so that GET /ingest/status/{correlationId} returns live progress.

All public functions accept injectable dependencies (clients, graph) so tests
can mock them without live Azure resources.

Public API
----------
load_events(correlation_id) → list[dict]
run_correlate(correlation_id, events, window_seconds=300) → dict
run_classify(incident_id, events, *, _classify_fn=None, _write_fn=None) → dict
run_narrate(incident_id, classification, *, _narrate_fn=None, _graph=None) → dict
run_full_pipeline(correlation_id, events=None, window_seconds=300) → dict
"""
from __future__ import annotations

import logging
import time
import uuid
from typing import Any, Callable

logger = logging.getLogger(__name__)

_DEFAULT_MAX_RETRIES: int = 2
_DEFAULT_BACKOFF_BASE: float = 1.0  # seconds; doubles each retry


# ---------------------------------------------------------------------------
# Retry helper
# ---------------------------------------------------------------------------

def _with_retry(
    fn: Callable[[], Any],
    step_name: str,
    max_retries: int = _DEFAULT_MAX_RETRIES,
    backoff_base: float = _DEFAULT_BACKOFF_BASE,
) -> Any:
    """Execute fn with exponential-backoff retry on any exception.

    Attempts: max_retries + 1 total.
    Wait between attempts: backoff_base * 2^attempt seconds (1 s, 2 s, …).
    Raises RuntimeError after exhausting all retries.
    """
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if attempt < max_retries:
                wait = backoff_base * (2 ** attempt)
                logger.warning(
                    "Pipeline step %r attempt %d/%d failed: %s — retrying in %.1fs",
                    step_name, attempt + 1, max_retries + 1, exc, wait,
                )
                time.sleep(wait)
            else:
                logger.error(
                    "Pipeline step %r failed after %d attempt(s): %s",
                    step_name, max_retries + 1, exc,
                )
    raise RuntimeError(
        f"Step '{step_name}' failed after {max_retries + 1} attempt(s): {last_exc}"
    ) from last_exc


# ---------------------------------------------------------------------------
# Status persistence
# ---------------------------------------------------------------------------

def _persist_status(
    correlation_id: str,
    status_map: dict[str, str],
    *,
    _graph: Any = None,
) -> None:
    """Write the current PipelineStatusMap to Cosmos DB (non-fatal).

    Injectable _graph for unit testing without live Azure resources.
    """
    try:
        if _graph is not None:
            _graph.store_pipeline_status(correlation_id, status_map)
            return
        from shared.graph_client import GraphClient
        graph = GraphClient()
        try:
            graph.store_pipeline_status(correlation_id, status_map)
        finally:
            graph.close()
    except Exception as exc:
        logger.warning(
            "Failed to persist pipeline status for %s (non-fatal): %s",
            correlation_id, exc,
        )


# ---------------------------------------------------------------------------
# Step 1 — Load events
# ---------------------------------------------------------------------------

def load_events(correlation_id: str) -> list[dict]:
    """Fetch UEM events from Blob Storage for a given correlation_id.

    Raises ValueError if no events are found (ingest must complete first).
    """
    from shared.blob_client import read_batch

    events = read_batch(correlation_id)
    if not events:
        raise ValueError(
            f"No events found in Blob Storage for correlation_id={correlation_id!r}. "
            "Ensure /ingest completed successfully before calling /orchestrate."
        )
    logger.info("load_events: %d events loaded for correlation_id=%s", len(events), correlation_id)
    return events


# ---------------------------------------------------------------------------
# Step 2 — Correlate
# ---------------------------------------------------------------------------

def run_correlate(
    correlation_id: str,
    events: list[dict],
    window_seconds: float = 300.0,
    _graph: Any = None,
) -> dict[str, Any]:
    """Entity resolution + Cosmos DB graph build + time-window chain detection.

    Calls the correlate modules directly (no HTTP round-trip). Writes vertices,
    edges, and chain objects to the Cosmos DB Gremlin graph.

    Pass _graph to reuse an existing GraphClient (avoids connection setup overhead).
    Returns a summary dict compatible with the /correlate HTTP response shape.
    """
    from correlate.entity_resolution import resolve_entities
    from correlate.graph_builder import build_vertices, build_edges
    from correlate.time_window import cluster_events, detect_chains, apply_chain_edges
    from correlate.chain_reasoning import find_ambiguous_clusters, reason_ambiguous_clusters
    from shared.graph_client import GraphClient

    incident_id = f"INC-{correlation_id[:8].upper()}"

    entity_map = resolve_entities(events)
    entity_summary = {label: len(ents) for label, ents in entity_map.items()}

    clusters = cluster_events(events, window_seconds=window_seconds)
    chains = detect_chains(clusters)

    _owns_graph = _graph is None
    graph = GraphClient() if _owns_graph else _graph
    try:
        vertices_created = build_vertices(entity_map, incident_id, correlation_id, graph)
        edges_created = build_edges(events, entity_map, graph)
        edges_created += apply_chain_edges(chains, graph, incident_id, correlation_id)
    finally:
        if _owns_graph:
            graph.close()

    # LLM reasoning for ambiguous clusters (non-fatal if unavailable)
    ambiguous = find_ambiguous_clusters(clusters, chains)
    llm_chains: list = []
    if ambiguous:
        try:
            llm_chains = reason_ambiguous_clusters(ambiguous)
        except Exception as exc:
            logger.warning("LLM chain reasoning unavailable during orchestration: %s", exc)
        if llm_chains:
            # Reuse the same graph connection when available
            graph2 = GraphClient() if _owns_graph else graph
            try:
                edges_created += apply_chain_edges(llm_chains, graph2, incident_id, correlation_id)
            finally:
                if _owns_graph:
                    graph2.close()
        chains = chains + llm_chains

    logger.info(
        "run_correlate: incident=%s vertices=%d edges=%d chains=%d",
        incident_id, vertices_created, edges_created, len(chains),
    )
    return {
        "incident_id": incident_id,
        "vertices_created": vertices_created,
        "edges_created": edges_created,
        "chains_detected": len(chains),
        "llm_chains_detected": len(llm_chains),
        "entity_summary": entity_summary,
        "events_processed": len(events),
    }


# ---------------------------------------------------------------------------
# Step 3 — Classify
# ---------------------------------------------------------------------------

def run_classify(
    incident_id: str,
    events: list[dict],
    *,
    _classify_fn: Callable | None = None,
    _write_fn: Callable | None = None,
) -> dict[str, Any]:
    """MITRE ATT&CK classification via GPT-4o + RAG, then write to graph.

    Injectable _classify_fn and _write_fn for unit testing.
    Raises on LLM/validation failure (caller wraps with _with_retry).
    """
    if _classify_fn is None:
        from threat_analysis.handler import classify_events as _classify_fn  # type: ignore[assignment]
    if _write_fn is None:
        from threat_analysis.handler import _write_mitre_labels_to_graph as _write_fn  # type: ignore[assignment]

    result = _classify_fn(incident_id, events)
    _write_fn(incident_id, result)  # stores Classification vertex + stamps Chain vertices

    logger.info(
        "run_classify: incident=%s steps=%d overall_confidence=%.2f",
        incident_id,
        len(result.get("steps", [])),
        result.get("overall_confidence", 0.0),
    )
    return result


# ---------------------------------------------------------------------------
# Step 4 — Narrate
# ---------------------------------------------------------------------------

def run_narrate(
    incident_id: str,
    classification: dict[str, Any],
    *,
    _narrate_fn: Callable | None = None,
    _graph: Any = None,
) -> dict[str, Any]:
    """Generate incident narrative via GPT-4o, then cache in Cosmos DB.

    Injectable _narrate_fn and _graph for unit testing.
    Raises on LLM/validation failure (caller wraps with _with_retry).
    """
    if _narrate_fn is None:
        from narrative.handler import generate_narrative as _narrate_fn  # type: ignore[assignment]

    result = _narrate_fn(incident_id, classification)

    # Cache in graph (non-fatal)
    try:
        if _graph is None:
            from shared.graph_client import GraphClient
            graph_instance = GraphClient()
        else:
            graph_instance = _graph
        try:
            graph_instance.store_narrative(incident_id, result)
        finally:
            if _graph is None:
                graph_instance.close()
    except Exception as exc:
        logger.warning("Failed to cache narrative for %s (non-fatal): %s", incident_id, exc)

    logger.info(
        "run_narrate: incident=%s storyline_chars=%d timeline_steps=%d",
        incident_id,
        len(result.get("storyline", "")),
        len(result.get("mitre_timeline", [])),
    )
    return result


# ---------------------------------------------------------------------------
# Full pipeline
# ---------------------------------------------------------------------------

def run_full_pipeline(
    correlation_id: str,
    events: list[dict] | None = None,
    window_seconds: float = 300.0,
) -> dict[str, Any]:
    """Run the full sequential pipeline for a given correlation_id.

    Pipeline stages:
      ingest    — assumed already done (correlation_id came from /ingest)
      correlate — entity resolution + graph + chain detection
      classify  — MITRE ATT&CK classification (retried up to 2×)
      narrate   — narrative generation (retried up to 2×)

    A single GraphClient is opened for the duration of the pipeline and reused
    across all _persist_status calls and the correlate/narrate graph writes,
    eliminating repeated WebSocket connection overhead (~300 ms per setup).

    Returns a result dict with pipeline_status, timing_ms, incident_id, and status.
    Raises RuntimeError if any step fails after all retries.
    """
    from shared.graph_client import GraphClient

    pipeline_status: dict[str, str] = {
        "ingest": "done",   # already completed before /orchestrate is called
        "correlate": "idle",
        "classify": "idle",
        "narrate": "idle",
    }
    timing_ms: dict[str, int] = {}
    incident_id: str | None = None
    pipeline_start = time.monotonic()

    # Single shared connection for all Gremlin operations in this pipeline run.
    shared_graph = GraphClient()
    try:
        # Publish initial state so the status endpoint returns something immediately.
        _persist_status(correlation_id, pipeline_status, _graph=shared_graph)

        # --- Step 1: Load events ---
        if events is None:
            events = load_events(correlation_id)  # raises ValueError if empty

        # --- Step 2: Correlate ---
        pipeline_status["correlate"] = "running"
        _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
        t0 = time.monotonic()
        try:
            correlate_result = run_correlate(
                correlation_id, events,
                window_seconds=window_seconds,
                _graph=shared_graph,
            )
            incident_id = correlate_result["incident_id"]
            timing_ms["correlate"] = int((time.monotonic() - t0) * 1000)
            pipeline_status["correlate"] = "done"
            _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
        except Exception as exc:
            pipeline_status["correlate"] = "error"
            timing_ms["correlate"] = int((time.monotonic() - t0) * 1000)
            timing_ms["total"] = int((time.monotonic() - pipeline_start) * 1000)
            _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
            raise RuntimeError(f"Correlate step failed: {exc}") from exc

        # --- Step 3: Classify (with retry) ---
        pipeline_status["classify"] = "running"
        _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
        t0 = time.monotonic()
        try:
            classification = _with_retry(
                lambda: run_classify(incident_id, events),
                step_name="classify",
            )
            timing_ms["classify"] = int((time.monotonic() - t0) * 1000)
            pipeline_status["classify"] = "done"
            _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
        except RuntimeError as exc:
            pipeline_status["classify"] = "error"
            timing_ms["classify"] = int((time.monotonic() - t0) * 1000)
            timing_ms["total"] = int((time.monotonic() - pipeline_start) * 1000)
            _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
            raise RuntimeError(f"Classify step failed: {exc}") from exc

        # --- Step 4: Narrate (with retry) ---
        pipeline_status["narrate"] = "running"
        _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
        t0 = time.monotonic()
        try:
            _with_retry(
                lambda: run_narrate(incident_id, classification, _graph=shared_graph),
                step_name="narrate",
            )
            timing_ms["narrate"] = int((time.monotonic() - t0) * 1000)
            pipeline_status["narrate"] = "done"
            _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
        except RuntimeError as exc:
            pipeline_status["narrate"] = "error"
            timing_ms["narrate"] = int((time.monotonic() - t0) * 1000)
            timing_ms["total"] = int((time.monotonic() - pipeline_start) * 1000)
            _persist_status(correlation_id, pipeline_status, _graph=shared_graph)
            raise RuntimeError(f"Narrate step failed: {exc}") from exc

    finally:
        shared_graph.close()

    timing_ms["total"] = int((time.monotonic() - pipeline_start) * 1000)

    logger.info(
        "run_full_pipeline: COMPLETED correlation_id=%s incident_id=%s total_ms=%d",
        correlation_id, incident_id, timing_ms["total"],
    )

    return {
        "correlation_id": correlation_id,
        "incident_id": incident_id,
        "pipeline_status": pipeline_status,
        "timing_ms": timing_ms,
        "chains_detected": correlate_result.get("chains_detected", 0),
        "events_processed": len(events),
        "status": "completed",
    }
