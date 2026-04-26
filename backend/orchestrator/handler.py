"""Orchestrator/Supervisor Agent — S2-B3.

POST /orchestrate
  Body:
    correlation_id   string  required  — UUID from a prior /ingest call
    window_seconds   number  optional  — clustering window override (default 300 s)

  Response 202:
    correlation_id   string
    incident_id      string    set once correlation completes
    pipeline_status  object    {ingest, correlate, classify, narrate} each "idle|running|done|error"
    timing_ms        object    {correlate, classify, narrate, total} in milliseconds
    chains_detected  integer
    events_processed integer
    status           string    "completed" | "failed"

  Response 400:  missing / invalid body
  Response 500:  pipeline step failed after all retries
"""
from __future__ import annotations

import json
import logging

import azure.functions as func

from .pipeline import run_full_pipeline

bp = func.Blueprint()
logger = logging.getLogger(__name__)


@bp.function_name("orchestrate")
@bp.route(route="orchestrate", methods=["POST"])
def orchestrate(req: func.HttpRequest) -> func.HttpResponse:
    """POST /orchestrate — Run the full agent pipeline for a log batch."""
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

    try:
        window_seconds: float = float(body.get("window_seconds") or 300)
    except (ValueError, TypeError):
        return func.HttpResponse(
            json.dumps({"error": "window_seconds must be a number"}),
            status_code=400,
            mimetype="application/json",
        )

    logger.info("Orchestrator started for correlation_id=%s", correlation_id)

    try:
        result = run_full_pipeline(correlation_id, window_seconds=window_seconds)
        logger.info(
            "Orchestrator completed: incident=%s total_ms=%d",
            result.get("incident_id"),
            result.get("timing_ms", {}).get("total", 0),
        )
        return func.HttpResponse(
            json.dumps(result),
            status_code=202,
            mimetype="application/json",
        )
    except ValueError as exc:
        # No events found — ingest must run first
        logger.warning("Orchestrator: no events for correlation_id=%s: %s", correlation_id, exc)
        return func.HttpResponse(
            json.dumps({"error": str(exc)}),
            status_code=404,
            mimetype="application/json",
        )
    except RuntimeError as exc:
        # Pipeline step failed after retries
        logger.error("Orchestrator pipeline failed for correlation_id=%s: %s", correlation_id, exc)
        return func.HttpResponse(
            json.dumps({"error": str(exc), "status": "failed", "correlation_id": correlation_id}),
            status_code=500,
            mimetype="application/json",
        )
    except Exception as exc:
        logger.exception("Orchestrator unexpected error for correlation_id=%s", correlation_id)
        return func.HttpResponse(
            json.dumps({"error": str(exc), "status": "failed", "correlation_id": correlation_id}),
            status_code=500,
            mimetype="application/json",
        )

