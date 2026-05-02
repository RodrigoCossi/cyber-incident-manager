# TODO: S1-A4 - Build Ingestion Agent Azure Function
import json
import logging
import azure.functions as func
from shared.uem import validate_batch, assign_correlation_id
from shared.adx_client import write_events as adx_write_events
from shared.blob_client import write_batch as blob_write_batch
from ingest.parsers import parse_event

bp = func.Blueprint()


@bp.function_name("ingest")
@bp.route(route="ingest", methods=["POST"])
def ingest(req: func.HttpRequest) -> func.HttpResponse:
    """POST /ingest — Accept raw log batch, validate, normalize to UEM, write to ADX + Blob."""
    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse(
            json.dumps({"error": "Request body must be valid JSON"}),
            status_code=400,
            mimetype="application/json",
        )

    if not isinstance(body, dict) or not isinstance(body.get("events"), list):
        return func.HttpResponse(
            json.dumps({"error": "Request body must be a JSON object with an 'events' array"}),
            status_code=400,
            mimetype="application/json",
        )

    raw_events: list = body["events"]

    # Optional batch-level source_system override: inject into events that lack their own.
    # Normally source_system is auto-detected per-event by the parser dispatcher.
    # Use this when uploading raw logs that have no identifying fields (e.g. custom formats).
    batch_source = body.get("source_system")
    if batch_source:
        injected = []
        for ev in raw_events:
            if isinstance(ev, dict) and not ev.get("source_system"):
                injected.append({**ev, "source_system": batch_source})
            else:
                injected.append(ev)
        raw_events = injected

    _MAX_EVENTS_PER_BATCH = 10_000
    if len(raw_events) > _MAX_EVENTS_PER_BATCH:
        return func.HttpResponse(
            json.dumps({"error": f"Batch exceeds maximum of {_MAX_EVENTS_PER_BATCH} events"}),
            status_code=400,
            mimetype="application/json",
        )

    # --- S1-A4: Apply source-specific parsers to map raw logs to UEM schema ---
    normalized: list[dict] = []
    parse_errors: list[dict] = []

    for i, raw_event in enumerate(raw_events):
        try:
            if not isinstance(raw_event, dict):
                raise ValueError(f"Event at index {i} is not a JSON object (got {type(raw_event).__name__})")
            normalized.append(parse_event(raw_event))
        except (ValueError, KeyError, AttributeError) as exc:
            parse_errors.append({
                "index": i,
                "event_id": raw_event.get("event_id", "<unknown>") if isinstance(raw_event, dict) else "<unknown>",
                "error": str(exc),
            })

    correlation_id = assign_correlation_id(normalized)
    validation_errors = validate_batch(normalized)

    rejected_indices = {ve["index"] for ve in validation_errors}
    accepted_events = [e for j, e in enumerate(normalized) if j not in rejected_indices]

    # --- S1-A4: Write normalized events to ADX and Blob Storage ---
    adx_count = adx_write_events(accepted_events) if accepted_events else 0
    blob_url = blob_write_batch(accepted_events, correlation_id) if accepted_events else None

    total_rejected = len(parse_errors) + len(validation_errors)
    response = {
        "correlation_id": correlation_id,
        "events_received": len(raw_events),
        "events_normalized": len(accepted_events),
        "rejected": total_rejected,
        "parse_errors": parse_errors,
        "validation_errors": validation_errors,
        "adx_events_queued": adx_count,
        "blob_url": blob_url,
        "status": "ingested",
    }

    logging.info(
        "Ingest complete: accepted=%d rejected=%d correlation_id=%s",
        len(accepted_events), total_rejected, correlation_id,
    )
    return func.HttpResponse(
        json.dumps(response),
        status_code=202,
        mimetype="application/json",
    )


@bp.function_name("ingest_status")
@bp.route(route="ingest/status/{correlationId}", methods=["GET"])
def ingest_status(req: func.HttpRequest) -> func.HttpResponse:
    """GET /ingest/status/{correlationId} — Poll pipeline processing status.

    Returns the current PipelineStatusMap for the given correlation_id.
    The frontend polls this at 1.5 s intervals until all stages reach
    "done" or any stage reaches "error".
    """
    correlation_id = req.route_params.get("correlationId")

    from shared.graph_client import GraphClient
    graph = GraphClient()
    try:
        status = graph.get_pipeline_status(correlation_id)
    finally:
        graph.close()

    if status is None:
        return func.HttpResponse(
            json.dumps({"error": f"No pipeline status found for correlationId={correlation_id!r}. "
                        "The pipeline may not have started yet."}),
            status_code=404,
            mimetype="application/json",
        )

    return func.HttpResponse(
        json.dumps(status),
        status_code=200,
        mimetype="application/json",
    )
