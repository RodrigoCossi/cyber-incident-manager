# TODO: S1-A4 - Build Ingestion Agent Azure Function
import json
import logging
import azure.functions as func
from shared.uem import validate_batch, assign_correlation_id

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


@app.function_name("ingest")
@app.route(route="ingest", methods=["POST"])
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

    if not isinstance(body, list):
        return func.HttpResponse(
            json.dumps({"error": "Expected a JSON array of raw log events"}),
            status_code=400,
            mimetype="application/json",
        )

    # TODO: S1-A4 — Apply source-specific parsers to map raw logs to UEM schema
    # TODO: S1-A4 — Write normalized events to ADX and Blob Storage

    correlation_id = assign_correlation_id(body)
    validation_errors = validate_batch(body)

    response = {
        "correlation_id": correlation_id,
        "accepted": len(body) - len(validation_errors),
        "rejected": len(validation_errors),
        "validation_errors": validation_errors,
        "status": "queued",
    }

    logging.info("Ingest received %d events, correlation_id=%s", len(body), correlation_id)
    return func.HttpResponse(
        json.dumps(response),
        status_code=202,
        mimetype="application/json",
    )
