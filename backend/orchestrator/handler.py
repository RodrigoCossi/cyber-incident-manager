# TODO: S2-B3 - Build Orchestrator/Supervisor: sequential pipeline ingest→correlate→classify→narrate
import json
import logging
import azure.functions as func

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


@app.function_name("orchestrate")
@app.route(route="orchestrate", methods=["POST"])
def orchestrate(req: func.HttpRequest) -> func.HttpResponse:
    """POST /orchestrate — Trigger the full agent pipeline for a log batch."""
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

    # TODO: S2-B3 — Step 1: trigger correlate function
    # TODO: S2-B3 — Step 2: trigger threat_analysis function
    # TODO: S2-B3 — Step 3: trigger narrative function
    # TODO: S2-B3 — Implement retry logic and status tracking per step

    response = {
        "correlation_id": correlation_id,
        "pipeline_status": {
            "ingest": "completed",
            "correlate": "pending",
            "classify": "pending",
            "narrate": "pending",
        },
        "incident_id": None,
        "status": "not_implemented",
    }

    logging.info("Orchestrator stub called for correlation_id=%s", correlation_id)
    return func.HttpResponse(
        json.dumps(response),
        status_code=501,
        mimetype="application/json",
    )
