# TODO: S3-B1 - Implement IR Assistant Agent (Ask the Incident)
import json
import logging
import azure.functions as func

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


@app.function_name("ir_assistant")
@app.route(route="incidents/{id}/chat", methods=["POST"])
def ir_assistant(req: func.HttpRequest) -> func.HttpResponse:
    """POST /incidents/{id}/chat — Send a natural-language question to the IR Assistant."""
    incident_id = req.route_params.get("id")

    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse(
            json.dumps({"error": "Request body must be valid JSON"}),
            status_code=400,
            mimetype="application/json",
        )

    message = body.get("message", "")
    if not message:
        return func.HttpResponse(
            json.dumps({"error": "message field is required"}),
            status_code=400,
            mimetype="application/json",
        )

    # TODO: S3-B1 — Translate message into Gremlin query or AI Search lookup
    # TODO: S3-B1 — Call AI Foundry IR Assistant agent with tool bindings (Cosmos + AI Search)
    # TODO: S3-B1 — Return answer with citations to event_ids and graph entities

    response = {
        "incident_id": incident_id,
        "message": message,
        "answer": "TODO: S3-B1 — IR Assistant not yet implemented.",
        "citations": [],
        "confidence": 0.0,
    }

    logging.info("IR Assistant stub called for incident_id=%s, message=%s", incident_id, message)
    return func.HttpResponse(
        json.dumps(response),
        status_code=501,
        mimetype="application/json",
    )
