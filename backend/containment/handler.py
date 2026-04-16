# TODO: S3-A3 - Build Containment Planner Agent
import json
import logging
import azure.functions as func

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


@app.function_name("containment_get")
@app.route(route="incidents/{id}/containment", methods=["GET"])
def containment_get(req: func.HttpRequest) -> func.HttpResponse:
    """GET /incidents/{id}/containment — Retrieve the generated containment plan."""
    incident_id = req.route_params.get("id")

    # TODO: S3-A3 — Retrieve classified chain from Cosmos DB
    # TODO: S3-A3 — Generate structured containment plan (isolate_host, block_ip, reset_credentials, etc.)
    # TODO: S3-A3 — Return JSON matching containment-plan.schema.json

    response = {
        "incident_id": incident_id,
        "generated_at": "2026-04-16T09:00:00Z",
        "actions": [],
        "status": "not_implemented",
    }

    logging.info("Containment GET stub called for incident_id=%s", incident_id)
    return func.HttpResponse(
        json.dumps(response),
        status_code=501,
        mimetype="application/json",
    )


@app.function_name("containment_patch")
@app.route(route="incidents/{id}/containment", methods=["PATCH"])
def containment_patch(req: func.HttpRequest) -> func.HttpResponse:
    """PATCH /incidents/{id}/containment — Approve or reject a containment action."""
    incident_id = req.route_params.get("id")

    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse(
            json.dumps({"error": "Request body must be valid JSON"}),
            status_code=400,
            mimetype="application/json",
        )

    action_id = body.get("action_id")
    decision = body.get("decision")  # "approved" | "rejected"

    if not action_id or decision not in ("approved", "rejected"):
        return func.HttpResponse(
            json.dumps({"error": "action_id and decision ('approved'|'rejected') are required"}),
            status_code=400,
            mimetype="application/json",
        )

    # TODO: S3-A3 — Persist approval decision to Cosmos DB with analyst identity + timestamp

    response = {
        "incident_id": incident_id,
        "action_id": action_id,
        "decision": decision,
        "status": "not_implemented",
    }

    logging.info("Containment PATCH stub for incident_id=%s action_id=%s decision=%s",
                 incident_id, action_id, decision)
    return func.HttpResponse(
        json.dumps(response),
        status_code=501,
        mimetype="application/json",
    )
