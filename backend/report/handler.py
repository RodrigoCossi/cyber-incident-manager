# TODO: S3-B3 - Build PDF Report Generation Azure Function
import json
import logging
import azure.functions as func

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


@app.function_name("report")
@app.route(route="incidents/{id}/report", methods=["GET"])
def report(req: func.HttpRequest) -> func.HttpResponse:
    """GET /incidents/{id}/report — Download the PDF IR report for an incident."""
    incident_id = req.route_params.get("id")

    # TODO: S3-B3 — Retrieve narrative, classification, and containment data from Cosmos DB
    # TODO: S3-B3 — Render ir_report_template.html with weasyprint or reportlab
    # TODO: S3-B3 — Include SHA-256 hashes of original log files for chain-of-custody
    # TODO: S3-B3 — Return PDF bytes with Content-Type: application/pdf

    logging.info("Report stub called for incident_id=%s", incident_id)
    return func.HttpResponse(
        json.dumps({
            "error": "PDF report generation not yet implemented.",
            "incident_id": incident_id,
            "status": "not_implemented",
        }),
        status_code=501,
        mimetype="application/json",
    )
