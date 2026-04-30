"""PDF Report Generator — S3-B3.

GET /incidents/{id}/report

Flow:
  1. Load narrative from Cosmos DB (422 if not yet generated).
  2. Load classification from Cosmos DB (None → section shows "pending").
  3. Load containment plan from Cosmos DB (None → section shows "pending").
  4. Generate PDF via pdf_builder.build_pdf().
  5. Upload PDF to ir-reports blob container (non-fatal if upload fails).
  6. Return PDF bytes with Content-Type: application/pdf.
"""
from __future__ import annotations

import json
import logging

import azure.functions as func

from shared.blob_client import upload_report

bp = func.Blueprint()
logger = logging.getLogger(__name__)


@bp.function_name("report")
@bp.route(route="incidents/{id}/report", methods=["GET"])
def report(req: func.HttpRequest) -> func.HttpResponse:
    """GET /incidents/{id}/report — Download the PDF IR report for an incident."""
    from shared.validation import validate_incident_id
    err = validate_incident_id(req.route_params.get("id"))
    if err:
        return err
    incident_id = req.route_params.get("id")

    from shared.graph_client import GraphClient  # lazy — avoids SDK at load time
    from report.pdf_builder import build_pdf  # lazy — avoids reportlab at load time

    graph = None
    try:
        graph = GraphClient()

        # 1. Narrative is required — 422 if not yet generated
        narrative = graph.get_narrative(incident_id)
        if narrative is None:
            return func.HttpResponse(
                json.dumps({
                    "error": "Narrative not found. Run GET /incidents/{id}/narrative first.",
                    "incident_id": incident_id,
                }),
                status_code=422,
                mimetype="application/json",
            )

        # 2. Classification and containment are optional — included if available
        classification = graph.get_classification(incident_id)
        containment = graph.get_containment(incident_id)

    except Exception as exc:
        logger.exception("Error loading incident data for %s", incident_id)
        return func.HttpResponse(
            json.dumps({
                "error": "Failed to load incident data. Check Azure Functions logs for details.",
                "incident_id": incident_id,
            }),
            status_code=500,
            mimetype="application/json",
        )
    finally:
        if graph is not None:
            try:
                graph.close()
            except Exception:
                pass

    try:
        # 3. Generate PDF
        pdf_bytes = build_pdf(
            incident_id=incident_id,
            narrative=narrative,
            classification=classification,
            containment=containment,
        )
    except Exception as exc:
        logger.exception("PDF generation failed for %s", incident_id)
        return func.HttpResponse(
            json.dumps({
                "error": "PDF generation failed. Check Azure Functions logs for details.",
                "incident_id": incident_id,
            }),
            status_code=500,
            mimetype="application/json",
        )

    # 4. Upload to Blob (non-fatal — we still return the PDF even if upload fails)
    blob_url = upload_report(incident_id, pdf_bytes)
    if blob_url:
        logger.info("Report uploaded to Blob for %s: %s", incident_id, blob_url)
    else:
        logger.warning("Report Blob upload skipped/failed for %s — returning PDF directly", incident_id)

    filename = f"incident-{incident_id}-report.pdf"
    return func.HttpResponse(
        body=pdf_bytes,
        status_code=200,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(pdf_bytes)),
            "X-Incident-ID": incident_id,
            "X-Report-Blob-URL": blob_url or "",
        },
    )
