"""Input validation helpers shared across all Azure Function handlers."""
from __future__ import annotations

import json
import re

import azure.functions as func

# Incident IDs are always generated as "INC-" + first 8 chars of UUID uppercase.
# Example: INC-A1B2C3D4
_INCIDENT_ID_RE = re.compile(r"^INC-[A-F0-9]{8}$")


def validate_incident_id(incident_id: str | None) -> func.HttpResponse | None:
    """Return a 400 HttpResponse if incident_id is missing or malformed, else None.

    Usage in every handler that takes route param {id}:
        err = validate_incident_id(req.route_params.get("id"))
        if err: return err
    """
    if not incident_id:
        return func.HttpResponse(
            json.dumps({"error": "incident_id is required"}),
            status_code=400,
            mimetype="application/json",
        )
    if not _INCIDENT_ID_RE.match(incident_id):
        return func.HttpResponse(
            json.dumps({"error": f"Invalid incident_id format: {incident_id!r}. Expected INC-XXXXXXXX (8 hex chars)."}),
            status_code=400,
            mimetype="application/json",
        )
    return None
