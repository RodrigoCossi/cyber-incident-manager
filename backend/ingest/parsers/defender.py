"""
Microsoft Defender for Endpoint alert parser.
Maps Defender alert fields to UEM format.
"""
from __future__ import annotations
import uuid
from typing import Any

from shared.uem import make_event

# Defender alertSeverity → UEM severity
_SEVERITY_MAP: dict[str, str] = {
    "critical":      "critical",
    "high":          "high",
    "medium":        "medium",
    "low":           "low",
    "informational": "low",
}

# Defender alertCategory → UEM event_type
_CATEGORY_MAP: dict[str, str] = {
    "credentialaccess":    "credential_access",
    "credential access":   "credential_access",
    "lateralmovement":     "lateral_movement",
    "lateral movement":    "lateral_movement",
    "execution":           "process_creation",
    "commandandcontrol":   "network_connection",
    "command and control": "network_connection",
    "exfiltration":        "network_connection",
    "persistence":         "file_operation",
    "defenseevasion":      "process_creation",
    "defense evasion":     "process_creation",
    "initialaccess":       "authentication",
    "initial access":      "authentication",
    "collection":          "file_operation",
    "discovery":           "process_creation",
}


def parse(raw: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw Defender for Endpoint alert dict into a UEM event dict."""
    raw_data = raw.get("raw_data", raw)

    # Severity
    alert_severity = (raw_data.get("alertSeverity") or raw_data.get("severity") or "medium").lower()
    severity = _SEVERITY_MAP.get(alert_severity, "medium")

    # Event type from category
    alert_category = (raw_data.get("alertCategory") or raw_data.get("category") or "").lower().strip()
    event_type = _CATEGORY_MAP.get(alert_category, "alert")
    # Fallback: alert is a valid event_type
    if event_type not in ("authentication", "process_creation", "network_connection",
                          "alert", "file_operation", "credential_access", "lateral_movement"):
        event_type = "alert"

    # Extract entities — check raw_data first, then fall back to a pre-supplied entities dict.
    pre_entities: dict = raw.get("entities") or {}
    entities: dict[str, str] = {}
    for uem_field, raw_fields in [
        ("user",           ["affectedUser", "initiatingProcessAccountName", "user"]),
        ("host",           ["deviceName", "machineName", "host"]),
        ("process",        ["initiatingProcessName", "processName", "process"]),
        ("ip_source",      ["localIPAddress", "ip_source"]),
        ("ip_destination", ["remoteIPAddress", "ip_destination"]),
        ("file",           ["fileName", "filePath", "file"]),
    ]:
        for field in raw_fields:
            val = raw_data.get(field)
            if val and val not in ("-", ""):
                entities[uem_field] = str(val)
                break
        else:
            fallback = pre_entities.get(uem_field)
            if fallback and str(fallback) not in ("-", ""):
                entities[uem_field] = str(fallback)

    return make_event(
        source_system="DefenderForEndpoint",
        event_type=event_type,
        severity=severity,
        entities=entities or None,
        raw_data=raw_data,
        tags=raw.get("tags", []),
        relationships=raw.get("relationships", []),
        event_id=raw.get("event_id") or str(uuid.uuid4()),
    )
